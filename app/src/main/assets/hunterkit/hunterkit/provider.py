"""LLM provider abstraction.

Hermes Agent is the default brain; FakeProvider makes the agent loop testable
without network, API keys, or actual scanning.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile


class ProviderError(Exception):
    pass


def parse_json_object(text: str) -> dict:
    """Extract one JSON object from arbitrary provider output."""
    raw = (text or "").strip()
    start = raw.find("{")
    end = raw.rfind("}")
    if start < 0 or end <= start:
        raise ProviderError("provider tidak mengembalikan objek JSON")
    try:
        obj = json.loads(raw[start : end + 1])
    except json.JSONDecodeError as exc:
        raise ProviderError(f"JSON rusak: {exc}") from exc
    if not isinstance(obj, dict):
        raise ProviderError("hasil bukan objek JSON")
    return obj


def validate_decision(obj: dict) -> dict:
    """Validate an agent-loop decision."""
    action = obj.get("action")
    if action == "run_tool":
        if not isinstance(obj.get("tool"), str) or not obj["tool"]:
            raise ProviderError("run_tool tanpa nama tool")
        args = obj.get("args", {})
        if not isinstance(args, dict):
            raise ProviderError("args bukan objek")
        obj["args"] = args
        return obj
    if action == "finish":
        obj.setdefault("summary", "")
        obj.setdefault("findings", [])
        return obj
    raise ProviderError(f"action tidak dikenal: {action!r}")


def parse_decision(text: str) -> dict:
    """Backwards-compatible helper used by older callers/tests."""
    return validate_decision(parse_json_object(text))


class FakeProvider:
    """Returns scripted JSON objects; useful for deterministic tests."""

    name = "fake"

    def __init__(self, decisions: list[dict]):
        self.decisions = list(decisions)
        self.prompts: list[str] = []

    def ask(self, prompt: str) -> dict:
        self.prompts.append(prompt)
        if not self.decisions:
            return {"action": "finish", "summary": "decision habis", "findings": []}
        return self.decisions.pop(0)

    def decide(self, prompt: str) -> dict:
        return self.ask(prompt)


class HermesProvider:
    """Drives the locally installed Hermes CLI in one-shot JSON mode."""

    name = "hermes"

    def __init__(
        self,
        binary: str | None = None,
        model: str | None = None,
        timeout: int | None = None,
    ):
        self.binary = binary or os.environ.get("HERMES_BIN", "hermes")
        self.model = model or os.environ.get("HERMES_MODEL") or None
        self.timeout = timeout or int(os.environ.get("HERMES_TIMEOUT", "90"))
        self._flags: dict[str, bool] | None = None

    def _capabilities(self) -> dict[str, bool]:
        """Hermes builds differ (Termux canary vs Ubuntu). Detect real flags."""
        if self._flags is not None:
            return self._flags
        try:
            proc = subprocess.run(
                [self.binary, "chat", "--help"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=15,
                check=False,
            )
            text = proc.stdout + "\n" + proc.stderr
        except (FileNotFoundError, subprocess.TimeoutExpired):
            text = ""
        self._flags = {
            "query_file": "--query-file" in text,
            "oneshot": "--oneshot" in text,
            "format": "--format" in text,
            "run_budget": "--run-budget" in text,
        }
        return self._flags

    def ask(self, prompt: str) -> dict:
        flags = self._capabilities()
        prompt_path: str | None = None
        command = [self.binary, "chat", "-Q", "--max-turns", "1", "--ignore-rules"]

        if flags["query_file"]:
            with tempfile.NamedTemporaryFile(
                "w", suffix=".txt", prefix="hunterkit-prompt-", delete=False
            ) as handle:
                handle.write(prompt)
                prompt_path = handle.name
            command += ["--query-file", prompt_path]
        else:
            command += ["-q", prompt]

        if flags["oneshot"]:
            command.append("--oneshot")
        if flags["format"]:
            command += ["--format", "text"]
        if flags["run_budget"]:
            command += ["--run-budget", str(self.timeout)]
        if self.model:
            command += ["-m", self.model]

        try:
            try:
                proc = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=self.timeout + 15,
                    check=False,
                )
            except FileNotFoundError as exc:
                raise ProviderError(f"binary Hermes tidak ditemukan: {self.binary}") from exc
            except subprocess.TimeoutExpired as exc:
                raise ProviderError("Hermes timeout") from exc

            output = (proc.stdout or "").strip()
            combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).lower()
            unconfigured = (
                "isn't configured yet" in combined
                or "no api keys or providers" in combined
                or "no inference provider configured" in combined
            )
            if unconfigured:
                raise ProviderError(
                    "Hermes belum dikonfigurasi. Jalankan 'hermes setup' atau set "
                    "OPENROUTER_API_KEY / OPENAI_API_KEY di dalam Ubuntu."
                )
            if proc.returncode != 0 and not output:
                raise ProviderError(f"Hermes gagal: {(proc.stderr or '').strip()[:300]}")
            return parse_json_object(output)
        finally:
            if prompt_path is not None:
                try:
                    os.unlink(prompt_path)
                except OSError:
                    pass

    def decide(self, prompt: str) -> dict:
        return validate_decision(self.ask(prompt))


def get_provider(name: str | None = None):
    """Select a provider by name. Defaults to env HUNTER_PROVIDER or 'hermes'."""
    selected = (name or os.environ.get("HUNTER_PROVIDER", "hermes")).lower()
    if selected == "hermes":
        return HermesProvider()
    if selected == "fake":
        return FakeProvider([])
    raise ProviderError(f"provider tidak dikenal: {selected}")
