"""Tool registry and safe subprocess runner.

Adding a tool means adding a ToolSpec — not writing a new integration.
No shell is ever involved: argv is built as a list and validated strictly.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

DEFAULT_WORDLIST = "wordlists/common.txt"
_SAFE_TARGET = re.compile(r"^[A-Za-z0-9.\-:\[\]]+$")
_SAFE_WORDLIST = re.compile(r"^[A-Za-z0-9._/\-]+$")


@dataclass(frozen=True)
class ToolSpec:
    name: str
    category: str
    risk: str
    argv: tuple[str, ...]
    parser: str
    timeout: int = 120
    kind: str = "any"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "category": self.category,
            "risk": self.risk,
            "argv": list(self.argv),
            "parser": self.parser,
            "timeout": self.timeout,
            "kind": self.kind,
        }


TOOLS: dict[str, ToolSpec] = {
    spec.name: spec
    for spec in (
        ToolSpec(
            "subfinder", "recon", "low",
            ("subfinder", "-d", "{target}", "-silent"), "lines", 180, "domain",
        ),
        ToolSpec(
            "httpx", "probe", "low",
            ("httpx", "-u", "{target}", "-json", "-silent"), "jsonl", 120,
        ),
        ToolSpec(
            "ffuf", "fuzz", "medium",
            ("ffuf", "-u", "{target}/FUZZ", "-w", "{wordlist}", "-json", "-silent"),
            "jsonl", 180,
        ),
        ToolSpec(
            "nuclei", "scan", "medium",
            ("nuclei", "-u", "{target}", "-json", "-silent"), "jsonl", 300,
        ),
        ToolSpec(
            "nmap", "network", "medium",
            ("nmap", "-sT", "-sV", "--open", "{target}"), "nmap", 300,
        ),
        ToolSpec(
            "gobuster", "fuzz", "medium",
            ("gobuster", "dir", "-u", "{target}", "-w", "{wordlist}", "-q"),
            "gobuster", 180,
        ),
    )
}


class ToolError(Exception):
    """Raised when a tool request violates the registry contract."""


@dataclass
class ToolResult:
    ok: bool
    output: str
    error: str
    command: list[str]
    elapsed: float

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "error": self.error,
            "command": self.command,
            "elapsed": round(self.elapsed, 2),
            "output_preview": self.output[:400],
        }


def build_command(spec: ToolSpec, target: str, args: dict | None = None) -> list[str]:
    """Validate inputs and build an argv list. Never uses a shell."""
    args = args or {}
    unknown = set(args) - {"wordlist"}
    if unknown:
        raise ToolError(f"argumen tidak dikenal: {sorted(unknown)}")

    host = str(target).strip()
    if not _SAFE_TARGET.fullmatch(host):
        raise ToolError(f"target tidak valid: {host!r}")

    wordlist = str(args.get("wordlist", DEFAULT_WORDLIST))
    if not _SAFE_WORDLIST.fullmatch(wordlist):
        raise ToolError(f"path wordlist tidak valid: {wordlist!r}")

    values = {"target": host, "wordlist": wordlist}
    return [part.format(**values) for part in spec.argv]


def run_tool(spec: ToolSpec, target: str, args: dict | None = None) -> ToolResult:
    """Execute a registered tool. Missing binaries are reported, not crashed."""
    command = build_command(spec, target, args)
    if shutil.which(spec.name) is None:
        return ToolResult(False, "", "not_installed", command, 0.0)

    started = time.monotonic()
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=spec.timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(False, "", "timeout", command, time.monotonic() - started)
    except OSError as exc:
        return ToolResult(False, "", f"exec_error: {exc}", command, time.monotonic() - started)

    output = proc.stdout.strip()
    error = proc.stderr.strip()
    ok = bool(output) or proc.returncode == 0
    return ToolResult(ok, output, error, command, time.monotonic() - started)


def _finding(tool: str, severity: str, title: str, evidence: str) -> dict:
    return {
        "tool": tool,
        "severity": severity,
        "title": title[:160],
        "evidence": evidence[:500],
    }


def parse_output(spec: ToolSpec, output: str) -> list[dict]:
    """Turn raw tool output into normalized finding dicts."""
    lines = [line for line in output.splitlines() if line.strip()]
    findings: list[dict] = []

    for line in lines:
        if spec.parser == "nmap":
            match = re.match(r"^(\d+)/(tcp|udp)\s+(\S+)\s+(.*)$", line.strip())
            if match:
                findings.append(_finding(
                    spec.name, "info",
                    f"open port {match.group(1)}/{match.group(2)} ({match.group(3)})",
                    line.strip(),
                ))
            continue

        if spec.parser == "gobuster":
            if "Status: 200" in line:
                findings.append(_finding(spec.name, "info", "path ditemukan", line.strip()))
            continue

        obj = None
        if spec.parser == "jsonl":
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                obj = None

        if isinstance(obj, dict):
            info = obj.get("info")
            if isinstance(info, dict):  # nuclei
                findings.append(_finding(
                    spec.name,
                    str(info.get("severity", "info")).lower(),
                    str(info.get("name", "template match")),
                    str(obj.get("matched-at") or obj.get("url") or line[:300]),
                ))
            elif "url" in obj:  # httpx
                findings.append(_finding(
                    spec.name, "info",
                    f"{obj.get('status-code', '?')} {obj.get('url')}",
                    str(obj.get("title") or line[:300]),
                ))
            else:
                findings.append(_finding(spec.name, "info", "output", line[:300]))
        else:
            findings.append(_finding(spec.name, "info", line.strip(), ""))

    return findings


def list_tools() -> list[dict]:
    return [
        {
            "name": spec.name,
            "category": spec.category,
            "risk": spec.risk,
            "kind": spec.kind,
            "installed": shutil.which(spec.name) is not None,
        }
        for spec in TOOLS.values()
    ]


# -- dynamic manifests (tools discovered & installed by Hermes) ----------
MANIFEST_DIR = Path(
    os.environ.get(
        "HUNTERKIT_MANIFESTS",
        str(Path(__file__).resolve().parent.parent / "manifests"),
    )
)
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_ARG_RE = re.compile(r"^[A-Za-z0-9_.{}/:=@-]+$")
_PARSERS = {"lines", "jsonl", "nmap", "gobuster"}
_CATEGORIES = {"recon", "probe", "fuzz", "scan", "network", "web", "exploit", "forensics", "misc"}
_RISKS = {"low", "medium", "high"}
_KINDS = {"any", "domain", "ip"}


def spec_from_manifest(obj: dict) -> ToolSpec:
    """Validate a Hermes-supplied manifest into a ToolSpec."""
    if not isinstance(obj, dict):
        raise ToolError("manifest bukan objek JSON")

    name = str(obj.get("name", "")).lower()
    if not _NAME_RE.fullmatch(name):
        raise ToolError(f"nama tool tidak valid: {name!r}")

    raw_argv = obj.get("argv")
    if not isinstance(raw_argv, list) or not raw_argv:
        raise ToolError("argv wajib berisi daftar perintah")
    argv = [str(item) for item in raw_argv]
    if argv[0] != name:
        raise ToolError("argv[0] harus sama dengan name")
    if len(argv) > 16:
        raise ToolError("argv terlalu panjang")
    for item in argv:
        if not _ARG_RE.fullmatch(item):
            raise ToolError(f"argumen tidak aman: {item!r}")

    parser = str(obj.get("parser", "lines"))
    category = str(obj.get("category", "misc"))
    risk = str(obj.get("risk", "low"))
    kind = str(obj.get("kind", "any"))
    if parser not in _PARSERS:
        raise ToolError(f"parser tidak dikenal: {parser}")
    if category not in _CATEGORIES:
        raise ToolError(f"kategori tidak dikenal: {category}")
    if risk not in _RISKS:
        raise ToolError(f"risk tidak dikenal: {risk}")
    if kind not in _KINDS:
        raise ToolError(f"kind tidak dikenal: {kind}")

    try:
        timeout = int(obj.get("timeout", 120))
    except (TypeError, ValueError) as exc:
        raise ToolError("timeout bukan angka") from exc
    if not 1 <= timeout <= 600:
        raise ToolError("timeout di luar rentang 1..600")

    return ToolSpec(name, category, risk, tuple(argv), parser, timeout, kind)


def register_tool(spec: ToolSpec) -> None:
    TOOLS[spec.name] = spec


def save_manifest(spec: ToolSpec, extra: dict | None = None) -> Path:
    MANIFEST_DIR.mkdir(parents=True, exist_ok=True)
    data = spec.to_dict()
    data.update(extra or {})
    path = MANIFEST_DIR / f"{spec.name}.json"
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def load_manifests() -> list[str]:
    loaded: list[str] = []
    if not MANIFEST_DIR.is_dir():
        return loaded
    for path in sorted(MANIFEST_DIR.glob("*.json")):
        try:
            spec = spec_from_manifest(json.loads(path.read_text(encoding="utf-8")))
        except (ToolError, json.JSONDecodeError, OSError) as exc:
            print(f"[hunterkit] manifest {path.name} dilewati: {exc}")
            continue
        register_tool(spec)
        loaded.append(spec.name)
    return loaded


load_manifests()
