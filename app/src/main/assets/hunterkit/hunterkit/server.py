"""Tiny zero-dependency HTTP API + dashboard.

Swap this module for FastAPI later if PyPI becomes reachable; the core modules
(db, guard, tools, agent, provider, report) do not depend on the HTTP layer.
"""
from __future__ import annotations

import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .agent import ScanDenied, run_scan
from .db import DB
from .provider import FakeProvider, HermesProvider, ProviderError
from .provisioner import ProvisionError, provision, search_skills
from .report import render_report
from .tools import list_tools

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
DEMO_DECISIONS = [
    {"action": "run_tool", "tool": "subfinder", "args": {}, "reason": "demo recon"},
    {"action": "run_tool", "tool": "httpx", "args": {}, "reason": "demo probe"},
    {"action": "finish", "summary": "Demo selesai (provider fake).", "findings": []},
]


def build_db() -> DB:
    return DB(os.environ.get("HUNTERKIT_DB", str(BASE_DIR / "hunterkit.db")))


class Handler(BaseHTTPRequestHandler):
    db: DB

    def log_message(self, fmt: str, *args) -> None:
        print(f"[hunterkit] {fmt % args}")

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, status: int = 200) -> None:
        self._send(
            status,
            json.dumps(obj, ensure_ascii=False).encode("utf-8"),
            "application/json; charset=utf-8",
        )

    def _fail(self, message: str, status: int = 400) -> None:
        self._json({"error": message}, status)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"body bukan JSON: {exc}") from exc

    def do_GET(self) -> None:  # noqa: N802
        parts = [p for p in urlparse(self.path).path.split("/") if p]
        try:
            if not parts:
                index = STATIC_DIR / "index.html"
                self._send(200, index.read_bytes(), "text/html; charset=utf-8")
                return

            if parts == ["api", "tools"]:
                self._json(list_tools())
                return

            if parts == ["api", "targets"]:
                targets = self.db.list_targets()
                for target in targets:
                    auth = self.db.active_auth(target["id"])
                    target["authorized"] = bool(auth)
                    target["program"] = auth["program"] if auth else None
                self._json(targets)
                return

            if parts == ["api", "scans"]:
                self._json(self.db.list_scans())
                return

            if parts == ["api", "audit"]:
                self._json(self.db.list_audit())
                return

            if parts == ["api", "skills", "search"]:
                query = parse_qs(urlparse(self.path).query).get("q", [""])[0]
                if not query:
                    self._fail("query wajib diisi")
                    return
                raw = search_skills(query)
                try:
                    payload = json.loads(raw)
                except json.JSONDecodeError:
                    payload = {"raw": raw}
                self._json(payload)
                return

            if len(parts) == 3 and parts[:2] == ["api", "scans"]:
                scan = self.db.get_scan(int(parts[2]))
                if scan is None:
                    self._fail("scan tidak ditemukan", 404)
                    return
                scan["findings"] = self.db.list_findings(scan["id"])
                self._json(scan)
                return

            if (
                len(parts) == 4
                and parts[:2] == ["api", "scans"]
                and parts[3] == "report.md"
            ):
                report = render_report(self.db, int(parts[2]))
                self._send(200, report.encode("utf-8"), "text/markdown; charset=utf-8")
                return

            self._fail("route tidak ditemukan", 404)
        except (ValueError, KeyError) as exc:
            self._fail(str(exc))
        except Exception as exc:  # keep the server alive on unexpected errors
            self._fail(f"error internal: {exc}", 500)

    def do_POST(self) -> None:  # noqa: N802
        parts = [p for p in urlparse(self.path).path.split("/") if p]
        try:
            body = self._body()

            if parts == ["api", "targets"]:
                host = str(body.get("host", "")).strip()
                if not host:
                    self._fail("host wajib diisi")
                    return
                target_id = self.db.add_target(host, body.get("kind", "domain"))
                self._json({"id": target_id, "host": host.lower()}, 201)
                return

            if len(parts) == 4 and parts[:2] == ["api", "targets"] and parts[3] == "authorize":
                target_id = int(parts[2])
                auth_id = self.db.add_auth(
                    target_id,
                    str(body.get("program", "")).strip() or "unspecified",
                    list(body.get("includes", [])),
                    list(body.get("excludes", [])),
                    str(body.get("authorized_by", "")).strip() or "unspecified",
                    str(body.get("valid_until", "")),
                    str(body.get("proof_ref", "")),
                )
                self._json({"id": auth_id, "target_id": target_id}, 201)
                return

            if parts == ["api", "scans"]:
                target_id = int(body.get("target_id", 0))
                choice = str(body.get("provider", os.environ.get("HUNTER_PROVIDER", "hermes")))
                if choice == "demo":
                    provider = FakeProvider(DEMO_DECISIONS)
                elif choice == "fake":
                    provider = FakeProvider([])
                elif choice == "hermes":
                    provider = HermesProvider()
                else:
                    self._fail(f"provider tidak dikenal: {choice}")
                    return
                scan_id = run_scan(self.db, target_id, provider)
                self._json({"id": scan_id}, 201)
                return

            if parts == ["api", "provision"]:
                requirement = str(body.get("requirement", "")).strip()
                if not requirement:
                    self._fail("requirement wajib diisi")
                    return
                result = provision(
                    requirement,
                    HermesProvider(),
                    db=self.db,
                    dry_run=bool(body.get("dry_run", False)),
                    auto_install=not bool(body.get("no_install", False)),
                )
                self._json(result.__dict__, 201)
                return

            self._fail("route tidak ditemukan", 404)
        except ScanDenied as exc:
            self._fail(f"ditolak: {exc}", 403)
        except (ValueError, KeyError, ProviderError, ProvisionError) as exc:
            self._fail(str(exc))
        except Exception as exc:
            self._fail(f"error internal: {exc}", 500)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="hunterkit local dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)

    Handler.db = build_db()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"hunterkit jalan di http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
