import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from hunterkit.agent import ScanDenied, run_scan
from hunterkit.db import DB
from hunterkit.guard import check_authorization, host_matches, normalize_host
from hunterkit.provider import FakeProvider, ProviderError, parse_decision
from hunterkit.report import render_report
from hunterkit.server import Handler
from hunterkit.tools import (
    ToolError,
    ToolResult,
    TOOLS,
    build_command,
    parse_output,
)


def make_db(root: Path):
    db = DB(root / "test.db")
    target_id = db.add_target("example.com")
    return db, target_id


def authorize(db, target_id, **overrides):
    values = {
        "program": "test-program",
        "includes": ["*.example.com"],
        "excludes": [],
        "authorized_by": "tester",
        "valid_until": "2030-01-01",
        "proof_ref": "proof-1",
    }
    values.update(overrides)
    return db.add_auth(
        target_id,
        values["program"],
        values["includes"],
        values["excludes"],
        values["authorized_by"],
        values["valid_until"],
        values["proof_ref"],
    )


FIXTURES = {
    "subfinder": "a.example.com\nb.example.com\n",
    "httpx": json.dumps({"url": "https://example.com", "status-code": 200, "title": "Home"}),
    "nuclei": json.dumps(
        {"info": {"name": "Test template", "severity": "high"}, "matched-at": "https://example.com/x"}
    ),
}


def fixture_runner(seen):
    def runner(spec, target, args=None):
        build_command(spec, target, args)  # same validation as the real runner
        seen.append(target)
        return ToolResult(True, FIXTURES.get(spec.name, ""), "", [spec.name], 0.01)
    return runner


class GuardTests(unittest.TestCase):
    def test_normalize_and_match(self):
        self.assertEqual(normalize_host("https://WWW.Example.com:8443/path"), "www.example.com")
        self.assertTrue(host_matches("a.example.com", "*.example.com"))
        self.assertTrue(host_matches("example.com", "*.example.com"))
        self.assertFalse(host_matches("example.org", "*.example.com"))
        self.assertTrue(host_matches("10.0.1.2", "10.0.0.0/8"))
        self.assertFalse(host_matches("11.0.1.2", "10.0.0.0/8"))

    def test_no_authorization_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            db, target_id = make_db(Path(tmp))
            allowed, reason = check_authorization(db, target_id)
            self.assertFalse(allowed)
            self.assertEqual(reason, "no_active_authorization")

    def test_expired_authorization_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            db, target_id = make_db(Path(tmp))
            authorize(db, target_id, valid_until="2020-01-01")
            allowed, reason = check_authorization(db, target_id)
            self.assertFalse(allowed)
            self.assertEqual(reason, "no_active_authorization")

    def test_out_of_scope_and_excluded_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            db, target_id = make_db(Path(tmp))
            authorize(db, target_id)
            self.assertFalse(check_authorization(db, target_id, "evil.com")[0])
            allowed, reason = check_authorization(db, target_id, "a.example.com")
            self.assertTrue(allowed)
            self.assertEqual(reason["program"], "test-program")

            db.add_target("dev.example.com")
            dev_id = db.one("SELECT id FROM targets WHERE host='dev.example.com'")["id"]
            authorize(db, dev_id, excludes=["dev.example.com"])
            allowed, reason = check_authorization(db, dev_id)
            self.assertFalse(allowed)
            self.assertEqual(reason, "explicitly_excluded")


class ToolTests(unittest.TestCase):
    def test_build_command(self):
        self.assertEqual(
            build_command(TOOLS["nmap"], "example.com"),
            ["nmap", "-sT", "-sV", "--open", "example.com"],
        )
        self.assertIn(
            "wordlists/common.txt",
            build_command(TOOLS["ffuf"], "example.com", {"wordlist": "wordlists/common.txt"}),
        )

    def test_shell_metacharacters_rejected(self):
        for payload in ("example.com;id", "$(id)", "example.com && whoami", "a|b"):
            with self.subTest(payload=payload):
                with self.assertRaises(ToolError):
                    build_command(TOOLS["nmap"], payload)

    def test_unknown_arg_rejected(self):
        with self.assertRaises(ToolError):
            build_command(TOOLS["httpx"], "example.com", {"target": "evil.com"})

    def test_parsers(self):
        nuclei = parse_output(TOOLS["nuclei"], FIXTURES["nuclei"])
        self.assertEqual(nuclei[0]["severity"], "high")
        self.assertEqual(nuclei[0]["title"], "Test template")
        httpx = parse_output(TOOLS["httpx"], FIXTURES["httpx"])
        self.assertIn("200", httpx[0]["title"])
        nmap = parse_output(TOOLS["nmap"], "80/tcp open  http  Apache")
        self.assertIn("open port 80", nmap[0]["title"])


class ProviderTests(unittest.TestCase):
    def test_parse_decision(self):
        self.assertEqual(parse_decision('teks {"action":"finish","summary":"oke"}')["action"], "finish")
        with self.assertRaises(ProviderError):
            parse_decision("tanpa json")
        with self.assertRaises(ProviderError):
            parse_decision('{"action":"teleport"}')


class AgentTests(unittest.TestCase):
    def test_scan_denied_without_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            db, target_id = make_db(Path(tmp))
            with self.assertRaises(ScanDenied) as ctx:
                run_scan(db, target_id, FakeProvider([]))
            self.assertEqual(str(ctx.exception), "no_active_authorization")

    def test_scan_denied_out_of_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            db, _ = make_db(Path(tmp))
            db.add_target("evil.com")
            evil_id = db.one("SELECT id FROM targets WHERE host='evil.com'")["id"]
            authorize(db, evil_id)
            with self.assertRaises(ScanDenied) as ctx:
                run_scan(db, evil_id, FakeProvider([]))
            self.assertEqual(str(ctx.exception), "out_of_scope")

    def test_autonomous_scan_with_fake_provider(self):
        with tempfile.TemporaryDirectory() as tmp:
            db, target_id = make_db(Path(tmp))
            authorize(db, target_id)
            seen = []
            provider = FakeProvider([
                {"action": "run_tool", "tool": "subfinder", "args": {}},
                {"action": "run_tool", "tool": "nuclei", "args": {}},
                {"action": "finish", "summary": "selesai", "findings": []},
            ])
            scan_id = run_scan(db, target_id, provider, runner=fixture_runner(seen))

            self.assertEqual(seen, ["example.com", "example.com"])
            self.assertEqual(len(provider.prompts), 3)
            findings = db.list_findings(scan_id)
            self.assertEqual(len(findings), 3)
            self.assertTrue(any(f["severity"] == "high" for f in findings))
            report = render_report(db, scan_id)
            self.assertIn("Test template", report)
            self.assertIn("test-program", report)
            audits = db.list_audit()
            self.assertTrue(any(a["action"] == "tool_call" and a["allowed"] for a in audits))

    def test_provider_cannot_inject_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            db, target_id = make_db(Path(tmp))
            authorize(db, target_id)
            seen = []
            provider = FakeProvider([
                {"action": "run_tool", "tool": "nmap", "args": {"target": "evil.com"}},
                {"action": "finish", "summary": "selesai"},
            ])
            scan_id = run_scan(db, target_id, provider, runner=fixture_runner(seen))
            self.assertEqual(seen, [])
            steps = json.loads(db.get_scan(scan_id)["steps"])
            self.assertIn("argumen tidak dikenal", steps[0]["error"])

    def test_unknown_tool_is_audited_as_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            db, target_id = make_db(Path(tmp))
            authorize(db, target_id)
            provider = FakeProvider([
                {"action": "run_tool", "tool": "rm_rf", "args": {}},
                {"action": "finish", "summary": "selesai"},
            ])
            scan_id = run_scan(db, target_id, provider, runner=fixture_runner([]))
            denied = [
                a for a in db.list_audit()
                if a["scan_id"] == scan_id and a["action"] == "tool_call" and not a["allowed"]
            ]
            self.assertTrue(denied)


class ServerTests(unittest.TestCase):
    def test_http_smoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_db = getattr(Handler, "db", None)
            Handler.db = DB(Path(tmp) / "srv.db")
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            try:
                with urllib.request.urlopen(base + "/") as res:
                    self.assertIn(b"hunterkit", res.read())
                with urllib.request.urlopen(base + "/api/tools") as res:
                    self.assertEqual(len(json.load(res)), 6)
                req = urllib.request.Request(
                    base + "/api/targets",
                    data=json.dumps({"host": "example.com"}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req) as res:
                    self.assertEqual(json.load(res)["id"], 1)
                req = urllib.request.Request(
                    base + "/api/targets/1/authorize",
                    data=json.dumps({
                        "program": "smoke",
                        "includes": ["example.com"],
                        "excludes": [],
                        "authorized_by": "tester",
                        "valid_until": "2030-01-01",
                    }).encode(),
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req) as res:
                    self.assertEqual(json.load(res)["target_id"], 1)
                req = urllib.request.Request(
                    base + "/api/scans",
                    data=json.dumps({"target_id": 1, "provider": "demo"}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req) as res:
                    self.assertEqual(json.load(res)["id"], 1)
                with urllib.request.urlopen(base + "/api/scans/1/report.md") as res:
                    self.assertIn(b"Hunterkit Report", res.read())
                req = urllib.request.Request(
                    base + "/api/provision",
                    data=json.dumps({"requirement": ""}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req)
                self.assertEqual(ctx.exception.code, 400)
            finally:
                server.shutdown()
                server.server_close()
                Handler.db = old_db


class ProvisionTests(unittest.TestCase):
    MANIFEST = {
        "name": "feroxbuster",
        "category": "fuzz",
        "risk": "medium",
        "argv": ["feroxbuster", "-u", "{target}", "-w", "{wordlist}"],
        "parser": "lines",
        "timeout": 180,
        "installer": "apt",
        "package": "feroxbuster",
        "reason": "directory brute force",
    }

    def test_manifest_validation(self):
        from hunterkit.tools import spec_from_manifest

        spec = spec_from_manifest(self.MANIFEST)
        self.assertEqual(spec.name, "feroxbuster")
        self.assertEqual(spec.parser, "lines")

        bad = dict(self.MANIFEST, argv=["feroxbuster", ";id"])
        with self.assertRaises(Exception):
            spec_from_manifest(bad)
        bad = dict(self.MANIFEST, argv=["other", "-u", "{target}"])
        with self.assertRaises(Exception):
            spec_from_manifest(bad)

    def test_install_allowlist(self):
        from hunterkit.provisioner import build_install_command

        self.assertEqual(
            build_install_command("apt", "nmap"),
            ["apt-get", "install", "-y", "nmap"],
        )
        for package in ("nmap;id", "../evil", "nmap && sh", "$(id)"):
            with self.subTest(package=package):
                with self.assertRaises(Exception):
                    build_install_command("apt", package)
        with self.assertRaises(Exception):
            build_install_command("curl-bash", "https://evil.sh")

    def test_provision_dry_run(self):
        from unittest.mock import patch

        import hunterkit.tools as tools_mod
        from hunterkit.provisioner import provision

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(tools_mod, "MANIFEST_DIR", root):
                db = DB(root / "prov.db")
                provider = FakeProvider([dict(self.MANIFEST)])
                result = provision(
                    "directory brute force", provider, db=db, dry_run=True
                )
                self.assertFalse(result.installed)
                self.assertIn("dry_run", result.message)
                self.assertIn("feroxbuster", tools_mod.TOOLS)
                self.assertTrue((root / "feroxbuster.json").exists())
                audited = [a for a in db.list_audit() if a["action"] == "tool_provisioned"]
                self.assertTrue(audited)
                self.assertIn("package", provider.prompts[0])
            tools_mod.TOOLS.pop("feroxbuster", None)

    def test_skill_query_validation(self):
        from hunterkit.provisioner import search_skills

        with self.assertRaises(Exception):
            search_skills("recon; rm -rf /")


if __name__ == "__main__":
    unittest.main()
