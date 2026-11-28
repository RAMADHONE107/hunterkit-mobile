"""Hermes-driven tool & skill provisioning.

Hermes researches a requirement and proposes a tool manifest. hunterkit then
validates it and installs only through a small, explicit allowlist — the LLM
never gets to run an arbitrary shell string.
"""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass

from .db import utcnow
from .tools import register_tool, save_manifest, spec_from_manifest

_PACKAGE_PATTERNS = {
    "apt": re.compile(r"^[a-z0-9][a-z0-9+.-]*$"),
    "pip": re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$"),
    "go": re.compile(
        r"^(github\.com|golang\.org|gopkg\.in)/[A-Za-z0-9_./-]+@[A-Za-z0-9_.-]+$"
    ),
    "skill": re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./-]*$"),
}
_QUERY_RE = re.compile(r"^[A-Za-z0-9 ._-]{1,100}$")


class ProvisionError(Exception):
    pass


@dataclass
class ProvisionResult:
    name: str
    installer: str
    package: str
    install_command: list[str]
    installed: bool
    verified: bool
    message: str
    manifest_path: str


def build_install_command(installer: str, package: str) -> list[str]:
    pattern = _PACKAGE_PATTERNS.get(installer)
    if pattern is None:
        raise ProvisionError(f"installer tidak diizinkan: {installer!r}")
    if not pattern.fullmatch(package):
        raise ProvisionError(f"nama paket tidak aman untuk {installer}: {package!r}")
    return {
        "apt": ["apt-get", "install", "-y", package],
        "pip": ["pip3", "install", package],
        "go": ["go", "install", package],
        "skill": ["hermes", "skills", "install", "--yes", package],
    }[installer]


def run_command(command: list[str], timeout: int = 300) -> tuple[bool, str]:
    env = os.environ.copy()
    env.setdefault("DEBIAN_FRONTEND", "noninteractive")
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            env=env,
        )
    except FileNotFoundError:
        return False, f"binary tidak ditemukan: {command[0]}"
    except subprocess.TimeoutExpired:
        return False, "timeout"
    output = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode == 0, output


def build_prompt(requirement: str, installed: list[str]) -> str:
    return f"""Kamu adalah provisioning agent untuk hunterkit di Ubuntu 24.04.

TUGAS: dari requirement di bawah, riset dan pilih SATU tool/skill yang paling
tepat, lalu usulkan manifest installer. Jangan jalankan perintah apa pun.

REQUIREMENT: {requirement}

TOOL YANG SUDAH ADA: {', '.join(sorted(installed))}

Balas HANYA satu objek JSON, tanpa markdown:
{{
  "name": "nama_binary_huruf_kecil",
  "category": "recon|probe|fuzz|scan|network|web|exploit|forensics|misc",
  "risk": "low|medium|high",
  "argv": ["nama_binary", "--flag", "{{target}}"],
  "parser": "lines|jsonl|nmap|gobuster",
  "timeout": 120,
  "installer": "apt|pip|go|skill",
  "package": "nama_paket_atau_identifier_skill",
  "reason": "alasan singkat kenapa tool ini"
}}

ATURAN:
- "name" HARUS sama dengan argv[0], huruf kecil, hanya [a-z0-9_-].
- Placeholder yang diizinkan: {{target}} dan {{wordlist}}. Jangan pakai yang lain.
- Untuk installer "apt" pakai nama paket Debian; "pip" nama paket PyPI;
  "go" module path lengkap dengan @version; "skill" identifier skill Hermes.
- Jangan menyertakan perintah shell, URL, path absolut, atau karakter meta.
- Jangan mengusulkan tool yang sudah ada di daftar.
"""


def provision(
    requirement: str,
    provider,
    db=None,
    dry_run: bool = False,
    auto_install: bool = True,
) -> ProvisionResult:
    """Ask Hermes for a manifest, validate it, persist it, and install it."""
    from .tools import TOOLS

    prompt = build_prompt(requirement, list(TOOLS))
    obj = provider.ask(prompt)
    if not isinstance(obj, dict):
        raise ProvisionError("manifest bukan objek JSON")

    # Reuse the registry validator so a provisioned tool obeys the same rules
    # as every other tool (argv, placeholders, parser, timeout).
    spec = spec_from_manifest(obj)
    installer = str(obj.get("installer", "apt")).strip().lower()
    package = str(obj.get("package", "")).strip()
    install_command = build_install_command(installer, package)

    path = save_manifest(
        spec,
        {
            "installer": installer,
            "package": package,
            "requirement": requirement,
            "reason": str(obj.get("reason", ""))[:300],
            "provenance": getattr(provider, "name", "unknown"),
            "added_at": utcnow(),
        },
    )
    register_tool(spec)

    installed = False
    verified = False
    if dry_run or not auto_install:
        message = "manifest disimpan; instalasi dilewati (dry_run / butuh persetujuan)"
    else:
        if installer == "apt":
            run_command(["apt-get", "update"], timeout=180)
        installed, output = run_command(install_command)
        if installed:
            verified, _ = run_command([spec.name, "--version"], timeout=30)
            message = "terpasang & terverifikasi" if verified else "terpasang, verifikasi gagal"
        else:
            message = f"instalasi gagal: {output[-300:]}"

    if db is not None:
        db.add_audit(
            "tool_provisioned",
            installed or dry_run,
            detail={
                "tool": spec.name,
                "installer": installer,
                "package": package,
                "dry_run": dry_run,
            },
        )

    return ProvisionResult(
        name=spec.name,
        installer=installer,
        package=package,
        install_command=install_command,
        installed=installed,
        verified=verified,
        message=message,
        manifest_path=str(path),
    )


def search_skills(query: str, timeout: int = 60) -> str:
    """Let Hermes search skill registries; returns raw JSON text."""
    if not _QUERY_RE.fullmatch(query):
        raise ProvisionError("query skill tidak valid")
    ok, output = run_command(
        ["hermes", "skills", "search", "--json", "--limit", "5", query],
        timeout=timeout,
    )
    if not ok:
        raise ProvisionError(f"skill search gagal: {output[-200:]}")
    return output
