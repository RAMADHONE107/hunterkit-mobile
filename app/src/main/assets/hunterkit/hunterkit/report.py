"""Markdown report generation from a completed scan."""
from __future__ import annotations

import json

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _dedupe(findings: list[dict]) -> list[dict]:
    seen: set[tuple[str, str]] = set()
    unique: list[dict] = []
    for finding in findings:
        key = (finding["tool"], finding["title"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return sorted(
        unique,
        key=lambda item: SEVERITY_ORDER.get(item["severity"].lower(), 9),
    )


def render_report(db, scan_id: int) -> str:
    scan = db.get_scan(scan_id)
    if scan is None:
        raise KeyError(f"scan {scan_id} tidak ditemukan")

    target = db.get_target(scan["target_id"]) or {}
    auth = db.one("SELECT * FROM authorizations WHERE id=?", (scan["auth_id"],)) or {}
    findings = _dedupe(db.list_findings(scan_id))
    steps = json.loads(scan["steps"])

    lines = [
        f"# Hunterkit Report — {target.get('host', '?')}",
        "",
        f"- Status: `{scan['status']}`",
        f"- Mulai: {scan['created_at']}",
        f"- Selesai: {scan['finished_at'] or '-'}",
        f"- Program: {auth.get('program', '-')}",
        f"- Diotorisasi oleh: {auth.get('authorized_by', '-')}",
        f"- Referensi: {auth.get('proof_ref', '-') or '-'}",
        "",
        "## Scope",
        "",
        f"- Include: `{auth.get('includes', '[]')}`",
        f"- Exclude: `{auth.get('excludes', '[]')}`",
        f"- Berlaku sampai: {auth.get('valid_until', '-')}",
        "",
        f"## Findings ({len(findings)})",
        "",
    ]

    if findings:
        lines += [
            "| Severity | Tool | Title | Evidence |",
            "| --- | --- | --- | --- |",
        ]
        for finding in findings:
            evidence = finding["evidence"].replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {finding['severity']} | {finding['tool']} | "
                f"{finding['title']} | {evidence} |"
            )
    else:
        lines.append("_Tidak ada finding._")

    lines += ["", "## Agent trace", ""]
    for index, step in enumerate(steps, 1):
        action = step.get("action")
        if action == "run_tool":
            lines.append(
                f"{index}. `{step.get('tool')}` — ok={step.get('ok')} "
                f"findings={len(step.get('findings', []))} "
                f"error={step.get('error') or '-'}"
            )
        elif action == "finish":
            lines.append(f"{index}. finish — {step.get('summary', '')}")
        else:
            lines.append(f"{index}. {action} — {step.get('error', '')}")

    lines += ["", "---", "_Dihasilkan oleh hunterkit. Hanya gunakan pada target teraotorisasi._", ""]
    return "\n".join(lines)
