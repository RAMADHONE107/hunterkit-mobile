"""Autonomous scan loop.

The LLM proposes one action at a time. Authorization and scope are re-checked
in code on every action, so a hallucinated or malicious suggestion cannot
escape the approved target.
"""
from __future__ import annotations

import json

from .guard import check_authorization, scope_summary
from .tools import TOOLS, ToolError, parse_output, run_tool


class ScanDenied(Exception):
    """Raised when a scan request has no valid authorization or is out of scope."""


def build_prompt(host: str, auth: dict, steps: list[dict], step_no: int, max_steps: int) -> str:
    tool_lines = "\n".join(
        f"- {spec.name} [{spec.category}, risk={spec.risk}]" for spec in TOOLS.values()
    )
    history = []
    for index, step in enumerate(steps, 1):
        history.append(
            {
                "step": index,
                "action": step.get("action"),
                "tool": step.get("tool"),
                "ok": step.get("ok"),
                "error": step.get("error"),
                "findings": len(step.get("findings", [])),
            }
        )

    return f"""Kamu adalah orkestrator alat keamanan yang bekerja HANYA pada target teraotorisasi.

ATURAN WAJIB:
- Balas HANYA satu objek JSON. Tanpa markdown, tanpa teks lain.
- Satu keputusan = satu aksi:
  {{"action":"run_tool","tool":"nama_tool","args":{{}},"reason":"alasan singkat"}}
  {{"action":"finish","summary":"ringkasan","findings":[]}}
- Hanya gunakan tool yang ada di daftar.
- args HANYA boleh berisi kunci "wordlist" (string path relatif). Jangan pernah mengirim target/host lewat args.
- Target tidak bisa diubah. Jangan mengusulkan host lain.
- Maksimal {max_steps} langkah. Gunakan "finish" bila cukup.

TARGET (fixed): {host}
SCOPE: {json.dumps(scope_summary(auth))}
LANGKAH: {step_no}/{max_steps}

TOOLS:
{tool_lines}

RIWAYAT:
{json.dumps(history)}
"""


def run_scan(db, target_id: int, provider, runner=run_tool, max_steps: int = 8) -> int:
    allowed, auth_or_reason = check_authorization(db, target_id)
    if not allowed:
        db.add_audit(
            "scan_request",
            False,
            detail={"target_id": target_id, "reason": auth_or_reason},
        )
        raise ScanDenied(auth_or_reason)

    auth = auth_or_reason
    target = db.get_target(target_id)
    host = target["host"]
    scan_id = db.create_scan(target_id, auth["id"])
    db.add_audit(
        "scan_started",
        True,
        scan_id=scan_id,
        detail={"target": host, "program": auth["program"]},
    )

    steps: list[dict] = []
    try:
        for step_no in range(1, max_steps + 1):
            prompt = build_prompt(host, auth, steps, step_no, max_steps)
            decision = provider.decide(prompt)
            action = decision.get("action")

            if action == "run_tool":
                name = decision.get("tool")
                spec = TOOLS.get(name)
                if spec is None:
                    step = {"action": "run_tool", "tool": name, "error": "unknown_tool"}
                    db.add_audit(
                        "tool_call", False, scan_id=scan_id,
                        detail={"tool": name, "reason": "unknown_tool"},
                    )
                else:
                    # Re-check on every single action; never trust the LLM here.
                    still_allowed, reason = check_authorization(db, target_id, host)
                    if not still_allowed:
                        step = {"action": "run_tool", "tool": name, "error": f"denied:{reason}"}
                        db.add_audit(
                            "tool_call", False, scan_id=scan_id,
                            detail={"tool": name, "reason": reason},
                        )
                    else:
                        args = decision.get("args") or {}
                        try:
                            result = runner(spec, host, args)
                            findings = parse_output(spec, result.output) if result.ok else []
                            for finding in findings:
                                db.add_finding(
                                    scan_id,
                                    finding["tool"],
                                    finding["severity"],
                                    finding["title"],
                                    finding["evidence"],
                                )
                            step = {
                                "action": "run_tool",
                                "tool": name,
                                "ok": result.ok,
                                "error": result.error,
                                "command": result.command,
                                "findings": findings,
                            }
                            db.add_audit(
                                "tool_call", result.ok, scan_id=scan_id,
                                detail={
                                    "tool": name,
                                    "command": result.command,
                                    "findings": len(findings),
                                },
                            )
                        except ToolError as exc:
                            step = {"action": "run_tool", "tool": name, "error": str(exc)}
                            db.add_audit(
                                "tool_call", False, scan_id=scan_id,
                                detail={"tool": name, "reason": str(exc)},
                            )

            elif action == "finish":
                step = {
                    "action": "finish",
                    "summary": decision.get("summary", ""),
                    "findings": decision.get("findings", []),
                }
                db.add_audit(
                    "scan_finish", True, scan_id=scan_id,
                    detail={"summary": str(step["summary"])[:200]},
                )
                steps.append(step)
                break

            else:
                step = {"action": "invalid", "error": "invalid_decision", "raw": decision}
                db.add_audit(
                    "decision_invalid", False, scan_id=scan_id,
                    detail={"raw": str(decision)[:300]},
                )

            steps.append(step)
        else:
            db.add_audit("step_limit", False, scan_id=scan_id, detail={"max_steps": max_steps})

        db.finish_scan(scan_id, "done", steps)

    except Exception as exc:
        steps.append({"action": "error", "error": str(exc)})
        db.finish_scan(scan_id, "error", steps)
        db.add_audit("scan_error", False, scan_id=scan_id, detail={"error": str(exc)})
        raise

    return scan_id
