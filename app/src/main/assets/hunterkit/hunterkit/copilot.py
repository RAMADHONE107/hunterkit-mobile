"""Interactive Hermes co-pilot seeded with hunterkit context."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

SOURCE_SKILL = Path(__file__).resolve().parent.parent / "hermes-skill" / "SKILL.md"


def skill_path() -> Path:
    return Path(os.environ.get("HERMES_HOME", str(Path.home() / ".hermes"))) / "skills" / "hunterkit" / "SKILL.md"


def install_skill() -> Path:
    """Copy the hunterkit skill into Hermes' user skill directory."""
    target = skill_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(SOURCE_SKILL, target)
    return target


def start(extra_args: list[str] | None = None) -> None:
    """Hand the terminal over to Hermes with the hunterkit skill preloaded."""
    skill = install_skill()
    print(f"[hunterkit] skill terpasang: {skill}")
    command = ["hermes", "chat", "-s", "hunterkit"] + (extra_args or [])
    try:
        raise SystemExit(subprocess.call(command))
    except FileNotFoundError as exc:
        raise SystemExit(f"hermes tidak ditemukan di PATH: {exc}") from exc
