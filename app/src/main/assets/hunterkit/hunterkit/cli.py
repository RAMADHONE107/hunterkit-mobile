"""Unified hunterkit command line."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from . import __version__
from .provider import HermesProvider, ProviderError
from .provisioner import ProvisionError, provision, search_skills
from .server import build_db


def cmd_serve(args: argparse.Namespace) -> int:
    from .server import main
    main(["--host", args.host, "--port", str(args.port)])
    return 0


def cmd_copilot(args: argparse.Namespace) -> int:
    from . import copilot
    copilot.start(args.extra)
    return 0


def cmd_provision(args: argparse.Namespace) -> int:
    db = None if args.no_audit else build_db()
    try:
        result = provision(
            args.requirement,
            HermesProvider(),
            db=db,
            dry_run=args.dry_run,
            auto_install=not args.no_install,
        )
    except (ProvisionError, ProviderError) as exc:
        print(f"provision gagal: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result.__dict__, ensure_ascii=False, indent=2))
    return 0 if result.installed or result.dry_run or args.no_install else 1


def cmd_skill_search(args: argparse.Namespace) -> int:
    try:
        print(search_skills(args.query))
    except ProvisionError as exc:
        print(f"skill search gagal: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    from .tools import MANIFEST_DIR, TOOLS, list_tools

    db = build_db()
    print(f"hunterkit {__version__}")
    print(f"python      : {sys.version.split()[0]}")
    print(f"database    : {db.path}")
    print(f"hermes      : {shutil.which('hermes') or 'TIDAK ADA'}")
    print(f"manifests   : {MANIFEST_DIR}")
    print(f"tools       : {len(TOOLS)} terdaftar, "
          f"{sum(1 for t in list_tools() if t['installed'])} ter-install")
    print("provider    : set HUNTER_PROVIDER=hermes|fake; "
          "jika Hermes belum punya key, jalankan 'hermes setup'")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hunterkit", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="jalankan dashboard lokal")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.set_defaults(func=cmd_serve)

    copilot = sub.add_parser("copilot", help="sesi Hermes interaktif dengan skill hunterkit")
    copilot.add_argument("extra", nargs=argparse.REMAINDER)
    copilot.set_defaults(func=cmd_copilot)

    provision_parser = sub.add_parser("provision", help="Hermes riset & pasang tool/skill")
    provision_parser.add_argument("requirement", help="deskripsi kebutuhan, mis. 'fuzz parameter HTTP'")
    provision_parser.add_argument("--dry-run", action="store_true", help="simpan manifest saja")
    provision_parser.add_argument("--no-install", action="store_true", help="butuh persetujuan manual")
    provision_parser.add_argument("--no-audit", action="store_true")
    provision_parser.set_defaults(func=cmd_provision)

    skill_search = sub.add_parser("skill-search", help="cari skill di registry Hermes")
    skill_search.add_argument("query")
    skill_search.set_defaults(func=cmd_skill_search)

    doctor = sub.add_parser("doctor", help="cek environment")
    doctor.set_defaults(func=cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
