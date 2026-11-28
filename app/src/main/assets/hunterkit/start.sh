#!/bin/sh
# HunterKit — jalankan dari Terminal DI DALAM APK (Ubuntu proot), bukan Termux.
set -eu
cd "$(dirname "$0")"

# Hermes dipasang app di venv ini. Aktifkan kalau ada supaya provider AI ketemu.
if [ -f /root/home/hermes-agent/.venv/bin/activate ]; then
  . /root/home/hermes-agent/.venv/bin/activate
fi

export HUNTERKIT_DB="$PWD/hunterkit.db"
export HUNTERKIT_MANIFESTS="$PWD/manifests"

MODE="${1:-serve}"
case "$MODE" in
  serve)     exec python3 -m hunterkit.cli serve --host 127.0.0.1 --port 8765 ;;
  copilot)   exec python3 -m hunterkit.cli copilot ;;
  doctor)    exec python3 -m hunterkit.cli doctor ;;
  provision) shift; exec python3 -m hunterkit.cli provision "$@" ;;
  *) echo "Usage: sh start.sh serve|copilot|doctor|provision" >&2; exit 2 ;;
esac
