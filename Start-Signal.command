#!/bin/sh
cd "$(dirname "$0")" || exit 1
if ! command -v python3 >/dev/null 2>&1; then echo "Signal needs Python 3. Get it from https://www.python.org/downloads/ and try again."; read -r _; exit 1; fi
exec python3 signal_desktop.py
