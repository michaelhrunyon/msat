#!/bin/bash
# MSAT Qt proof-of-concept launcher — activates the venv and runs
# the PySide6 front end.
set -e
cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
    echo "No virtual environment found. Run ./setup-qt.sh first."
    exit 1
fi

exec .venv/bin/python src/qt_main.py
