#!/bin/bash
# MSAT Qt proof-of-concept setup — macOS (also works on Linux for
# testing). Creates a virtual environment and installs the Qt
# front end's dependencies. The Tk app's ./setup.sh is unaffected.
set -e
cd "$(dirname "$0")"

echo "== MSAT Qt proof-of-concept setup =="

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 was not found. Install Python 3.11+ first"
    echo "(python.org installer or Homebrew: brew install python)."
    exit 1
fi

if [ ! -d ".venv" ]; then
    echo "Creating virtual environment (.venv)..."
    python3 -m venv .venv
else
    echo "Virtual environment already exists."
fi

echo "Installing dependencies..."
.venv/bin/pip install --upgrade pip -q
.venv/bin/pip install -r requirements-qt.txt

echo
echo "Setup complete. Run the proof of concept with:"
echo "  ./run-qt.sh"
