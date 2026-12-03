#!/usr/bin/env bash
# Run the O-2 packaging tests on Linux so the Linux-only gates (systemd-analyze verify,
# bash -n) actually execute. Uses a throwaway venv for pytest; the application itself is the
# checkout under /mnt/c/Radix (runtime deps are not imported by these tests except chain/store,
# which are pure Python + cryptography, already present in /opt/radix/.venv -- so use that
# interpreter's site-packages by installing pytest into a venv that inherits? Simplest: install
# both pytest and the runtime pins into the throwaway venv.
set -euo pipefail
VENV=/tmp/o2-testvenv
if [[ ! -x "$VENV/bin/python" ]]; then
    python3 -m venv "$VENV"
    "$VENV/bin/pip" install -q --upgrade pip
    "$VENV/bin/pip" install -q --only-binary=:all: \
        -r /mnt/c/Radix/packaging/requirements/runtime.lock pytest==9.1.1
fi
cd /mnt/c/Radix
"$VENV/bin/python" -m pytest -q tests/test_packaging.py -o addopts="" "$@"
