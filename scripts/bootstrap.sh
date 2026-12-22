#!/usr/bin/env bash
# Install pinned dependencies. Uses an active virtualenv if present; otherwise asks pip for a user install.
set -euo pipefail
cd "$(dirname "$0")/.."
REQ=backend/requirements.lock
if [ -n "${VIRTUAL_ENV:-}" ]; then
  python3 -m pip install -r "$REQ"
else
  echo "No virtualenv active. Recommended: python3 -m venv .venv && source .venv/bin/activate && make bootstrap"
  python3 -m pip install --user -r "$REQ" || python3 -m pip install --break-system-packages -r "$REQ"
fi
mkdir -p var && chmod 700 var
echo "bootstrap complete"
