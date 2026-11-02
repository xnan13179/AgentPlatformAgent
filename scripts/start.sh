#!/usr/bin/env bash
set -euo pipefail
agent_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$agent_root"
if [[ ! -x .venv/bin/python ]]; then python3 -m venv .venv; fi
if [[ ! -f .local/settings.json ]]; then .venv/bin/python scripts/bootstrap.py; fi
exec .venv/bin/python -m tracegrid
