#!/usr/bin/env bash
set -euo pipefail
agent_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$agent_root"
if [[ ! -x .venv/bin/python ]]; then python3 -m venv .venv; fi
if [[ ! -f .local/worker.json ]]; then echo 'Provision this collector in the control center and save .local/worker.json first.' >&2; exit 1; fi
exec .venv/bin/python -m tracegrid
