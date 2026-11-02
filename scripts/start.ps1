$ErrorActionPreference = 'Stop'
$agentRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $agentRoot
if (-not (Test-Path -LiteralPath '.venv/Scripts/python.exe')) { python -m venv .venv }
if (-not (Test-Path -LiteralPath '.local/settings.json')) { & '.venv/Scripts/python.exe' scripts/bootstrap.py }
& '.venv/Scripts/python.exe' -m tracegrid
