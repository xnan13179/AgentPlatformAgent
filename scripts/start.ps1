$ErrorActionPreference = 'Stop'
$agentRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $agentRoot
if (-not (Test-Path -LiteralPath '.venv/Scripts/python.exe')) { python -m venv .venv }
if (-not (Test-Path -LiteralPath '.local/worker.json')) { throw '请先在控制中心登记采集点，并将生成的专属配置保存为 .local/worker.json。' }
& '.venv/Scripts/python.exe' -m tracegrid
