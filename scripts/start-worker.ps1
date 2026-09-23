$ErrorActionPreference = 'Stop'
$serverRoot = Split-Path $PSScriptRoot -Parent
Set-Location $serverRoot
$pythonPath = Join-Path $serverRoot '.venv/Scripts/python.exe'
if (!(Test-Path -LiteralPath $pythonPath)) { throw '先按 README 创建 .venv 并安装 requirements.lock。' }
& $pythonPath -m honeyagent.worker
exit $LASTEXITCODE
