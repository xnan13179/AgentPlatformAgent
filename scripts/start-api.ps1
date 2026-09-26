param([int]$Port = 8000, [string]$AllowedCidrs = '')
$ErrorActionPreference = 'Stop'
$serverRoot = Split-Path $PSScriptRoot -Parent
Set-Location $serverRoot
if ($AllowedCidrs) { $env:HONEYAGENT_ALLOWED_CIDRS = $AllowedCidrs }
$pythonPath = Join-Path $serverRoot '.venv/Scripts/python.exe'
if (!(Test-Path -LiteralPath $pythonPath)) { throw '先按 README 创建 .venv 并安装 requirements.lock。' }
New-Item -ItemType Directory -Path '.local' -Force | Out-Null
if (!$env:HONEYAGENT_DEV_TOKEN) {
    $tokenPath = Join-Path $serverRoot '.local/dev-token.txt'
    if (!(Test-Path -LiteralPath $tokenPath)) {
        $tokenBytes = New-Object byte[] 32
        $random = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $random.GetBytes($tokenBytes) } finally { $random.Dispose() }
        [Convert]::ToBase64String($tokenBytes) | Set-Content -LiteralPath $tokenPath -Encoding utf8
    }
    $env:HONEYAGENT_DEV_TOKEN = (Get-Content -LiteralPath $tokenPath -Raw).Trim()
    Write-Host '本机开发令牌位于 .local/dev-token.txt，仅填写到客户端，不要提交 Git。'
}
& $pythonPath -m uvicorn honeyagent.app:create_app --factory --host 127.0.0.1 --port $Port
exit $LASTEXITCODE
