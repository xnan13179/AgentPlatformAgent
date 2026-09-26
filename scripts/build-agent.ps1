$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$localGo = Join-Path $root '.local/tools/go/bin/go.exe'
$goCommand = Get-Command go -ErrorAction SilentlyContinue
if ($goCommand) { $goExe = $goCommand.Source }
elseif (Test-Path -LiteralPath $localGo) { $goExe = $localGo }
else { throw 'Install Go 1.27.1 or newer before building the Agent.' }
$output = Join-Path $root '.local/agent-release/honeyagent-agent.exe'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $output) | Out-Null
Push-Location (Join-Path $root 'agent')
$previousGoOs, $previousGoArch, $previousCgo = $env:GOOS, $env:GOARCH, $env:CGO_ENABLED
try {
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    & $goExe build -trimpath -o $output .
    if ($LASTEXITCODE -ne 0) { throw 'Agent build failed.' }
    Get-FileHash -LiteralPath $output -Algorithm SHA256
} finally {
    $env:GOOS, $env:GOARCH, $env:CGO_ENABLED = $previousGoOs, $previousGoArch, $previousCgo
    Pop-Location
}
