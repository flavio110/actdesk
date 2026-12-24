# Install ActDesk Agent on this Windows PC -- run ONCE, as your regular user.
#
# What it does:
#   1. Creates %LOCALAPPDATA%\ActDesk with a Python venv and the dependencies
#      (mcp<2, psutil, uvicorn).
#   2. Copies the agent (actdesk_agent.py) from this package.
#   3. Generates the access token ON THIS MACHINE and stores it encrypted
#      (Windows DPAPI, current user) in token.dpapi -- the token never leaves
#      this PC in plain text. It is shown ONCE at the end of this wizard:
#      save it in your password manager.
#   4. Writes the launcher Start-ActDesk.ps1 (decrypts the token in memory,
#      starts the agent with the settings you choose below).
#   5. Optionally registers a logon scheduled task (hidden window) and
#      starts the agent right away.
#   6. Self-test: calls GET /health and prints the MCP client configuration.
#
# Safe defaults: binds to 127.0.0.1 (this PC only). For remote access from
# your phone/other PCs, choose the Tailscale option and use YOUR tailnet --
# never expose ActDesk directly to the public internet.

$ErrorActionPreference = "Stop"
$Base = Join-Path $env:LOCALAPPDATA "ActDesk"
$Pkg  = $PSScriptRoot

Write-Host "== ActDesk installer ==" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $Base | Out-Null
Copy-Item (Join-Path $Pkg "..\core\actdesk_agent.py") $Base -Force
Copy-Item (Join-Path $Pkg "..\core\requirements.txt") $Base -Force

# --- Python venv + dependencies ---
$py = $null
foreach ($cand in @("py", "python")) {
    if (Get-Command $cand -ErrorAction SilentlyContinue) { $py = $cand; break }
}
if (-not $py) { throw "Python 3.11+ not found. Install it from https://www.python.org and re-run." }
if (-not (Test-Path "$Base\.venv")) {
    if ($py -eq "py") { & py -3 -m venv "$Base\.venv" } else { & python -m venv "$Base\.venv" }
}
& "$Base\.venv\Scripts\pip.exe" install -q -r "$Base\requirements.txt"
Write-Host "Dependencies installed."

# --- token: generated and sealed on this machine (DPAPI, current user) ---
$tokenFile = Join-Path $Base "token.dpapi"
$freshToken = $null
if (-not (Test-Path $tokenFile)) {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $freshToken = [Convert]::ToBase64String($bytes)
    $sealed = ConvertFrom-SecureString (ConvertTo-SecureString $freshToken -AsPlainText -Force)
    Set-Content $tokenFile $sealed
    Write-Host "Access token generated and sealed in token.dpapi (DPAPI)."
} else {
    Write-Host "Existing token.dpapi kept (delete it and re-run to rotate the token)."
}

# --- first-run wizard: listen address + roots ---
Write-Host ""
Write-Host "Where should ActDesk listen?"
Write-Host "  [1] This PC only (127.0.0.1) -- safest, for an AI client on this same PC"
Write-Host "  [2] Tailscale (100.x) -- reach it from your phone/other PCs on YOUR tailnet"
$choice = Read-Host "Choose 1 or 2 (default 1)"
$hostIp = "127.0.0.1"
if ($choice -eq "2") {
    $tsIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
             Where-Object { $_.IPAddress -like "100.*" } | Select-Object -First 1).IPAddress
    if (-not $tsIp) { throw "No 100.x address found -- is Tailscale running on this PC?" }
    $hostIp = $tsIp
}
$port = 8877
$roots = Read-Host "Folders the agent may access (semicolon-separated; empty = your user folder)"
if (-not $roots) { $roots = $env:USERPROFILE }

# --- launcher ---
$launcher = @"
`$sealed = Get-Content "$Base\token.dpapi"
`$sec = ConvertTo-SecureString `$sealed
`$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR(`$sec)
`$env:ACTDESK_TOKEN = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto(`$bstr)
`$env:ACTDESK_TRANSPORT = "streamable-http"
`$env:ACTDESK_HOST = "$hostIp"
`$env:ACTDESK_PORT = "$port"
`$env:ACTDESK_ROOTS = "$roots"
`$env:ACTDESK_AUDIT_LOG = "$Base\audit.log"
& "$Base\.venv\Scripts\python.exe" "$Base\actdesk_agent.py"
"@
Set-Content (Join-Path $Base "Start-ActDesk.ps1") $launcher

# --- optional logon task (hidden) + start now ---
$auto = Read-Host "Start ActDesk automatically at sign-in? (Y/n)"
if ($auto -ne "n") {
    $action  = New-ScheduledTaskAction -Execute "powershell.exe" `
        -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Base\Start-ActDesk.ps1`""
    $trigger = New-ScheduledTaskTrigger -AtLogOn
    Register-ScheduledTask -TaskName "ActDesk" -Action $action -Trigger $trigger -Force | Out-Null
    Start-ScheduledTask -TaskName "ActDesk"
} else {
    Start-Process powershell.exe -WindowStyle Hidden `
        -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$Base\Start-ActDesk.ps1`""
}
Start-Sleep -Seconds 5

# --- self-test + hand-off ---
try {
    $h = Invoke-RestMethod -Uri "http://$hostIp`:$port/health" -TimeoutSec 10
    Write-Host ""
    Write-Host "ActDesk is UP: $($h.status) -- service $($h.service) v$($h.version)" -ForegroundColor Green
} catch {
    Write-Host "Self-test could not reach /health yet. Check $Base\audit.log and try starting again." -ForegroundColor Yellow
}
Write-Host ""
Write-Host "Endpoint:  http://$hostIp`:$port/mcp"
if ($freshToken) {
    Write-Host ""
    Write-Host "*** YOUR ACCESS TOKEN (shown ONCE -- save it in your password manager) ***" -ForegroundColor Yellow
    Write-Host $freshToken
    Write-Host "*** Paste it in your MCP client config and in the ActDesk phone app (PWA). ***" -ForegroundColor Yellow
} else {
    Write-Host "Token: unchanged (stored sealed in token.dpapi; the launcher reads it in memory)."
}
Write-Host ""
Write-Host "MCP client config (example):"
Write-Host "  { ""mcpServers"": { ""actdesk"": { ""url"": ""http://$hostIp`:$port/mcp"", ""headers"": { ""Authorization"": ""Bearer <YOUR TOKEN>"" } } } }"
Write-Host "Phone app (PWA): https://actdesk.pages.dev/app -- pair it with the endpoint + token above (same network/tailnet)."
Write-Host "Audit log: $Base\audit.log"
