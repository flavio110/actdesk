# Remove ActDesk from this PC: stops the agent, removes the logon task
# and deletes %LOCALAPPDATA%\ActDesk (including the sealed token and logs).
$ErrorActionPreference = "SilentlyContinue"
$Base = Join-Path $env:LOCALAPPDATA "ActDesk"
Stop-ScheduledTask -TaskName "ActDesk"
Unregister-ScheduledTask -TaskName "ActDesk" -Confirm:$false
Get-CimInstance Win32_Process |
    Where-Object { $_.CommandLine -like "*actdesk_agent.py*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Start-Sleep -Seconds 1
Remove-Item $Base -Recurse -Force
Write-Host "ActDesk removed."
