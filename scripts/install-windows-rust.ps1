# Kassentra IDC: device service on Windows for the current user, no admin (C210).
# Pairs the machine with the IDC servers and registers a logon task (RunLevel Limited).
param([Parameter(Mandatory)][string]$Servers)
$ErrorActionPreference = "Stop"
$h = Join-Path $env:LOCALAPPDATA "KassentraIDC"
$agent = Join-Path $h "idc-agent.exe"
if (-not (Test-Path -LiteralPath $agent -PathType Leaf)) { throw "Missing idc-agent.exe" }
$conf = Join-Path $h "config"; $state = Join-Path $h "state"
New-Item -ItemType Directory -Force $conf, $state | Out-Null
[IO.File]::WriteAllText((Join-Path $conf "server"), ($Servers -replace ",", "`n") + "`n")
$id = Join-Path $conf "identity.json"
if (-not (Test-Path -LiteralPath $id)) {
    & $agent pair prepare $id
    if ($LASTEXITCODE -ne 0) { throw "Pair preparation failed" }
}
"" | & $agent pair request $id
if ($LASTEXITCODE -ne 0) { throw "Pair request failed" }
# Display the code only on explicit user request outside installation logs.
"View the pairing code locally with idc-agent.exe pair show-code <identity.json>"
$action = New-ScheduledTaskAction -Execute $agent -Argument "service" -WorkingDirectory $h
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $me
$principal = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName "KassentraIDC" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName "KassentraIDC"
Start-Sleep 6
"TASK " + (Get-ScheduledTask -TaskName "KassentraIDC").State
