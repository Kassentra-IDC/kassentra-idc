# Kassentra IDC: device service on Windows for the current user, no admin (C210).
# Pairs the machine with the IDC servers and registers a logon task (RunLevel Limited).
param([string]$Servers)
$ErrorActionPreference = "Stop"
$h = Join-Path $env:LOCALAPPDATA "KassentraIDC"
$conf = Join-Path $h "config"; $state = Join-Path $h "state"
New-Item -ItemType Directory -Force $conf, $state | Out-Null
[IO.File]::WriteAllText((Join-Path $conf "server"), ($Servers -replace ",", "`n") + "`n")
$py = (Get-Command python.exe).Source; $pyw = (Get-Command pythonw.exe).Source
$pair = Join-Path $h "scripts\sites_device_pairing.py"; $id = Join-Path $conf "identity.json"
if (-not (Test-Path $id)) { & $py $pair prepare $id }
"" | & $py $pair request $id
& $py $pair show-code $id
$log = Join-Path $state "device.log"
$code = "import sys,runpy;sys.argv=[r'$h\scripts\idc-device.py'];sys.stdout=sys.stderr=open(r'$log','a',encoding='utf-8',buffering=1);runpy.run_path(sys.argv[0],run_name='__main__')"
$action = New-ScheduledTaskAction -Execute $pyw -Argument ('-c "' + $code + '"') -WorkingDirectory $h
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $me
$principal = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName "KassentraIDC" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName "KassentraIDC"
Start-Sleep 6
"TASK " + (Get-ScheduledTask -TaskName "KassentraIDC").State
if (Test-Path $log) { Get-Content $log -Tail 5 -Encoding UTF8 }
