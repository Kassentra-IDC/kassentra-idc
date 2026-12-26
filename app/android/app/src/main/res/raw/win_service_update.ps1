# C345: "Update the service" on Windows. The app copies the new idc-agent.exe by SFTP and fills in __NAME__ and __SHA__.
$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8
$h="$env:LOCALAPPDATA\KassentraIDC";$new="$h\__NAME__";$sha='__SHA__';$log="$h\state\device.log"
function Say($s){[Console]::Out.WriteLine($s)}
function Healthy{param($n) for($i=0;$i -lt 20;$i++){Start-Sleep 3; if((Get-Content $log -Encoding UTF8 -EA SilentlyContinue | Select-Object -Skip $n) -match 'SHIFT_ACTIVE|WAIT_OWNER_GRANT'){return $true}}; $false}
$task=Get-ScheduledTask -EA SilentlyContinue | Where-Object {@($_.Actions | ForEach-Object {$_.Execute}) -contains "$h\idc-agent.exe"} | Select-Object -First 1
function StopIt{if($task){$task | Stop-ScheduledTask -EA SilentlyContinue}; Start-Sleep 2; Get-Process idc-agent -EA SilentlyContinue | Where-Object {$_.Path -like "$h\*"} | Stop-Process -Force; Start-Sleep 1}
function StartIt{$n=@(Get-Content $log -Encoding UTF8 -EA SilentlyContinue).Count; if($task){$task | Start-ScheduledTask}; Healthy $n}
try{
  if(-not (Test-Path $new) -or (Get-FileHash $new).Hash -ne $sha){Remove-Item $new -Force -EA SilentlyContinue; Say 'ERROR: the copy is damaged'; Say 'RC=5'; return}
  $v=(& $new --version 2>&1 | Out-String).Trim()
  if($LASTEXITCODE -ne 0 -or $v -eq ''){Remove-Item $new -Force; Say 'ERROR: the new service does not start'; Say 'RC=5'; return}
  # Background processes of a running shift = grandchildren of the service process, as on Linux.
  $all=@(Get-CimInstance Win32_Process)
  $main=@($all | Where-Object {$_.Name -eq 'idc-agent.exe' -and $_.CommandLine -match '"? service$'} | ForEach-Object {$_.ProcessId})
  $kids=@($all | Where-Object {$main -contains $_.ParentProcessId -and $_.Name -eq 'idc-agent.exe'} | ForEach-Object {$_.ProcessId})
  $b=@($all | Where-Object {$kids -contains $_.ParentProcessId -and $_.Name -ne 'conhost.exe'}).Count
  if($b -gt 0){Remove-Item $new -Force; Say "DEVICE_BUSY: the shift runs $b background process(es); finish them first."; Say 'RC=3'; return}
  StopIt
  Copy-Item -Force "$h\idc-agent.exe" "$h\idc-agent-previous.exe"
  Move-Item -Force $new "$h\idc-agent.exe"
  if(StartIt){[IO.File]::WriteAllText("$h\VERSION",'__VER__'); Say "UPDATED __VER__"; Say 'RC=0'}
  else{StopIt; Copy-Item -Force "$h\idc-agent-previous.exe" "$h\idc-agent.exe"; if(StartIt){Say 'ERROR: the new service did not start; the previous one is back'; Say 'RC=4'}else{Say 'ERROR: the service does not start; reinstall it'; Say 'RC=6'}}
}catch{Remove-Item $new -Force -EA SilentlyContinue; Say ('ERROR: '+$_.Exception.Message); Say 'RC=1'}
