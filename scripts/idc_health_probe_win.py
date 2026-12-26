"""Windows health probe (C213): same JSON shape as idc_health_probe.py, read-only, one PowerShell/CIM call."""
import json, os, platform, subprocess, sys, time
sys.stdout.reconfigure(encoding="utf-8")  # agent reads UTF-8 as is; ANSI would be decoded as OEM

if sys.argv[1:] == ["agents"]:
    # idc_agent_list on Windows: installed AI agents and their versions.
    from idc_desktop_win import agent_command, agent_env, find_agent
    env = agent_env()
    for a in ("codex", "claude", "mcode"):
        p = find_agent(a, env)
        if p:
            try:
                result = subprocess.run(agent_command(p, ["--version"]), env=env, stdin=subprocess.DEVNULL,
                                        capture_output=True, text=True, errors="replace", timeout=4,
                                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                v = (result.stdout.strip() or result.stderr.strip()).splitlines()
            except (OSError, ValueError, subprocess.TimeoutExpired):
                v = []
            print(a, v[0] if v else "")
    sys.exit(0)

PS = r"""
$o=Get-CimInstance Win32_OperatingSystem; $c=Get-CimInstance Win32_Processor | Select-Object -First 1
$d=Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object { @{m=$_.DeviceID;t=$_.Size;f=$_.FreeSpace;fs=$_.FileSystem} }
$b=Get-CimInstance Win32_Battery | ForEach-Object { @{p=$_.EstimatedChargeRemaining;s=$_.BatteryStatus} }
$g=Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name }
$t=try { Get-CimInstance -Namespace root/wmi MSAcpi_ThermalZoneTemperature -ErrorAction Stop | ForEach-Object { [math]::Round($_.CurrentTemperature/10-273.15,1) } } catch { @() }
$sv=Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State='Stopped'" | Select-Object -First 15 | ForEach-Object { $_.Name }
@{name=$o.Caption;ver=$o.Version;boot=$o.LastBootUpTime.ToString("o");tot=$o.TotalVisibleMemorySize;free=$o.FreePhysicalMemory;
  cpu=$c.Name;load=$c.LoadPercentage;disks=@($d);bat=@($b);gpu=@($g);temp=@($t);svc=@($sv)} | ConvertTo-Json -Depth 4 -Compress
"""

out = {"collected_at": int(time.time()), "limits": []}
try:
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                        "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + PS],
                       capture_output=True, timeout=20, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    w = json.loads(r.stdout.decode("utf-8", "replace") or "{}")
except Exception as e:
    w = {}
    out["limits"].append("powershell: " + type(e).__name__)
if w:
    boot = w.get("boot") or ""
    try:
        import datetime
        up = (datetime.datetime.now(datetime.timezone.utc) - datetime.datetime.fromisoformat(boot)).total_seconds()
    except Exception:
        up = 0
    out["os"] = {"name": w.get("name", ""), "kernel": w.get("ver", platform.release()), "hostname": platform.node(), "uptime_hours": round(up / 3600, 1)}
    load = w.get("load") or 0
    out["cpu"] = {"model": (w.get("cpu") or platform.machine()).strip(), "threads": os.cpu_count(), "load_percent": load}
    out["memory"] = {"total_gb": round((w.get("tot") or 0) / 1048576, 1), "available_gb": round((w.get("free") or 0) / 1048576, 1)}
    out["filesystems"] = [{"mount": x["m"], "fstype": x.get("fs"), "size_gb": round((x.get("t") or 0) / 2**30, 1),
                           "free_gb": round((x.get("f") or 0) / 2**30, 1)} for x in w.get("disks") or [] if x.get("t")]
    if w.get("bat"):
        out["batteries"] = [{"capacity_percent": x.get("p"), "status": x.get("s")} for x in w["bat"]]
    if w.get("gpu"):
        out["gpus"] = w["gpu"]
    if w.get("temp"):
        out["temperatures"] = [{"sensor": "acpi", "celsius": t} for t in w["temp"]]
    else:
        out["limits"].append("temperatures: ACPI sensor not readable without admin on this PC")
    out["failed_services"] = w.get("svc") or []
print(json.dumps(out, ensure_ascii=False, separators=(",", ":")))
