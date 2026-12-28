"""Only numeric facts, bounded enumerations and anonymous topology leave parsers."""

import re
import json
import shlex
import time
from .runtime import clean, execute, platform, require, Error


def count(key):
    return lambda s: {key: len(s.splitlines())}


def number(key, pattern=r"(-?\d+(?:\.\d+)?)", factor=1):
    def parse(s):
        m = re.search(pattern, s, re.I | re.M)
        return {key: round(float(m[1]) * factor, 2)} if m else {}

    return parse


def fields(**kw):
    return lambda s: {
        k: v for key, pattern in kw.items() for k, v in number(key, pattern)(s).items()
    }


def mem(s):
    d = fields(total=r"MemTotal:\s+(\d+)", available=r"MemAvailable:\s+(\d+)")(s)
    return {
        "free_pct": round(100 * d["available"] / d["total"]),
        "total_mb": d["total"] // 1024,
    }


def boot(s):
    d = {}
    for val, stage in re.findall(
        r"([\d.minsh ]+)\s+\((firmware|loader|kernel|initrd|userspace)\)", s
    ):
        d[stage + "_s"] = round(
            sum(
                float(n) * {"min": 60, "s": 1, "ms": 0.001, "h": 3600}[unit]
                for n, unit in re.findall(r"([\d.]+)(min|ms|h|s)", val)
            ),
            3,
        )
    return d


def temp(s):
    values = [
        float(v)
        for v in re.findall(r"temp\d+_input:\s*([\d.]+)", s)
        if 0 < float(v) < 150
    ]
    return {"temp_c": max(values)} if values else {}


def usb(s):
    rows = []
    bus = 0
    for line in s.splitlines():
        m = re.search(r"(Bus|Port) (\d+).*?Class=([^,]+).*?, ([\d.]+)M", line)
        if m:
            if m[1] == "Bus":
                bus = int(m[2])
            rows.append(
                {
                    "bus": bus,
                    "port": int(m[2]),
                    "depth": line.find("|") + 1,
                    "mbps": float(m[4]),
                    "class": m[3]
                    if m[3]
                    in (
                        "root_hub",
                        "Hub",
                        "Human Interface Device",
                        "Mass Storage",
                        "Video",
                        "Audio",
                        "Wireless",
                    )
                    else "other",
                }
            )
    return {
        "tree": rows[:80],
        "controllers": sum(r["class"] == "root_hub" for r in rows),
    }


def wifi(s):
    ch = {}
    d = {}
    for line in s.splitlines():
        row = line.split(":")
        if len(row) == 5 and row[1].isdigit():
            ch[row[1]] = ch.get(row[1], 0) + 1
            if row[0] == "*":
                d = fields(
                    channel=r"^\*:(\d+)",
                    signal_pct=r"^\*:\d+:(\d+)",
                    mhz=r"(\d+) MHz",
                    mbps=r":(\d+) Mbit",
                )(line)
    return dict(d, channels=ch) if ch else {}


def sysnet(s):
    return {"links_up": s.splitlines().count("up")} if s else {}


def smart(s):
    d = json.loads(s)
    return {"healthy": int(d["smart_status"]["passed"])}


def sizes(s):
    return {
        "largest_kb": sorted([int(x.split()[0]) for x in s.splitlines()], reverse=True)[
            :6
        ]
    }


def disk(s):
    return {"used_pct": max(map(int, re.findall(r"\b(\d+)%", s)))}


def android_cache(s):
    a = {}
    for k, v in re.findall(r"^(App Sizes|Cache Sizes):\s*\[([\d, ]+)\]", s, re.M):
        a[k.split()[0].lower() + "_mb"] = [
            round(n / 1048576) for n in sorted(map(int, v.split(",")), reverse=True)[:5]
        ]
    return a


def coldboot(s):
    """Boots where the firmware handed over no ready screen, and boots that ended without a shutdown.

    A boot with both looks like the "stuck on the boot logo" case: the system ran, the picture did not change.
    """
    rows = [tuple(map(int, x.split())) for x in s.splitlines() if x.strip()]
    rows = [r for r in rows if len(r) == 3]
    # f is -2 when this user may not read the system journal: neither the start nor the end can be judged
    seen = [r for r in rows if r[1] != -2]
    if rows and not seen:
        return {"journal_access": 0}
    rows = seen
    # f is -1 when the start of that boot is no longer in the journal: nothing can be said about it
    nofb = [b for b, f, e in rows if f == 0]
    unclean = [b for b, f, e in rows if b != 0 and e == 0]
    return {
        "boots_checked": len(rows),
        "boots_unknown": sum(1 for b, f, e in rows if f < 0),
        "no_framebuffer": len(nofb),
        "unclean_ends": len(unclean),
        "suspect_hangs": len(set(nofb) & set(unclean)),
    }


def radio(s):
    return {
        "enabled": int(bool(re.search("Powered: yes|enabled: true|state: ON", s, re.I)))
    }


# (area, fixed command, projection)
L = {
    "release": (
        "version",
        "cat /etc/os-release",
        fields(major=r'^VERSION_ID="?(\d+)', minor=r'^VERSION_ID="?\d+\.(\d+)'),
    ),
    "boot": ("boot", "systemd-analyze time", boot),
    "history": ("boot", "journalctl --list-boots --no-pager -q", count("boots")),
    "coldboot": ("boot", "sh -c " + json.dumps('for b in -5 -4 -3 -2 -1 0; do journalctl -q -b "$b" -n 1 --no-pager >/dev/null 2>&1 || continue; k=$(journalctl -q -k -b "$b" --no-pager -o cat 2>/dev/null | head -n 2500); if printf "%s\\n" "$k" | head -n 20 | grep -q "Linux version"; then f=$(printf "%s\\n" "$k" | grep -c -m1 -E "EFI VGA frame buffer|efifb: showing|simpledrm"); elif [ -z "$k" ]; then f=-2; else f=-1; fi; e=$(journalctl -q -b "$b" --no-pager -o cat -n 400 2>/dev/null | grep -c -m1 -E "systemd-shutdown|Reached target (Shutdown|System Shutdown|Power-Off|System Power Off|Reboot|System Reboot|Halt)|System is (powering|rebooting)"); echo "$b $f $e"; done'), coldboot),
    "previous": (
        "boot",
        "journalctl -q -b -1 -p err -n 100 --no-pager",
        count("errors"),
    ),
    "kernel": (
        "drivers",
        "journalctl -q -k -p warning -n 100 --no-pager",
        count("warnings"),
    ),
    "services": (
        "services",
        "systemctl --failed --no-legend --no-pager",
        count("failed"),
    ),
    "disks": (
        "disk",
        "lsblk -bdn -o TYPE,SIZE,ROTA",
        lambda s: {
            "disk_gb": [int(v) // 10**9 for v in re.findall(r"^disk\s+(\d+)", s, re.M)]
        },
    ),
    "smart": ("smart", "smartctl -H -j /dev/sda", smart),
    "space": ("space", "df -Pk /", disk),
    "folders": ("space", "du -kx --max-depth=1 /var/cache", sizes),
    "ram": ("memory", "cat /proc/meminfo", mem),
    "thermal": ("temperature", "sensors -u", temp),
    "load": ("load", "cat /proc/loadavg", number("load_1m")),
    "usb": ("usb", "lsusb -t", usb),
    "pci": (
        "gpu",
        "lspci -nnk",
        lambda s: {
            "adapters": len(
                re.findall("VGA compatible|3D controller|Display controller", s)
            ),
            "drivers": re.findall(
                r"Kernel driver in use: (amdgpu|i915|nouveau|nvidia|xe|radeon)\b", s
            ),
        },
    ),
    "wifi": (
        "wifi",
        "nmcli -t -f IN-USE,CHAN,SIGNAL,FREQ,RATE device wifi list --rescan no",
        wifi,
    ),
    "link": (
        "network",
        "ip -j link show",
        lambda s: {"links_up": sum(x["operstate"] == "UP" for x in json.loads(s))},
    ),
    "bluetooth": ("bluetooth", "bluetoothctl show", radio),
    "audio": ("audio", "pactl list short sinks", count("sinks")),
    "updates": (
        "updates",
        "apt -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= list --upgradable",
        lambda s: {"updates": s.count("[upgradable")},
    ),
    "battery": (
        "battery",
        "cat /sys/class/power_supply/BAT0/capacity",
        number("charge_pct"),
    ),
}
W = {
    "release": ("version", "[Environment]::OSVersion.Version.Build", number("build")),
    "startup": (
        "startup",
        "@(Get-CimInstance Win32_StartupCommand).Count",
        number("entries"),
    ),
    "services": (
        "services",
        "@(Get-CimInstance Win32_Service | Where-Object {$_.StartMode -eq 'Auto' -and $_.State -eq 'Stopped'}).Count",
        number("failed"),
    ),
    "space": (
        "space",
        "$d=Get-PSDrive C;[int](100*$d.Used/($d.Free+$d.Used))",
        number("used_pct"),
    ),
    "temp": (
        "space",
        "[long]((Get-ChildItem $env:TEMP -File | Measure-Object Length -Sum).Sum/1MB)",
        number("temp_mb"),
    ),
    "disks": (
        "disk",
        "@(Get-PhysicalDisk | Where-Object HealthStatus -ne Healthy).Count",
        number("unhealthy"),
    ),
    "smart": (
        "smart",
        'Get-PhysicalDisk | Get-StorageReliabilityCounter | ForEach-Object {"temp=$($_.Temperature) wear=$($_.Wear)"}',
        fields(temp_c=r"temp=(\d+)", wear_pct=r"wear=(\d+)"),
    ),
    "events": (
        "boot",
        "@(Get-WinEvent -FilterHashtable @{LogName='System';Level=2;StartTime=(Get-Date).AddDays(-1)} -MaxEvents 100 -ErrorAction SilentlyContinue).Count",
        number("errors"),
    ),
    "drivers": (
        "drivers",
        "@(Get-PnpDevice -PresentOnly | Where-Object Status -ne OK).Count",
        number("failed"),
    ),
    "usb": (
        "usb",
        'Get-CimInstance Win32_USBController | ForEach-Object {"controller=$(@(Get-CimAssociatedInstance -InputObject $_ -Association Win32_USBControllerDevice).Count)"}',
        lambda s: {
            "devices_per_controller": list(map(int, re.findall(r"controller=(\d+)", s)))
        },
    ),
    "wifi": (
        "wifi",
        "netsh wlan show interfaces",
        fields(
            signal_pct=r"(?:Signal|Сигнал)\s*:\s*(\d+)",
            channel=r"(?:Channel|Канал)\s*:\s*(\d+)",
            mbps=r"Receive rate.*?:\s*(\d+)",
        ),
    ),
    "channels": (
        "wifi",
        "netsh wlan show networks mode=bssid",
        lambda s: {
            "channels": list(map(int, re.findall(r"(?:Channel|Канал)\s*:\s*(\d+)", s)))[
                :80
            ]
        },
    ),
    "bluetooth": (
        "bluetooth",
        "@(Get-PnpDevice -Class Bluetooth -PresentOnly).Count",
        number("devices"),
    ),
    "energy": (
        "power",
        "powercfg /getactivescheme",
        lambda s: {"balanced": int("381b4222" in s)},
    ),
    "updates": (
        "updates",
        "$u=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher();$u.Online=$false;$r=$u.Search('IsInstalled=0').Updates;$r.Count;"
        "$r | Select-Object -First 40 | ForEach-Object {$(if($_.MsrcSeverity){'S'}else{'-'})+'|'+$_.Title}",
        number("updates"),
    ),
    "thermal": (
        "temperature",
        "Get-CimInstance -Namespace root/wmi MSAcpi_ThermalZoneTemperature | Select-Object -ExpandProperty CurrentTemperature",
        lambda s: {"temp_c": round(float(s.split()[0]) / 10 - 273.15, 1)},
    ),
    "ram": (
        "memory",
        "$m=Get-CimInstance Win32_OperatingSystem;[int](100*$m.FreePhysicalMemory/$m.TotalVisibleMemorySize)",
        number("free_pct"),
    ),
    "load": (
        "load",
        "(Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average",
        number("cpu_pct"),
    ),
    "link": (
        "network",
        "@(Get-NetAdapter | Where-Object Status -eq Up).Count",
        number("links_up"),
    ),
}
A = {
    "release": ("version", "getprop ro.build.version.sdk", number("sdk")),
    "battery": (
        "battery",
        "dumpsys battery",
        fields(
            charge_pct=r"level: (\d+)",
            health=r"health: (\d+)",
            temp_tenths=r"temperature: (\d+)",
        ),
    ),
    "space": ("space", "df -k /data", disk),
    "apps": ("space", "dumpsys diskstats", android_cache),
    "wake": ("power", "dumpsys power", fields(wakelocks=r"Wake Locks: size=(\d+)")),
    "thermal": (
        "temperature",
        "dumpsys thermalservice",
        fields(severity=r"Thermal Status: (\d+)"),
    ),
    "wifi": (
        "wifi",
        "cmd wifi status",
        fields(
            rssi=r"RSSI: (-?\d+)", mbps=r"Link speed: (\d+)", mhz=r"Frequency: (\d+)"
        ),
    ),
    "bluetooth": ("bluetooth", "dumpsys bluetooth_manager", radio),
    "ram": ("memory", "cat /proc/meminfo", mem),
    "load": ("load", "cat /proc/loadavg", number("load_1m")),
    "link": ("network", "ip route", lambda s: {"links_up": s.count("default via")}),
    "updates": (
        "updates",
        "getprop ro.build.version.security_patch",
        fields(year=r"^(\d{4})", month=r"^\d+-(\d+)"),
    ),
}
L.update(
    {
        "uptime": ("boot", "cat /proc/uptime", number("uptime_s")),
        "swap": (
            "memory",
            "cat /proc/meminfo",
            fields(swap_kb=r"SwapTotal:\s+(\d+)", free_swap_kb=r"SwapFree:\s+(\d+)"),
        ),
        "cores": ("load", "getconf _NPROCESSORS_ONLN", number("cores")),
        "clock": (
            "boot",
            "timedatectl show -p NTPSynchronized --value",
            lambda s: {"synchronized": int(s == "yes")} if s in ("yes", "no") else {},
        ),
        "input": (
            "usb",
            "cat /proc/bus/input/devices",
            lambda s: {
                "keyboards": len(re.findall(r"^H:.*kbd", s, re.M)),
                "pointers": len(re.findall(r"^H:.*mouse", s, re.M)),
            },
        ),
    }
)
W.update(
    {
        "printers": (
            "services",
            "@(Get-CimInstance Win32_Printer | Where-Object WorkOffline).Count",
            number("offline"),
        ),
        "display": (
            "display",
            "@(Get-CimInstance Win32_DesktopMonitor).Count",
            number("monitors"),
        ),
        "uptime": (
            "boot",
            "[int]((Get-Date)-(Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalSeconds",
            number("uptime_s"),
        ),
    }
)
A.update(
    {
        "display": (
            "display",
            "wm size",
            fields(width=r"Physical size: (\d+)", height=r"Physical size: \d+x(\d+)"),
        ),
        "backlight": (
            "battery",
            "settings get system screen_brightness",
            number("brightness"),
        ),
        "usb": (
            "usb",
            "dumpsys usb",
            lambda s: (
                {"connected": int(bool(re.search("connected[=: ]+true", s, re.I)))}
                if "connected" in s
                else {}
            ),
        ),
        "audio": (
            "audio",
            "dumpsys audio",
            lambda s: (
                {"muted": len(re.findall(r"Muted: true", s))} if "Muted:" in s else {}
            ),
        ),
    }
)
PROBES = {
    os + "_" + k: (os, area, cmd, fn)
    for os, group in zip(("linux", "windows", "android"), (L, W, A))
    for k, (area, cmd, fn) in group.items()
}


# Names and texts for the screen of the quick check only. Facts stay numeric: they may reach the planner, details never do.
DETAIL_MAX = 40
LOG_LINES = 5
# A few error lines in the log of the previous boot are ordinary; many of them are worth a look.
ERRORS_WARN = 10


def update(name, old, new, security):
    return {"kind": "update", "name": name[:120], "from": old[:60], "to": new[:60], "security": security}


def apt_details(s):
    return [
        update(m[1], m[4], m[3], "-security" in m[2])
        for m in re.finditer(r"^([\w.+-]+)/(\S+) (\S+) \S+ \[upgradable from: ([^\]\s]+)\]", s, re.M)
    ]


def pacman_details(s):
    return [
        update(m[1], m[2], m[3], False)
        for m in re.finditer(r"^([\w.+@-]+) (\S+) -> (\S+)", s, re.M)
    ]


def windows_details(s):
    return [
        update(re.sub(r"[\x00-\x1f]", "", m[2]).strip(), "", "", m[1] == "S")
        for m in re.finditer(r"^([S-])\|(.+)$", s, re.M)
    ]


def log_details(s):
    rows = []
    for m in re.finditer(r"^(\w{3} +\d+ \d\d:\d\d):\d\d \S+ ([^\s:\[]+)[^:]*: (.+)$", s, re.M):
        row = (m[1], clean(m[2]), clean(m[3])[:200])
        # the same message again: keep the last one
        rows = [r for r in rows if r[1:] != row[1:]] + [row]
    return [{"kind": "log", "text": f"{when} · {who}: {text}"} for when, who, text in rows[-LOG_LINES:]]


DETAILS = {
    "linux_updates": apt_details,
    "windows_updates": windows_details,
    "linux_previous": log_details,
}
APT_COMMAND = "sudo apt update && sudo apt upgrade"


def severity(d):
    if d.get("timeout") or d.get("invalid_output"):
        return "unknown"
    if not d or not any(v is not None and v != [] for v in d.values()):
        return "unknown"
    if (
        d.get("healthy") == 0
        or d.get("unhealthy")
        or d.get("temp_c", 0) >= 95
        or d.get("used_pct", 0) >= 95
        or d.get("severity", 0) >= 4
    ):
        return "bad"
    if (
        any(d.get(k) for k in ("failed", "warnings", "updates", "suspect_hangs"))
        or d.get("errors", 0) >= ERRORS_WARN
        or d.get("links_up") == 0
        or d.get("signal_pct", 100) < 35
        or d.get("charge_pct", 100) < 15
        or d.get("free_pct", 100) < 10
        or d.get("temp_c", 0) >= 80
        or d.get("used_pct", 0) >= 85
        or d.get("rssi", 0) < -75
        or d.get("health", 2) != 2
        or d.get("temp_tenths", 0) > 450
        or d.get("cpu_pct", 0) > 90
    ):
        return "warn"
    return "ok"


def wireless(t):
    """Signal from the kernel. Some drivers answer -256 for a moment instead of a level: that is not a signal."""
    for attempt in range(3):
        if attempt:
            time.sleep(0.4)
        d = fields(rssi=r"^\s*[^:]+:\s+\d+\s+[.\d]+\s+(-?\d+)")(
            execute(t, ["cat", "/proc/net/wireless"], 2)
        )
        if not d or d["rssi"] > -120:
            return d
    return {}


def probe(t, k, detail=False):
    os, area, cmd, parse = PROBES[k]
    require(platform(t) == os, "wrong_platform")
    facts = {}
    raw = ""
    describe = DETAILS.get(k)
    try:
        if os == "linux":
            if k == "linux_updates" and t["kind"] == "steamos":
                cmd, parse = "pacman -Qu", count("updates")
                describe = pacman_details
            if k == "linux_smart":
                devices = execute(t, ["lsblk", "-dn", "-o", "NAME,TYPE"], 2)
                dev = next(
                    n
                    for n in re.findall(r"^(\w+)\s+disk$", devices, re.M)
                    if re.fullmatch(r"sd[a-z]+|nvme\d+n\d+|mmcblk\d+", n)
                )
                cmd = "smartctl -H -j /dev/" + dev
        if k == "linux_link":
            try:
                facts = parse(execute(t, shlex.split(cmd), 2))
            except Error:
                facts = sysnet(
                    execute(t, ["sh", "-c", "cat /sys/class/net/*/operstate"], 2)
                )
        elif k == "linux_folders":
            # Limit the scan to readable cache directories. Do not descend into home directories.
            facts = parse(
                execute(
                    t,
                    [
                        "sh",
                        "-c",
                        'for d in /var/cache/*; do if [ -d "$d" ] && [ -r "$d" ] && [ -x "$d" ]; then du -ksx "$d" 2>/dev/null || :; fi; done',
                    ],
                    3,
                )
            )
        elif k == "linux_coldboot":
            facts = parse(execute(t, ["sh", "-c", json.loads(cmd[6:])], 10))
        elif k == "linux_wifi":
            try:
                facts = parse(execute(t, shlex.split(cmd), 2))
            except Error:
                facts = wireless(t)
        else:
            raw = execute(
                t,
                cmd if os == "windows" else shlex.split(cmd),
                3,
                smart_status=k == "linux_smart",
            )
            facts = parse(raw)
    except Error as exc:
        if str(exc) == "timeout":
            facts = {"timeout": True}
    except (
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        ZeroDivisionError,
        OverflowError,
    ):
        facts = {"invalid_output": True}
    except StopIteration:
        pass
    status = severity(facts)
    extra = {}
    if detail and describe:
        items = describe(raw)[:DETAIL_MAX]
        if items:
            extra["details"] = items
            if describe is apt_details:
                extra["command"] = APT_COMMAND
    return dict(
        area=area,
        status=status,
        title_key="repair_" + area,
        facts=facts,
        advice_key="repair_" + area + "_" + status,
        skill=k,
        **extra,
    )
