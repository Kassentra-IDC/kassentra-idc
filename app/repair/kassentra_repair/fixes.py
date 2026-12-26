from dataclasses import dataclass
import json
from .runtime import ROOT, execute, require, Error, platform


@dataclass(frozen=True)
class Fix:
    os: str
    area: str
    title: str
    en: str
    read: object = None
    write: object = None
    value: str = ""
    allowed: tuple = ()
    needs: tuple = ()
    risk: str = "medium"


PURGE = "linux_expire"
FIX = {
    PURGE: Fix(
        "linux",
        "quarantine",
        "Удалить из карантина без возврата",
        "Permanently delete from quarantine",
        risk="high",
    )
}
for group, ru, en in [
    ("temporary", "временный файл Kassentra", "Kassentra temporary file"),
    ("packages", "пакет из кэша APT", "cached APT package"),
    ("thumbnails", "кэш миниатюры", "cached thumbnail"),
]:
    FIX["linux_" + group] = Fix(
        "linux",
        "space",
        "В карантин на 7 дней: " + ru,
        "Quarantine for 7 days: " + en,
        needs=("admin",) if group == "packages" else (),
        risk="high",
    )
for service in ("pipewire", "wireplumber", "pulseaudio"):
    FIX["linux_" + service] = Fix(
        "linux",
        "audio",
        "Запустить " + service,
        "Start " + service,
        [
            "systemctl",
            "--user",
            "show",
            "--property=ActiveState",
            "--value",
            service + ".service",
        ],
        ["systemctl", "--user", "{value}", service + ".service"],
        "active",
        ("inactive", "active"),
    )
for name, schema, key, value, allowed, area, ru, en in [
    (
        "idle",
        "desktop.session",
        "idle-delay",
        "uint32 0",
        tuple("uint32 " + str(i) for i in (0, 60, 120, 180, 300, 600, 900, 1800, 3600)),
        "power",
        "Отключить простой GNOME",
        "Disable GNOME idle timer",
    ),
    (
        "animation",
        "desktop.interface",
        "enable-animations",
        "false",
        ("true", "false"),
        "gpu",
        "Отключить анимации GNOME",
        "Disable GNOME animations",
    ),
    (
        "mouse",
        "desktop.peripherals.mouse",
        "accel-profile",
        "'flat'",
        ("'default'", "'adaptive'", "'flat'"),
        "usb",
        "Отключить ускорение мыши",
        "Disable mouse acceleration",
    ),
    (
        "touchpad",
        "desktop.peripherals.touchpad",
        "send-events",
        "'enabled'",
        ("'enabled'", "'disabled'", "'disabled-on-external-mouse'"),
        "usb",
        "Включить тачпад",
        "Enable touchpad",
    ),
]:
    FIX["linux_" + name] = Fix(
        "linux",
        area,
        ru,
        en,
        ["gsettings", "get", "org.gnome." + schema, key],
        ["gsettings", "set", "org.gnome." + schema, key, "{value}"],
        value,
        allowed,
        risk="low",
    )
for name, key, desired, values, area, ru, en in [
    (
        "brightness",
        "system screen_brightness_mode",
        "1",
        ("0", "1"),
        "battery",
        "Включить автояркость",
        "Enable adaptive brightness",
    ),
    (
        "timeout",
        "system screen_off_timeout",
        "30000",
        tuple(
            map(str, (15000, 30000, 60000, 120000, 300000, 600000, 1800000, 2147483647))
        ),
        "battery",
        "Гасить экран через 30 секунд",
        "Set screen timeout to 30 seconds",
    ),
    (
        "rotation",
        "system accelerometer_rotation",
        "1",
        ("0", "1"),
        "display",
        "Включить поворот экрана",
        "Enable auto rotation",
    ),
    (
        "sound",
        "system sound_effects_enabled",
        "0",
        ("0", "1"),
        "audio",
        "Отключить звуки касаний",
        "Disable touch sounds",
    ),
    (
        "animation",
        "global animator_duration_scale",
        "0",
        ("0", "0.0", "0.5", "1", "1.0", "1.5", "2.0", "5.0", "10.0"),
        "gpu",
        "Отключить анимации",
        "Disable animations",
    ),
    (
        "saver",
        "global low_power",
        "1",
        ("0", "1"),
        "battery",
        "Включить экономию энергии",
        "Enable battery saver",
    ),
]:
    FIX["android_" + name] = Fix(
        "android",
        area,
        ru,
        en,
        ["settings", "get", *key.split()],
        ["settings", "put", *key.split(), "{value}"],
        desired,
        values,
        risk="low",
    )
for name, key, area, ru, en in [
    (
        "usb",
        "SUB_USB USBSELECTIVE",
        "usb",
        "Отключить выборочную приостановку USB от сети",
        "Disable USB selective suspend on AC",
    ),
    (
        "wifi",
        "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a",
        "wifi",
        "Отключить экономию Wi-Fi от сети",
        "Disable Wi-Fi power saving on AC",
    ),
    (
        "pcie",
        "SUB_PCIEXPRESS ASPM",
        "gpu",
        "Отключить экономию PCIe от сети",
        "Disable PCIe power saving on AC",
    ),
]:
    FIX["windows_power_" + name] = Fix(
        "windows",
        area,
        ru,
        en,
        "$v=@(powercfg /query SCHEME_CURRENT "
        + key
        + " | Select-String '0x[0-9a-fA-F]{8}');if($v.Count -lt 2){throw 'missing'};[Convert]::ToInt32($v[-2].Matches[0].Value.Substring(2),16)",
        "powercfg /setacvalueindex SCHEME_CURRENT "
        + key
        + " {value};if($LASTEXITCODE){throw 'failed'};powercfg /setactive SCHEME_CURRENT;if($LASTEXITCODE){throw 'failed'}",
        "0",
        ("0", "1", "2", "3"),
        ("network",) if name == "wifi" else (),
    )
for name in ("Spooler", "Audiosrv"):
    FIX["windows_" + name.lower()] = Fix(
        "windows",
        "services",
        "Запустить " + name,
        "Start " + name,
        "(Get-Service " + name + ").Status.ToString()",
        "{value}-Service " + name,
        "Running",
        ("Running", "Stopped"),
        ("admin",),
        "high",
    )

# Only the canonical enabled OneDrive entry is supported. Other binary
# layouts, policy-controlled entries and missing values are left untouched.
startup = r"$key='HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run';"
FIX["windows_onedrive_startup"] = Fix(
    "windows",
    "startup",
    "Отключить автозапуск OneDrive",
    "Disable OneDrive startup",
    startup
    + "[BitConverter]::ToString((Get-ItemPropertyValue -LiteralPath $key -Name OneDrive))",
    startup
    + "[byte[]]$v='{value}'.Split('-') | ForEach-Object {[Convert]::ToByte($_,16)};Set-ItemProperty -LiteralPath $key -Name OneDrive -Value $v",
    "03" + "-00" * 11,
    ("02" + "-00" * 11, "03" + "-00" * 11),
    risk="high",
)
FIX["linux_wifi_power"] = Fix(
    "linux",
    "wifi",
    "Отключить энергосбережение wlan0",
    "Disable wlan0 power saving",
    ["iw", "dev", "wlan0", "get", "power_save"],
    ["iw", "dev", "wlan0", "set", "power_save", "{value}"],
    "Power save: off",
    ("Power save: off", "Power save: on"),
    ("admin", "network"),
    "high",
)


FIX["android_haptic"] = Fix(
    "android",
    "battery",
    "Отключить виброотклик",
    "Disable haptic feedback",
    ["settings", "get", "system", "haptic_feedback_enabled"],
    ["settings", "put", "system", "haptic_feedback_enabled", "{value}"],
    "0",
    ("0", "1"),
    risk="low",
)
FIX["android_window"] = Fix(
    "android",
    "gpu",
    "Отключить анимацию окон",
    "Disable window animation",
    ["settings", "get", "global", "window_animation_scale"],
    ["settings", "put", "global", "window_animation_scale", "{value}"],
    "0",
    ("0", "0.0", "0.5", "1", "1.0", "1.5", "2.0", "5.0", "10.0"),
    risk="low",
)


def quarantine(t, k, action, item="", case=""):
    require(k in FIX and k != PURGE and FIX[k].read is None and platform(t) == "linux")
    script = (ROOT / "kassentra_repair/quarantine.py").read_text()
    data = json.loads(
        execute(t, ["python3", "-I", "-c", script, action, k.split("_")[1], item, case])
    )
    if action == "list":
        import re

        require(type(data) == list and len(data) <= 50)
        for r in data:
            require(
                set(r) == {"item", "bytes"}
                and re.fullmatch("[0-9a-f]{24}", r["item"])
                and type(r["bytes"]) == int
                and r["bytes"] >= 0
            )
    else:
        require(type(data) == bool)
    return data


def snapshot(t, k, params, cid):
    f = FIX[k]
    require(platform(t) == f.os)
    if not f.read:
        require(params in quarantine(t, k, "list"), "changed")
        return "present"
    val = execute(t, f.read)
    require(val in f.allowed, "no_snapshot")
    require(val != f.value, "already_set")
    return val


def write(t, k, params, cid, old, undo=False):
    f = FIX[k]
    require(platform(t) == f.os)
    if not f.read:
        item = params["item"]
        if undo and params in quarantine(t, k, "list"):
            return
        require(quarantine(t, k, "restore" if undo else "move", item, cid), "changed")
        return
    require(old in f.allowed, "no_snapshot")
    current = execute(t, f.read)
    if undo and current == old:
        return
    require(current == (f.value if undo else old), "changed")
    value = old if undo else f.value
    if k == "linux_wifi_power":
        value = value.split()[-1]
    if k.startswith("windows_") and f.area == "services":
        value = {"Stopped": "Stop", "Running": "Start"}[value]
    if k.startswith("linux_") and f.area == "audio":
        value = {"inactive": "stop", "active": "start"}[value]
    cmd = (
        f.write.replace("{value}", value)
        if isinstance(f.write, str)
        else [value if a == "{value}" else a for a in f.write]
    )
    execute(t, cmd, 10)


def verify(t, k, params, cid, old, undo=False):
    f = FIX[k]
    if f.read:
        ok = execute(t, f.read) == (old if undo else f.value)
    elif undo:
        ok = params in quarantine(t, k, "list")
    else:
        ok = quarantine(t, k, "check", params["item"], cid)
    if not ok:
        raise Error("verification_failed")


def context(t, k):
    if not k.startswith("windows_power_"):
        return ""
    import re

    scheme = execute(t, "powercfg /getactivescheme")
    guid = re.search(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", scheme, re.I)
    require(guid, "no_snapshot")
    return guid[0].lower()


def bound(t, k, expected):
    current = context(t, k)
    require(current == expected, "changed")
    return dict(t, scheme=current) if current else t
