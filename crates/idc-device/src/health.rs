//! System health snapshot (MiniMax). Same JSON shape as scripts/idc_health_probe.py (Linux)
//! and scripts/idc_health_probe_win.py (Windows): os, cpu, memory, filesystems, temperatures,
//! batteries, gpus, failed_services, limits.
//!
//! Linux reads /proc and /sys and calls df, systemctl, journalctl, smartctl and lspci.
//! Windows asks PowerShell/CIM once (the same script as the Python probe) and parses
//! the JSON answer. Only measurements are reported; what cannot be read is listed in limits.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use crate::platform::Os;

/// The result of a child process: the exit code (None on timeout or spawn error),
/// stdout and stderr.
#[derive(Clone, Debug, Default)]
pub struct CommandOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// The sources of the snapshot. The tests replace the real system with a fixture.
pub trait SystemProbe {
    /// The content of a file, without the surrounding whitespace.
    fn read_text(&self, path: &str) -> Option<String>;
    /// The sorted names of the entries of a directory.
    fn list_dir(&self, path: &str) -> Vec<String>;
    /// The full path of a program in PATH.
    fn which(&self, program: &str) -> Option<String>;
    /// Runs a program and waits at most the given time.
    fn run(&self, argv: &[&str], timeout: Duration) -> CommandOutput;
    /// The number of the processors.
    fn cpu_count(&self) -> usize;
    /// The current time in unix seconds.
    fn now_unix(&self) -> i64;
    /// The host name.
    fn hostname(&self) -> String;
    /// The kernel release.
    fn kernel_release(&self) -> String;
    /// The machine architecture.
    fn machine(&self) -> String;
}

/// The real system.
pub struct RealProbe;

impl SystemProbe for RealProbe {
    fn read_text(&self, path: &str) -> Option<String> {
        fs::read_to_string(path)
            .ok()
            .map(|text| text.trim().to_string())
    }

    fn list_dir(&self, path: &str) -> Vec<String> {
        let mut names: Vec<String> = match fs::read_dir(path) {
            Ok(entries) => entries
                .flatten()
                .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
                .collect(),
            Err(_) => Vec::new(),
        };
        names.sort();
        names
    }

    fn which(&self, program: &str) -> Option<String> {
        let path = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join(program);
            if is_executable(&candidate) {
                return Some(candidate.to_string_lossy().to_string());
            }
        }
        None
    }

    fn run(&self, argv: &[&str], timeout: Duration) -> CommandOutput {
        run_capture(argv, timeout)
    }

    fn cpu_count(&self) -> usize {
        std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1)
    }

    fn now_unix(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|since| since.as_secs() as i64)
            .unwrap_or(0)
    }

    fn hostname(&self) -> String {
        fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|name| name.trim().to_string())
            .unwrap_or_else(|_| "localhost".to_string())
    }

    fn kernel_release(&self) -> String {
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|name| name.trim().to_string())
            .unwrap_or_default()
    }

    fn machine(&self) -> String {
        std::env::consts::ARCH.to_string()
    }
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// Runs a program, reads its output and stops it after the timeout.
pub fn run_capture(argv: &[&str], timeout: Duration) -> CommandOutput {
    run_capture_raw(argv, None, timeout)
}

/// run_capture with a tail that cmd.exe must get as it is: the quotes of a .cmd shim
/// are already in place, and the usual escaping of arguments would break them.
pub fn run_capture_raw(argv: &[&str], raw: Option<&str>, timeout: Duration) -> CommandOutput {
    let Some(program) = argv.first() else {
        return CommandOutput::default();
    };
    let mut command = Command::new(program);
    command
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        // The service has no console: without CREATE_NO_WINDOW a window would flash.
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
        command.env_remove("PSModulePath");
        if let Some(raw) = raw {
            command.raw_arg(raw);
        }
    }
    #[cfg(not(windows))]
    if let Some(raw) = raw {
        command.arg(raw);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            return CommandOutput {
                code: None,
                stdout: String::new(),
                stderr: format!("OSError: {err}"),
            }
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(mut stream) = stdout {
            let _ = stream.read_to_end(&mut buffer);
        }
        buffer
    });
    let err_handle = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(mut stream) = stderr {
            let _ = stream.read_to_end(&mut buffer);
        }
        buffer
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break None,
        }
    };
    let stdout = String::from_utf8_lossy(&out_handle.join().unwrap_or_default()).to_string();
    let stderr = String::from_utf8_lossy(&err_handle.join().unwrap_or_default()).to_string();
    let code = status.and_then(|status| status.code());
    let stderr = if code.is_none() && stderr.is_empty() {
        "TimeoutExpired".to_string()
    } else {
        stderr
    };
    CommandOutput {
        code,
        stdout,
        stderr,
    }
}

/// The health snapshot of this machine.
pub fn snapshot() -> Value {
    match Os::current() {
        Os::Linux => snapshot_with(&RealProbe),
        Os::Windows => windows_snapshot_with(&RealProbe),
    }
}

/// The health snapshot of the Linux machine: /proc, /sys and a few read-only commands.
pub fn snapshot_with(probe: &dyn SystemProbe) -> Value {
    let mut out: Map<String, Value> = Map::new();
    let mut limits: Vec<String> = Vec::new();
    out.insert("collected_at".to_string(), json!(probe.now_unix()));

    // os
    let os_release = probe.read_text("/etc/os-release").unwrap_or_default();
    let mut pretty_name = String::new();
    for line in os_release.lines() {
        if let Some((key, value)) = line.split_once('=') {
            if key == "PRETTY_NAME" {
                pretty_name = value.trim().trim_matches('"').to_string();
            }
        }
    }
    let uptime = probe
        .read_text("/proc/uptime")
        .and_then(|text| {
            text.split_whitespace()
                .next()
                .and_then(|value| value.parse::<f64>().ok())
        })
        .unwrap_or(0.0);
    out.insert(
        "os".to_string(),
        json!({
            "name": pretty_name,
            "kernel": probe.kernel_release(),
            "hostname": probe.hostname(),
            "uptime_hours": round(uptime / 3600.0, 1),
        }),
    );

    // cpu
    let cpuinfo = probe.read_text("/proc/cpuinfo").unwrap_or_default();
    let model = cpuinfo
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.trim() == "model name" {
                Some(value.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| probe.machine());
    let loadavg = probe
        .read_text("/proc/loadavg")
        .unwrap_or_else(|| "0 0 0".to_string());
    let mut load: Vec<f64> = loadavg
        .split_whitespace()
        .take(3)
        .map(|value| value.parse::<f64>().unwrap_or(0.0))
        .collect();
    while load.len() < 3 {
        load.push(0.0);
    }
    out.insert(
        "cpu".to_string(),
        json!({
            "model": model,
            "threads": probe.cpu_count(),
            "load_1_5_15": load,
        }),
    );

    // memory
    let meminfo = probe.read_text("/proc/meminfo").unwrap_or_default();
    let mut memory: BTreeMap<&str, u64> = BTreeMap::new();
    for line in meminfo.lines() {
        if let Some((key, value)) = line.split_once(':') {
            if let Some(first) = value.split_whitespace().next() {
                if let Ok(number) = first.parse::<u64>() {
                    memory.insert(key, number);
                }
            }
        }
    }
    if !memory.is_empty() {
        let total = memory.get("MemTotal").copied().unwrap_or(0);
        let available = memory.get("MemAvailable").copied().unwrap_or(0);
        let swap_total = memory.get("SwapTotal").copied().unwrap_or(0);
        let swap_free = memory.get("SwapFree").copied().unwrap_or(0);
        out.insert(
            "memory".to_string(),
            json!({
                "total_gb": round(total as f64 / 1048576.0, 1),
                "available_gb": round(available as f64 / 1048576.0, 1),
                "swap_used_gb": round(swap_total.saturating_sub(swap_free) as f64 / 1048576.0, 2),
            }),
        );
    }

    // temperatures
    let mut temperatures: Vec<Value> = Vec::new();
    for hwmon in probe.list_dir("/sys/class/hwmon") {
        if !hwmon.starts_with("hwmon") {
            continue;
        }
        let dir = format!("/sys/class/hwmon/{hwmon}");
        let chip = probe
            .read_text(&format!("{dir}/name"))
            .unwrap_or_else(|| "hwmon".to_string());
        for entry in probe.list_dir(&dir) {
            if !entry.starts_with("temp") || !entry.ends_with("_input") {
                continue;
            }
            let Some(value) = probe.read_text(&format!("{dir}/{entry}")) else {
                continue;
            };
            if value.is_empty()
                || !value
                    .trim_start_matches('-')
                    .chars()
                    .all(|c| c.is_ascii_digit())
            {
                continue;
            }
            let base = format!("{dir}/{}", entry.trim_end_matches("_input"));
            let label = probe
                .read_text(&format!("{base}_label"))
                .unwrap_or_else(|| base.rsplit('/').next().unwrap_or(&base).to_string());
            let mut item = Map::new();
            item.insert("sensor".to_string(), json!(chip));
            item.insert("label".to_string(), json!(label));
            item.insert(
                "celsius".to_string(),
                json!(round(value.parse::<f64>().unwrap_or(0.0) / 1000.0, 1)),
            );
            if let Some(critical) = probe.read_text(&format!("{base}_crit")) {
                if !critical.is_empty() && critical.chars().all(|c| c.is_ascii_digit()) {
                    item.insert(
                        "critical".to_string(),
                        json!(round(critical.parse::<f64>().unwrap_or(0.0) / 1000.0, 1)),
                    );
                }
            }
            temperatures.push(Value::Object(item));
        }
    }
    if temperatures.is_empty() {
        for zone in probe.list_dir("/sys/class/thermal") {
            if !zone.starts_with("thermal_zone") {
                continue;
            }
            let Some(value) = probe.read_text(&format!("/sys/class/thermal/{zone}/temp")) else {
                continue;
            };
            if value.is_empty() || !value.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let sensor = probe
                .read_text(&format!("/sys/class/thermal/{zone}/type"))
                .unwrap_or_else(|| "zone".to_string());
            temperatures.push(json!({
                "sensor": sensor,
                "label": zone,
                "celsius": round(value.parse::<f64>().unwrap_or(0.0) / 1000.0, 1),
            }));
            break;
        }
    }
    out.insert(
        "temperatures".to_string(),
        json!(temperatures
            .iter()
            .take(24)
            .cloned()
            .collect::<Vec<Value>>()),
    );
    if temperatures.is_empty() {
        limits.push("no temperature sensors visible to this user".to_string());
    }

    // fans
    let mut fans: Vec<Value> = Vec::new();
    for hwmon in probe.list_dir("/sys/class/hwmon") {
        if !hwmon.starts_with("hwmon") {
            continue;
        }
        let dir = format!("/sys/class/hwmon/{hwmon}");
        for entry in probe.list_dir(&dir) {
            if !entry.starts_with("fan") || !entry.ends_with("_input") {
                continue;
            }
            let Some(value) = probe.read_text(&format!("{dir}/{entry}")) else {
                continue;
            };
            if value.is_empty() || !value.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let sensor = probe
                .read_text(&format!("{dir}/name"))
                .unwrap_or_else(|| "hwmon".to_string());
            fans.push(json!({
                "sensor": sensor,
                "rpm": value.parse::<u64>().unwrap_or(0),
            }));
        }
    }
    if !fans.is_empty() {
        out.insert(
            "fans".to_string(),
            json!(fans.iter().take(12).cloned().collect::<Vec<Value>>()),
        );
    }

    // filesystems
    let df = probe.run(
        &[
            "df", "-PT", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "overlay", "-x",
            "efivarfs",
        ],
        Duration::from_secs(4),
    );
    let mut disks: Vec<Value> = Vec::new();
    for line in df.stdout.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 7 && parts[0].starts_with("/dev/") {
            let total = parts[2].parse::<u64>().unwrap_or(0) * 1024;
            disks.push(json!({
                "device": parts[0],
                "fs": parts[1],
                "mount": parts[6],
                "size_gb": round(total as f64 / 1e9, 1),
                "used_pct": parts[5].trim_end_matches('%').parse::<u64>().ok(),
            }));
        }
    }
    out.insert(
        "filesystems".to_string(),
        json!(disks.iter().take(16).cloned().collect::<Vec<Value>>()),
    );

    // block devices
    let mut blocks: Vec<Value> = Vec::new();
    for name in probe.list_dir("/sys/block") {
        if name.starts_with("loop")
            || name.starts_with("ram")
            || name.starts_with("zram")
            || name.starts_with("dm-")
        {
            continue;
        }
        let base = format!("/sys/block/{name}");
        let model = probe
            .read_text(&format!("{base}/device/model"))
            .unwrap_or_default();
        let size = probe
            .read_text(&format!("{base}/size"))
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let rotational = probe
            .read_text(&format!("{base}/queue/rotational"))
            .as_deref()
            == Some("1");
        let state = probe
            .read_text(&format!("{base}/device/state"))
            .unwrap_or_default();
        blocks.push(json!({
            "name": name,
            "model": model,
            "size_gb": round(size as f64 * 512.0 / 1e9, 1),
            "rotational": rotational,
            "state": state,
        }));
    }

    // smart
    match probe.which("smartctl") {
        Some(smartctl) => {
            for block in blocks.iter_mut().take(8) {
                let Some(name) = block.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let device = format!("/dev/{name}");
                let result = probe.run(
                    &[smartctl.as_str(), "-H", "-j", device.as_str()],
                    Duration::from_secs(4),
                );
                match serde_json::from_str::<Value>(&result.stdout) {
                    Ok(report) => {
                        let passed = report
                            .get("smart_status")
                            .and_then(|status| status.get("passed"));
                        match passed {
                            Some(value) => {
                                if let Some(object) = block.as_object_mut() {
                                    object.insert("smart_passed".to_string(), value.clone());
                                }
                            }
                            None => {
                                if result.stdout.contains("Permission")
                                    || result.stderr.to_lowercase().contains("permission")
                                    || result.code == Some(2)
                                {
                                    push_limit(&mut limits, "smart needs root");
                                }
                            }
                        }
                    }
                    Err(_) => push_limit(&mut limits, "smart needs root"),
                }
            }
        }
        None => limits.push("smartctl not installed".to_string()),
    }
    out.insert("block_devices".to_string(), json!(blocks));

    // failed services
    let failed = |user: bool| -> Option<Vec<String>> {
        let argv: Vec<&str> = if user {
            vec![
                "systemctl",
                "--user",
                "--failed",
                "--no-legend",
                "--plain",
                "--no-pager",
            ]
        } else {
            vec![
                "systemctl",
                "--failed",
                "--no-legend",
                "--plain",
                "--no-pager",
            ]
        };
        let result = probe.run(&argv, Duration::from_secs(4));
        result.code.map(|_| {
            result
                .stdout
                .lines()
                .filter(|line| !line.trim().is_empty())
                .filter_map(|line| line.split_whitespace().next().map(str::to_string))
                .take(20)
                .collect()
        })
    };
    out.insert(
        "failed_services".to_string(),
        json!({"system": failed(false), "user": failed(true)}),
    );

    // journal
    let journal = probe.run(
        &[
            "journalctl",
            "-p",
            "3",
            "-b",
            "--no-pager",
            "-o",
            "short-iso",
            "-n",
            "15",
            "-q",
        ],
        Duration::from_secs(6),
    );
    if journal.code == Some(0) {
        let lines: Vec<String> = journal
            .stdout
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| line.chars().take(200).collect())
            .collect();
        out.insert("journal_errors_this_boot".to_string(), json!(lines));
        if lines.is_empty() {
            limits.push(
                "journal: no errors visible (system journal may need the adm/systemd-journal group)"
                    .to_string(),
            );
        }
    } else {
        limits.push("journal not readable".to_string());
    }

    // batteries
    let mut batteries: Vec<Value> = Vec::new();
    for name in probe.list_dir("/sys/class/power_supply") {
        let base = format!("/sys/class/power_supply/{name}");
        if probe.read_text(&format!("{base}/type")).as_deref() != Some("Battery") {
            continue;
        }
        let capacity = probe
            .read_text(&format!("{base}/capacity"))
            .and_then(|value| value.trim().parse::<i64>().ok())
            .unwrap_or(0);
        let status = probe
            .read_text(&format!("{base}/status"))
            .unwrap_or_default();
        batteries.push(json!({
            "name": name,
            "capacity_pct": capacity,
            "status": status,
        }));
    }
    if !batteries.is_empty() {
        out.insert("batteries".to_string(), json!(batteries));
    }

    // gpus
    if probe.which("lspci").is_some() {
        let lspci = probe.run(&["lspci", "-mm"], Duration::from_secs(4));
        let mut gpus: Vec<String> = Vec::new();
        for line in lspci.stdout.lines() {
            if !(line.contains("\"VGA") || line.contains("\"3D") || line.contains("\"Display")) {
                continue;
            }
            let parts: Vec<&str> = line.split('"').collect();
            if parts.len() > 5 {
                gpus.push(parts[5].to_string());
            }
        }
        if !gpus.is_empty() {
            out.insert("gpus".to_string(), json!(gpus));
        }
    }

    out.insert("limits".to_string(), json!(limits));
    Value::Object(out)
}

/// The health snapshot of the Windows machine: one PowerShell/CIM call.
pub fn windows_snapshot_with(probe: &dyn SystemProbe) -> Value {
    let mut out: Map<String, Value> = Map::new();
    let mut limits: Vec<String> = Vec::new();
    out.insert("collected_at".to_string(), json!(probe.now_unix()));

    let encoded = base64_encode(&utf16le(WINDOWS_SCRIPT));
    let result = probe.run(
        &[
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            &encoded,
        ],
        Duration::from_secs(20),
    );
    let report = match serde_json::from_str::<Value>(result.stdout.trim()) {
        Ok(value) if value.is_object() && !value.as_object().map(Map::is_empty).unwrap_or(true) => {
            Some(value)
        }
        Ok(_) => None,
        Err(_) => None,
    };
    let Some(report) = report else {
        let reason = if result.code.is_none() {
            "TimeoutExpired"
        } else if result.stderr.starts_with("OSError") {
            "OSError"
        } else {
            "JSONDecodeError"
        };
        limits.push(format!("powershell: {reason}"));
        out.insert("limits".to_string(), json!(limits));
        return Value::Object(out);
    };

    let boot = report
        .get("boot")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let uptime = match parse_iso8601(&boot) {
        Some(boot) => (probe.now_unix() - boot).max(0) as f64,
        None => 0.0,
    };
    out.insert(
        "os".to_string(),
        json!({
            "name": report.get("name").and_then(Value::as_str).unwrap_or(""),
            "kernel": report
                .get("ver")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| probe.kernel_release()),
            "hostname": probe.hostname(),
            "uptime_hours": round(uptime / 3600.0, 1),
        }),
    );

    // The load keeps the type of the answer of PowerShell (an integer there).
    let load = match report.get("load") {
        Some(value) if value.as_f64().unwrap_or(0.0) != 0.0 => value.clone(),
        _ => json!(0),
    };
    out.insert(
        "cpu".to_string(),
        json!({
            "model": report
                .get("cpu")
                .and_then(Value::as_str)
                .unwrap_or(&probe.machine())
                .trim(),
            "threads": probe.cpu_count(),
            "load_percent": load,
        }),
    );

    let total = report.get("tot").and_then(Value::as_f64).unwrap_or(0.0);
    let free = report.get("free").and_then(Value::as_f64).unwrap_or(0.0);
    out.insert(
        "memory".to_string(),
        json!({
            "total_gb": round(total / 1048576.0, 1),
            "available_gb": round(free / 1048576.0, 1),
        }),
    );

    let filesystems: Vec<Value> = report
        .get("disks")
        .and_then(Value::as_array)
        .map(|disks| {
            disks
                .iter()
                .filter(|disk| disk.get("t").and_then(Value::as_f64).unwrap_or(0.0) > 0.0)
                .map(|disk| {
                    json!({
                        "mount": disk.get("m").cloned().unwrap_or(Value::Null),
                        "fstype": disk.get("fs").cloned().unwrap_or(Value::Null),
                        "size_gb": round(disk.get("t").and_then(Value::as_f64).unwrap_or(0.0) / 1073741824.0, 1),
                        "free_gb": round(disk.get("f").and_then(Value::as_f64).unwrap_or(0.0) / 1073741824.0, 1),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    out.insert("filesystems".to_string(), json!(filesystems));

    if let Some(batteries) = report.get("bat").and_then(Value::as_array) {
        if !batteries.is_empty() {
            let list: Vec<Value> = batteries
                .iter()
                .map(|battery| {
                    json!({
                        "capacity_percent": battery.get("p").cloned().unwrap_or(Value::Null),
                        "status": battery.get("s").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect();
            out.insert("batteries".to_string(), json!(list));
        }
    }

    if let Some(gpus) = report.get("gpu").and_then(Value::as_array) {
        if !gpus.is_empty() {
            out.insert("gpus".to_string(), json!(gpus));
        }
    }

    match report.get("temp").and_then(Value::as_array) {
        Some(temps) if !temps.is_empty() => {
            let list: Vec<Value> = temps
                .iter()
                .map(|temp| json!({"sensor": "acpi", "celsius": temp}))
                .collect();
            out.insert("temperatures".to_string(), json!(list));
        }
        _ => limits
            .push("temperatures: ACPI sensor not readable without admin on this PC".to_string()),
    }

    out.insert(
        "failed_services".to_string(),
        json!(report
            .get("svc")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()),
    );
    out.insert("limits".to_string(), json!(limits));
    Value::Object(out)
}

/// The PowerShell/CIM script of the Windows probe (the same as the Python probe).
pub const WINDOWS_SCRIPT: &str = r#"[Console]::OutputEncoding=[Text.Encoding]::UTF8;
$o=Get-CimInstance Win32_OperatingSystem; $c=Get-CimInstance Win32_Processor | Select-Object -First 1
$d=Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object { @{m=$_.DeviceID;t=$_.Size;f=$_.FreeSpace;fs=$_.FileSystem} }
$b=Get-CimInstance Win32_Battery | ForEach-Object { @{p=$_.EstimatedChargeRemaining;s=$_.BatteryStatus} }
$g=Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name }
$t=try { Get-CimInstance -Namespace root/wmi MSAcpi_ThermalZoneTemperature -ErrorAction Stop | ForEach-Object { [math]::Round($_.CurrentTemperature/10-273.15,1) } } catch { @() }
$sv=Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State='Stopped'" | Select-Object -First 15 | ForEach-Object { $_.Name }
@{name=$o.Caption;ver=$o.Version;boot=$o.LastBootUpTime.ToString("o");tot=$o.TotalVisibleMemorySize;free=$o.FreePhysicalMemory;
  cpu=$c.Name;load=$c.LoadPercentage;disks=@($d);bat=@($b);gpu=@($g);temp=@($t);svc=@($sv)} | ConvertTo-Json -Depth 4 -Compress
"#;

/// The same rounding as Python: the value is rounded at the given number of digits.
pub fn round(value: f64, digits: usize) -> f64 {
    let text = format!("{:.*}", digits, value);
    text.parse::<f64>().unwrap_or(value)
}

fn push_limit(limits: &mut Vec<String>, value: &str) {
    if !limits.iter().any(|limit| limit == value) {
        limits.push(value.to_string());
    }
}

/// The UTF-16LE bytes of the text (what powershell -EncodedCommand expects).
pub fn utf16le(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Base64 of the bytes (the standard alphabet, with padding).
pub fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// The unix time of an ISO 8601 time stamp (as Win32 LastBootUpTime gives it).
pub fn parse_iso8601(text: &str) -> Option<i64> {
    if text.len() < 19 {
        return None;
    }
    let year: i64 = text.get(0..4)?.parse().ok()?;
    let month: i64 = text.get(5..7)?.parse().ok()?;
    let day: i64 = text.get(8..10)?.parse().ok()?;
    let hour: i64 = text.get(11..13)?.parse().ok()?;
    let minute: i64 = text.get(14..16)?.parse().ok()?;
    let second: i64 = text.get(17..19)?.parse().ok()?;
    let mut epoch = days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second;
    let rest = &text[19..];
    let rest = if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(fraction.len());
        &fraction[digits..]
    } else {
        rest
    };
    if rest.is_empty() || rest == "Z" || rest == "z" {
        return Some(epoch);
    }
    let sign = match rest.as_bytes()[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return Some(epoch),
    };
    let offset_hour: i64 = rest.get(1..3)?.parse().ok()?;
    let offset_minute: i64 = match rest.get(6..8) {
        Some(value) => value.parse().ok()?,
        None => rest.get(4..6)?.parse().ok()?,
    };
    epoch -= sign * (offset_hour * 3600 + offset_minute * 60);
    Some(epoch)
}

/// The days between 1970-01-01 and the date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_position = (month + 9) % 12;
    let day_of_year = (153 * month_position + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146097 + day_of_era - 719468
}
