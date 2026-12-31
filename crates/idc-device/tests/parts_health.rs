//! The health snapshot: the shape of the JSON of the Python probes.

use std::collections::HashMap;
use std::time::Duration;

use idc_device::health::{
    base64_encode, parse_iso8601, round, snapshot, snapshot_with, utf16le, windows_snapshot_with,
    CommandOutput, SystemProbe,
};

/// A probe with fixed answers.
struct Fixture {
    files: HashMap<String, String>,
    dirs: HashMap<String, Vec<String>>,
    programs: Vec<String>,
    output: CommandOutput,
    smart: Option<String>,
}

impl Fixture {
    fn new() -> Self {
        Fixture {
            files: HashMap::new(),
            dirs: HashMap::new(),
            programs: Vec::new(),
            output: CommandOutput::default(),
            smart: None,
        }
    }

    fn file(mut self, path: &str, content: &str) -> Self {
        self.files.insert(path.to_string(), content.to_string());
        self
    }

    fn dir(mut self, path: &str, entries: &[&str]) -> Self {
        self.dirs.insert(
            path.to_string(),
            entries.iter().map(|entry| entry.to_string()).collect(),
        );
        self
    }

    fn programs(mut self, programs: &[&str]) -> Self {
        self.programs = programs.iter().map(|p| p.to_string()).collect();
        self
    }

    fn smart(mut self, stdout: &str) -> Self {
        self.smart = Some(stdout.to_string());
        self
    }

    fn output(mut self, stdout: &str, code: Option<i32>) -> Self {
        self.output = CommandOutput {
            code,
            stdout: stdout.to_string(),
            stderr: String::new(),
        };
        self
    }
}

impl SystemProbe for Fixture {
    fn read_text(&self, path: &str) -> Option<String> {
        self.files.get(path).map(|text| text.trim().to_string())
    }

    fn list_dir(&self, path: &str) -> Vec<String> {
        self.dirs.get(path).cloned().unwrap_or_default()
    }

    fn which(&self, program: &str) -> Option<String> {
        self.programs
            .iter()
            .find(|value| value.as_str() == program)
            .map(|value| format!("/usr/bin/{value}"))
    }

    fn run(&self, argv: &[&str], _timeout: Duration) -> CommandOutput {
        let program = argv
            .first()
            .map(|value| value.rsplit(['/', '\\']).next().unwrap_or(value))
            .unwrap_or("");
        match program {
            "df" => CommandOutput {
                code: Some(0),
                stdout: "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 104857600 1048576 103809024 1% /\n".to_string(),
                stderr: String::new(),
            },
            "systemctl" => CommandOutput {
                code: Some(0),
                stdout: "  broken.service loaded failed running Broken thing\n".to_string(),
                stderr: String::new(),
            },
            "journalctl" => CommandOutput {
                code: Some(1),
                stdout: String::new(),
                stderr: String::new(),
            },
            "smartctl" => CommandOutput {
                code: Some(0),
                stdout: self.smart.clone().unwrap_or_default(),
                stderr: String::new(),
            },
            _ => self.output.clone(),
        }
    }

    fn cpu_count(&self) -> usize {
        8
    }

    fn now_unix(&self) -> i64 {
        1_800_000_000
    }

    fn hostname(&self) -> String {
        "test-host".to_string()
    }

    fn kernel_release(&self) -> String {
        "6.12.0-test".to_string()
    }

    fn machine(&self) -> String {
        "x86_64".to_string()
    }
}

fn linux_fixture() -> Fixture {
    Fixture::new()
        .file(
            "/etc/os-release",
            "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\n",
        )
        .file("/proc/uptime", "3600.50 7200.10\n")
        .file("/proc/cpuinfo", "processor\t: 0\nmodel name\t: Test CPU 9000\n")
        .file("/proc/loadavg", "0.10 0.20 0.30 1/200 1234\n")
        .file(
            "/proc/meminfo",
            "MemTotal:       16777216 kB\nMemAvailable:    8388608 kB\nSwapTotal:       2097152 kB\nSwapFree:        2097152 kB\n",
        )
        .file("/sys/class/hwmon/hwmon0/name", "coretemp\n")
        .file("/sys/class/hwmon/hwmon0/temp1_input", "45000\n")
        .file("/sys/class/hwmon/hwmon0/temp1_label", "Package id 0\n")
        .file("/sys/class/hwmon/hwmon0/temp1_crit", "100000\n")
        .dir("/sys/class/hwmon", &["hwmon0"])
        .dir("/sys/class/hwmon/hwmon0", &["name", "temp1_input", "temp1_label", "temp1_crit"])
        .dir("/sys/class/thermal", &[])
        .dir("/sys/block", &["sda", "loop0"])
        .file("/sys/block/sda/device/model", "Test Disk\n")
        .file("/sys/block/sda/size", "1000000000\n")
        .file("/sys/block/sda/queue/rotational", "0\n")
        .file("/sys/block/sda/device/state", "running\n")
        .dir("/sys/class/power_supply", &[])
}

#[test]
fn the_linux_snapshot_has_the_python_shape() {
    let snapshot = snapshot_with(&linux_fixture());
    let object = snapshot.as_object().expect("object");
    for key in [
        "collected_at",
        "limits",
        "os",
        "cpu",
        "memory",
        "temperatures",
        "filesystems",
        "block_devices",
        "failed_services",
    ] {
        assert!(object.contains_key(key), "missing {key}");
    }
    assert_eq!(object["collected_at"], 1_800_000_000i64);
    assert_eq!(object["os"]["name"], "Debian GNU/Linux 13 (trixie)");
    assert_eq!(object["os"]["kernel"], "6.12.0-test");
    assert_eq!(object["os"]["hostname"], "test-host");
    assert_eq!(object["os"]["uptime_hours"], 1.0);
    assert_eq!(object["cpu"]["model"], "Test CPU 9000");
    assert_eq!(object["cpu"]["threads"], 8);
    assert_eq!(object["cpu"]["load_1_5_15"][0], 0.1);
    assert_eq!(object["memory"]["total_gb"], 16.0);
    assert_eq!(object["memory"]["available_gb"], 8.0);
    assert_eq!(object["memory"]["swap_used_gb"], 0.0);
    let temperatures = object["temperatures"].as_array().expect("temperatures");
    assert_eq!(temperatures.len(), 1);
    assert_eq!(temperatures[0]["sensor"], "coretemp");
    assert_eq!(temperatures[0]["label"], "Package id 0");
    assert_eq!(temperatures[0]["celsius"], 45.0);
    assert_eq!(temperatures[0]["critical"], 100.0);
    let filesystems = object["filesystems"].as_array().expect("filesystems");
    assert_eq!(filesystems.len(), 1);
    assert_eq!(filesystems[0]["device"], "/dev/sda1");
    assert_eq!(filesystems[0]["fs"], "ext4");
    assert_eq!(filesystems[0]["mount"], "/");
    assert_eq!(filesystems[0]["size_gb"], 107.4);
    assert_eq!(filesystems[0]["used_pct"], 1);
    let blocks = object["block_devices"].as_array().expect("blocks");
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0]["name"], "sda");
    assert_eq!(blocks[0]["model"], "Test Disk");
    assert_eq!(blocks[0]["rotational"], false);
    assert_eq!(blocks[0]["state"], "running");
    assert_eq!(object["failed_services"]["system"][0], "broken.service");
    assert_eq!(object["failed_services"]["user"][0], "broken.service");
    // The journal was not readable and smartctl is not installed.
    let limits = object["limits"].as_array().expect("limits");
    assert!(limits.iter().any(|limit| limit == "journal not readable"));
    assert!(limits.iter().any(|limit| limit == "smartctl not installed"));
}

#[test]
fn the_smart_status_and_the_gpus_are_read() {
    let fixture = linux_fixture()
        .programs(&["smartctl", "lspci"])
        .smart("{\"smart_status\":{\"passed\":true}}")
        .output(
            "01:00.0 \"VGA compatible controller\" \"Intel Corporation\" \"Device 1234\" \"Subsys 5678\" \"rev 01\"\n",
            Some(0),
        );
    let snapshot = snapshot_with(&fixture);
    assert_eq!(snapshot["block_devices"][0]["smart_passed"], true);
    // The fifth quoted field, as the Python probe takes it.
    assert_eq!(snapshot["gpus"][0], "Device 1234");
    let limits = snapshot["limits"].as_array().expect("limits");
    assert!(!limits.iter().any(|limit| limit == "smart needs root"));
    assert!(!limits.iter().any(|limit| limit == "smartctl not installed"));
}

#[cfg(unix)] // the keys of the Linux snapshot
#[test]
fn the_snapshot_of_this_machine_has_the_same_keys() {
    let snapshot = snapshot();
    let object = snapshot.as_object().expect("object");
    for key in [
        "collected_at",
        "limits",
        "os",
        "cpu",
        "temperatures",
        "filesystems",
        "block_devices",
        "failed_services",
    ] {
        assert!(object.contains_key(key), "missing {key}");
    }
    assert!(object["os"]["hostname"].is_string());
    assert!(object["os"]["kernel"].is_string());
    assert!(object["cpu"]["threads"].as_u64().unwrap_or(0) >= 1);
    assert!(object["filesystems"].is_array());
    assert!(object["block_devices"].is_array());
    assert!(object["limits"].is_array());
    // The memory is there on a normal machine.
    if object.contains_key("memory") {
        assert!(object["memory"]["total_gb"].as_f64().unwrap_or(0.0) > 0.0);
    }
}

#[test]
fn the_windows_snapshot_has_the_python_shape() {
    let answer = "{\"name\":\"Windows 11 Pro\",\"ver\":\"10.0.26100\",\"boot\":\"2026-12-17T09:12:33.1234567+00:00\",\"tot\":16777216,\"free\":8388608,\"cpu\":\"Test CPU\",\"load\":7,\"disks\":[{\"m\":\"C:\",\"t\":100000000000,\"f\":50000000000,\"fs\":\"NTFS\"}],\"bat\":[{\"p\":80,\"s\":2}],\"gpu\":[\"Test GPU\"],\"temp\":[41.5],\"svc\":[\"TestService\"]}";
    let fixture = Fixture::new().output(answer, Some(0));
    let snapshot = windows_snapshot_with(&fixture);
    let object = snapshot.as_object().expect("object");
    assert_eq!(object["os"]["name"], "Windows 11 Pro");
    assert_eq!(object["os"]["kernel"], "10.0.26100");
    assert_eq!(object["os"]["hostname"], "test-host");
    assert_eq!(object["cpu"]["model"], "Test CPU");
    assert_eq!(object["cpu"]["load_percent"], 7);
    assert_eq!(object["memory"]["total_gb"], 16.0);
    assert_eq!(object["memory"]["available_gb"], 8.0);
    assert_eq!(object["filesystems"][0]["mount"], "C:");
    assert_eq!(object["filesystems"][0]["fstype"], "NTFS");
    assert_eq!(object["filesystems"][0]["size_gb"], 93.1);
    assert_eq!(object["batteries"][0]["capacity_percent"], 80);
    assert_eq!(object["gpus"][0], "Test GPU");
    assert_eq!(object["temperatures"][0]["sensor"], "acpi");
    assert_eq!(object["temperatures"][0]["celsius"], 41.5);
    assert_eq!(object["failed_services"][0], "TestService");
    assert_eq!(object["limits"].as_array().map(Vec::len), Some(0));
}

#[test]
fn the_windows_probe_fails_closed() {
    let fixture = Fixture::new().output("not json", Some(0));
    let snapshot = windows_snapshot_with(&fixture);
    let limits = snapshot["limits"].as_array().expect("limits");
    assert_eq!(limits.len(), 1);
    assert!(limits[0].as_str().unwrap_or("").starts_with("powershell:"));
}

#[test]
fn the_base64_and_the_utf16_of_the_powershell_script() {
    assert_eq!(base64_encode(b"abc"), "YWJj");
    assert_eq!(base64_encode(b""), "");
    assert_eq!(base64_encode(b"ab"), "YWI=");
    assert_eq!(base64_encode(b"a"), "YQ==");
    assert_eq!(utf16le("A"), vec![0x41, 0x00]);
    assert_eq!(utf16le(""), Vec::<u8>::new());
    // The script of the Python probe is the same.
    let script = idc_device::health::WINDOWS_SCRIPT;
    assert!(script.contains("Get-CimInstance Win32_OperatingSystem"));
    assert!(script.contains("ConvertTo-Json -Depth 4 -Compress"));
    assert!(script.starts_with("[Console]::OutputEncoding=[Text.Encoding]::UTF8;"));
}

#[test]
fn the_boot_time_is_parsed() {
    // python3: datetime.datetime.fromisoformat("2026-12-17T09:12:33.1234567+00:00").timestamp()
    assert_eq!(
        parse_iso8601("2026-12-17T09:12:33.1234567+00:00"),
        Some(1_797_498_753)
    );
    assert_eq!(
        parse_iso8601("2026-12-17T09:12:33+02:00"),
        Some(1_797_491_553)
    );
    assert_eq!(parse_iso8601("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_iso8601("not a time"), None);
}

#[test]
fn the_rounding_is_the_python_one() {
    assert_eq!(round(2.674_999_9, 1), 2.7);
    assert_eq!(round(16_777_216.0 / 1_048_576.0, 1), 16.0);
    assert_eq!(round(104_857_600.0 * 1024.0 / 1e9, 1), 107.4);
}
