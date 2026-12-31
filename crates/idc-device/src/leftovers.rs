use crate::pairing::sha256_hex;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::{collections::BTreeMap, fs, path::Path, process::Command};

#[derive(Default)]
pub struct Snapshot(BTreeMap<(&'static str, String), String>);

#[derive(serde::Serialize, Debug, PartialEq, Eq)]
pub struct Change {
    pub kind: &'static str,
    pub path: String,
    pub change: &'static str,
}

#[cfg(unix)]
pub fn snapshot() -> Snapshot {
    collect(&crate::platform::home_dir(), Path::new("/usr/bin"))
}

/// Windows: scheduled tasks, the Run keys, the Startup folder, PowerShell profiles and SSH keys.
#[cfg(windows)]
pub fn snapshot() -> Snapshot {
    let mut result = Snapshot::default();
    // UTF-8, or a task with a Russian name could not be found again by its name.
    let list = r#"/d /c "chcp 65001 >nul & schtasks.exe /query /xml ONE""#;
    for (name, body) in tasks(&output("cmd.exe", |c| c.raw_arg(list)).unwrap_or_default()) {
        result.0.insert(("task", name), sha256_hex(body.as_bytes()));
    }
    for key in [
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        r"HKCU\Software\Microsoft\Command Processor",
    ] {
        let text = output("reg.exe", |c| c.args(["query", key])).unwrap_or_default();
        for (name, value) in registry(&text) {
            if key.ends_with("Winlogon") && !name.eq_ignore_ascii_case("shell") {
                continue;
            }
            let path = format!(r"{key}\{name}");
            result
                .0
                .insert(("registry", path), sha256_hex(value.as_bytes()));
        }
    }
    let home = crate::platform::home_dir();
    for (kind, path) in [
        (
            "autostart",
            r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
        ),
        ("shell", r"Documents\WindowsPowerShell\profile.ps1"),
        (
            "shell",
            r"Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1",
        ),
        ("shell", r"Documents\PowerShell\profile.ps1"),
        (
            "shell",
            r"Documents\PowerShell\Microsoft.PowerShell_profile.ps1",
        ),
        ("ssh", r".ssh\authorized_keys"),
    ] {
        visit(&mut result, kind, &home, Path::new(path));
    }
    result
}

/// A system tool by its full path and in its own folder: a program of the same name elsewhere is not started.
#[cfg(windows)]
fn output(tool: &str, set: impl FnOnce(&mut Command) -> &mut Command) -> Option<String> {
    let system = std::env::var_os("SystemRoot")
        .map_or_else(|| r"C:\Windows".into(), std::path::PathBuf::from)
        .join("System32");
    let mut command = Command::new(system.join(tool));
    command
        .current_dir(&system)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .stdin(std::process::Stdio::null());
    let out = set(&mut command).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Names and definitions in the answer of `schtasks /query /xml ONE`: `<!-- \Name -->`, then the task.
#[cfg(any(windows, test))]
fn tasks(xml: &str) -> Vec<(String, String)> {
    xml.split("<!--")
        .skip(1)
        .filter_map(|part| {
            let (name, body) = part.split_once("-->")?;
            let (name, body) = (name.trim(), body.trim());
            (name.starts_with('\\') && body.contains("<Task"))
                .then(|| (name.to_owned(), body.to_owned()))
        })
        .collect()
}

/// `    name    REG_SZ    data` lines of `reg query`.
#[cfg(any(windows, test))]
fn registry(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let line = line.strip_prefix("    ")?.trim_end();
            let (name, value) = line.split_once("    REG_")?;
            Some((name.trim().to_owned(), value.to_owned()))
        })
        .collect()
}

/// Ends what scheduled tasks created during the access are running now. The tasks themselves stay
/// and are listed for the owner: the owner may have asked for them.
#[cfg(windows)]
pub fn end_new_tasks(changes: &[Change]) {
    for c in changes {
        if c.kind == "task" && c.change == "added" {
            let _ = output("schtasks.exe", |x| x.args(["/end", "/tn", &c.path]));
        }
    }
}

#[cfg(unix)]
fn collect(home: &Path, bin: &Path) -> Snapshot {
    let mut result = Snapshot::default();
    for name in ["crontab", "at"] {
        if let Ok(out) = Command::new(bin.join(name))
            .arg("-l")
            .env("HOME", home)
            .env("LC_ALL", "C")
            .output()
        {
            if out.status.success() {
                result
                    .0
                    .insert((name, name.into()), sha256_hex(&out.stdout));
            }
        }
    }
    for (kind, path) in [
        ("systemd", ".config/systemd/user"),
        ("autostart", ".config/autostart"),
        ("shell", ".bashrc"),
        ("shell", ".profile"),
        ("shell", ".bash_profile"),
        ("shell", ".zshrc"),
        ("ssh", ".ssh/authorized_keys"),
    ] {
        visit(&mut result, kind, home, Path::new(path));
    }
    result
}

fn visit(result: &mut Snapshot, kind: &'static str, home: &Path, rel: &Path) {
    let path = home.join(rel);
    let Ok(meta) = path.symlink_metadata() else {
        return;
    };
    let hash = if meta.is_symlink() {
        let Ok(target) = fs::read_link(path) else {
            return;
        };
        sha256_hex(target.to_string_lossy().as_bytes())
    } else if meta.is_file() {
        let mut bytes = Vec::new();
        let Ok(mut file) = crate::bridge::options().read(true).open(path) else {
            return;
        };
        if std::io::Read::read_to_end(&mut file, &mut bytes).is_err() {
            return;
        }
        sha256_hex(&bytes)
    } else {
        if meta.is_dir() && matches!(kind, "systemd" | "autostart") {
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    visit(result, kind, home, &rel.join(entry.file_name()));
                }
            }
        }
        return;
    };
    result
        .0
        .insert((kind, rel.to_string_lossy().into_owned()), hash);
}

pub fn diff(before: &Snapshot, after: &Snapshot) -> Vec<Change> {
    let mut changes = Vec::new();
    for (key, value) in &after.0 {
        let change = match before.0.get(key) {
            None => "added",
            Some(old) if old != value => "changed",
            _ => continue,
        };
        changes.push(Change {
            kind: key.0,
            path: key.1.clone(),
            change,
        });
    }
    for key in before.0.keys().filter(|k| !after.0.contains_key(k)) {
        changes.push(Change {
            kind: key.0,
            path: key.1.clone(),
            change: "removed",
        });
    }
    changes
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_lists_are_read() {
        let xml = "<Tasks>\r\n<!-- \\KassentraIDC -->\r\n<Task version=\"1.2\">a</Task>\r\n<!-- \\Моя задача -->\r\n<Task>b</Task>\r\n<!-- note -->\r\n</Tasks>";
        let found = tasks(xml);
        assert_eq!(found.len(), 2);
        assert_eq!(found[1].0, "\\Моя задача");
        assert!(found[0].1.contains(">a<"));
        let reg = "\r\nHKEY_CURRENT_USER\\Run\r\n    One Drive    REG_SZ    \"C:\\x y.exe\" /b\r\n    (Default)    REG_SZ    \r\n\r\n";
        let found = registry(reg);
        assert_eq!((found.len(), found[0].0.as_str()), (2, "One Drive"));
        assert!(found[0].1.ends_with("/b"));
    }
    #[cfg(unix)]
    #[test]
    fn home_changes() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let home = std::env::temp_dir().join(format!("home-changes-{}", std::process::id()));
        let wants = home.join(".config/systemd/user/default.target.wants");
        fs::create_dir_all(&wants).unwrap();
        fs::write(home.join(".profile"), "one").unwrap();
        fs::write(home.join(".bashrc"), "two").unwrap();
        for name in ["crontab", "at"] {
            let p = home.join(name);
            fs::write(&p, "#!/bin/sh\necho stable").unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let before = collect(&home, &home);
        fs::write(home.join(".profile"), "three").unwrap();
        fs::remove_file(home.join(".bashrc")).unwrap();
        symlink("../test.service", wants.join("test.service")).unwrap();
        fs::write(home.join("at"), "#!/bin/sh\necho updated").unwrap();
        let changes = diff(&before, &collect(&home, &home));
        assert_eq!(changes.len(), 4);
        for change in ["added", "removed", "changed"] {
            assert!(changes.iter().any(|v| v.change == change));
        }
        fs::remove_dir_all(home).unwrap();
    }
}
