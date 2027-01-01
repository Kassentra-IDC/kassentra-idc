use crate::pairing::sha256_hex;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::{collections::BTreeMap, fs, path::Path, process::Command};

#[derive(Default)]
pub struct Snapshot(
    BTreeMap<(&'static str, String), String>,
    /// What the entry starts, in words for the owner.
    BTreeMap<(&'static str, String), String>,
);

impl Snapshot {
    fn about(&mut self, kind: &'static str, path: &str, text: String) {
        let text = text.trim();
        if !text.is_empty() {
            self.1
                .insert((kind, path.to_owned()), text.chars().take(DETAIL).collect());
        }
    }
}

pub const DETAIL: usize = 400;

#[derive(serde::Serialize, Debug, PartialEq, Eq)]
pub struct Change {
    pub kind: &'static str,
    pub path: String,
    pub change: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

#[cfg(unix)]
pub fn snapshot(ws: &Path) -> Snapshot {
    let home = crate::platform::home_dir();
    let mut result = collect(&home, Path::new("/usr/bin"));
    extra_files(&mut result, &home, ws);
    result
}

/// Windows: scheduled tasks, the Run keys, the Startup folder, PowerShell profiles and SSH keys.
#[cfg(windows)]
pub fn snapshot(ws: &Path) -> Snapshot {
    let mut result = Snapshot::default();
    // UTF-8, or a task with a Russian name could not be found again by its name.
    let list = r#"/d /c "chcp 65001 >nul & schtasks.exe /query /xml ONE""#;
    for (name, body) in tasks(&output("cmd.exe", |c| c.raw_arg(list)).unwrap_or_default()) {
        result.about("task", &name, task_starts(&body));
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
            let data = value.split_once("    ").map_or("", |(_, data)| data);
            result.about("registry", &path, data.to_owned());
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
    extra_files(&mut result, &home, ws);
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

/// The command lines in the definition of a task.
#[cfg(any(windows, test))]
fn task_starts(xml: &str) -> String {
    let inner = |text: &str, tag: &str| {
        let from = text.split_once(&format!("<{tag}>"))?.1;
        let raw = from.split_once(&format!("</{tag}>"))?.0;
        Some(
            raw.replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&apos;", "'")
                .replace("&amp;", "&"),
        )
    };
    xml.split("<Exec>")
        .skip(1)
        .filter_map(|part| {
            let command = inner(part, "Command")?;
            Some(match inner(part, "Arguments") {
                Some(args) => format!("{command} {args}"),
                None => command,
            })
        })
        .collect::<Vec<_>>()
        .join("\n")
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
        format!("link:{}", sha256_hex(target.as_os_str().as_encoded_bytes()))
    } else if meta.is_file() {
        let mut bytes = Vec::new();
        let Ok(mut file) = crate::bridge::options().read(true).open(path) else {
            return;
        };
        if std::io::Read::read_to_end(&mut file, &mut bytes).is_err() {
            return;
        }
        if matches!(kind, "systemd" | "autostart") {
            let text = String::from_utf8_lossy(&bytes);
            let starts: Vec<_> = text
                .lines()
                .filter_map(|l| l.strip_prefix("ExecStart=").or(l.strip_prefix("Exec=")))
                .collect();
            result.about(kind, &rel.to_string_lossy(), starts.join("\n"));
        }
        #[cfg(unix)]
        if kind == "git-hook" {
            use std::os::unix::fs::PermissionsExt;
            bytes.push(u8::from(meta.permissions().mode() & 0o111 != 0));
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
        if key.0 == "task"
            && change == "changed"
            && key.1.to_ascii_lowercase().starts_with(r"\microsoft\")
        {
            continue;
        }
        changes.push(Change {
            kind: key.0,
            path: key.1.clone(),
            change,
            detail: after.1.get(key).cloned().unwrap_or_default(),
        });
    }
    for key in before.0.keys().filter(|k| !after.0.contains_key(k)) {
        changes.push(Change {
            kind: key.0,
            path: key.1.clone(),
            change: "removed",
            detail: before.1.get(key).cloned().unwrap_or_default(),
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
        let one = "<Actions><Exec>\r\n<Command>cmd.exe</Command><Arguments>/c \"a &amp; b\"</Arguments></Exec><Exec><Command>x</Command></Exec></Actions>";
        assert_eq!(task_starts(one), "cmd.exe /c \"a & b\"\nx");
        assert_eq!(task_starts("<Task>b</Task>"), "");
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
        fs::write(
            home.join(".config/systemd/user/own.service"),
            "[Service]\nExecStart=/bin/true --now\n",
        )
        .unwrap();
        fs::write(home.join("at"), "#!/bin/sh\necho updated").unwrap();
        let changes = diff(&before, &collect(&home, &home));
        assert_eq!(changes.len(), 5);
        assert!(changes.iter().any(|c| c.detail == "/bin/true --now"));
        for change in ["added", "removed", "changed"] {
            assert!(changes.iter().any(|v| v.change == change));
        }
        fs::remove_dir_all(home).unwrap();
    }
}

#[test]
fn tracked_files_and_tasks() {
    let root = std::env::temp_dir().join(format!("tracked-{}", std::process::id()));
    for p in [
        ".gitconfig",
        ".config/git/config",
        ".zprofile",
        ".config/fish/config.fish",
        "a/b/c/.git/hooks/post",
        "a/b/c/.git/hooks/pre.sample",
        "a/b/c/d/.git/hooks/post",
    ] {
        let path = root.join(p);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "data").unwrap();
    }
    let mut s = Snapshot::default();
    extra_files(&mut s, &root, &root);
    assert_eq!(s.0.len(), 5);
    let mut old = Snapshot::default();
    old.0.insert(("task", r"\Microsoft\One".into()), "a".into());
    let mut new = Snapshot::default();
    for name in [r"\Microsoft\One", r"\Microsoft\Two"] {
        new.0.insert(("task", name.into()), "b".into());
    }
    assert_eq!(diff(&old, &new).len(), 1);
    fs::remove_dir_all(root).unwrap();
}

fn extra_files(s: &mut Snapshot, home: &Path, ws: &Path) {
    for (kind, name) in [
        ("git", ".gitconfig"),
        ("git", ".config/git/config"),
        #[cfg(windows)]
        ("shell", ".profile"),
        ("shell", ".bash_login"),
        ("shell", ".zshenv"),
        ("shell", ".zlogin"),
        ("shell", ".zprofile"),
        ("shell", ".config/fish/config.fish"),
    ] {
        visit(s, kind, home, Path::new(name));
    }
    fn scan(s: &mut Snapshot, ws: &Path, rel: &Path, depth: u8, left: &mut usize) {
        if *left == 0 {
            return;
        }
        let base = ws.join(rel);
        let dir = |p: &Path| p.symlink_metadata().is_ok_and(|m| m.is_dir());
        if !dir(&base) {
            return;
        }
        let git = base.join(".git");
        if dir(&git) {
            *left -= 1;
            let hooks = git.join("hooks");
            if dir(&hooks) {
                for file in fs::read_dir(hooks).into_iter().flatten().flatten() {
                    if !file.file_name().to_string_lossy().ends_with(".sample") {
                        visit(
                            s,
                            "git-hook",
                            ws,
                            &rel.join(".git/hooks").join(file.file_name()),
                        );
                    }
                }
            }
        }
        if depth < 3 {
            for entry in fs::read_dir(base).into_iter().flatten().flatten() {
                if *left == 0 {
                    break;
                }
                if entry.file_name() != ".git" && entry.file_type().is_ok_and(|t| t.is_dir()) {
                    scan(s, ws, &rel.join(entry.file_name()), depth + 1, left);
                }
            }
        }
    }
    scan(s, ws, Path::new(""), 0, &mut 200);
}

#[cfg(unix)]
#[test]
fn login_files_and_hook_mode() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let root = std::env::temp_dir().join(format!("login-{}", std::process::id()));
    fs::create_dir_all(root.join(".git/hooks")).unwrap();
    let hook = root.join(".git/hooks/post");
    fs::write(&hook, "post").unwrap();
    let read = || {
        let mut s = collect(&root, &root);
        extra_files(&mut s, &root, &root);
        s
    };
    symlink("a", root.join(".profile")).unwrap();
    let before = read();
    fs::remove_file(root.join(".profile")).unwrap();
    symlink("b", root.join(".profile")).unwrap();
    for path in [".zshenv", ".zprofile", ".zlogin", ".bash_login"] {
        fs::write(root.join(path), "login").unwrap();
    }
    fs::set_permissions(hook, fs::Permissions::from_mode(0o700)).unwrap();
    let changes = diff(&before, &read());
    fs::remove_dir_all(root).unwrap();
    assert_eq!(changes.len(), 6);
}
