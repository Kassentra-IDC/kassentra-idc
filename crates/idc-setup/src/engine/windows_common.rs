pub fn task_xml(sid: &str, dir: &str) -> String {
    let dir = dir
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{sid}</UserId></LogonTrigger></Triggers>
<Principals><Principal id="User"><UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure></Settings>
<Actions Context="User"><Exec><Command>{dir}\idc-agent.exe</Command><Arguments>service</Arguments><WorkingDirectory>{dir}</WorkingDirectory></Exec></Actions></Task>"#
    )
}

/// XML of a task: UTF-16 with a byte order mark (our files) or the plain output of schtasks.
pub fn task_text(raw: &[u8]) -> Option<String> {
    if let Some(body) = raw.strip_prefix(&[0xff, 0xfe]) {
        let units: Vec<u16> = body
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect();
        return String::from_utf16(&units).ok();
    }
    std::str::from_utf8(raw).ok().map(str::to_owned)
}

/// "3C-00-3F-00" as printed by BitConverter.
pub fn hex_bytes(out: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(out).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    text.split('-')
        .map(|pair| {
            (pair.len() == 2)
                .then(|| u8::from_str_radix(pair, 16).ok())
                .flatten()
        })
        .collect()
}

/// The registered task already starts this very service with ordinary rights.
/// A task created by an administrator cannot be overwritten by the user, and need not be.
pub fn task_fits(xml: &str, dir: &str) -> bool {
    let field = |name: &str| -> Vec<String> {
        xml.split(&format!("<{name}>"))
            .skip(1)
            .filter_map(|rest| rest.split_once(&format!("</{name}>")))
            .map(|(value, _)| {
                value
                    .trim()
                    .replace("&quot;", "\"")
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&amp;", "&")
            })
            .collect()
    };
    let [command] = field("Command").try_into().unwrap_or_default();
    let [arguments] = field("Arguments").try_into().unwrap_or_default();
    let [logon] = field("LogonType").try_into().unwrap_or_default();
    let command: String = command;
    command.trim_matches('"').to_lowercase() == format!("{dir}\\idc-agent.exe").to_lowercase()
        && arguments == "service"
        && logon == "InteractiveToken"
        && field("RunLevel").iter().all(|v| v == "LeastPrivilege")
        && field("Enabled").iter().all(|v| v == "true")
        && xml.contains("<LogonTrigger>")
}

pub fn key_ok(key: &str) -> bool {
    if key.len() > 8192 || key.chars().any(char::is_control) {
        return false;
    }
    let mut fields = key.split_ascii_whitespace();
    let (Some(kind), Some(s)) = (fields.next(), fields.next()) else {
        return false;
    };
    if !s.len().is_multiple_of(4) || !key.starts_with(kind) {
        return false;
    }
    let mut data = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    let body = s.trim_end_matches('=');
    for b in body.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return false,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            data.push((acc >> bits) as u8)
        }
    }
    if s.len() - body.len() > 2 || acc & ((1 << bits) - 1) != 0 {
        return false;
    }
    let mut rest = data.as_slice();
    fn field<'a>(buf: &mut &'a [u8]) -> Option<&'a [u8]> {
        let (len, tail) = buf.split_at_checked(4)?;
        let (v, r) = tail.split_at_checked(u32::from_be_bytes(len.try_into().ok()?) as usize)?;
        *buf = r;
        Some(v)
    }
    if field(&mut rest) != Some(kind.as_bytes()) {
        return false;
    }
    let ok = match kind {
        "ssh-ed25519" => field(&mut rest).is_some_and(|v| v.len() == 32),
        "ssh-rsa" => {
            field(&mut rest).is_some_and(|v| !v.is_empty())
                && field(&mut rest).is_some_and(|v| v.len() >= 256)
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            field(&mut rest) == Some(&kind.as_bytes()[11..])
                && field(&mut rest).is_some_and(|v| {
                    v.first() == Some(&4)
                        && v.len()
                            == match &kind[11..] {
                                "nistp256" => 65,
                                "nistp384" => 97,
                                _ => 133,
                            }
                })
        }
        _ => false,
    };
    ok && rest.is_empty()
}

// The elevated worker returns only an operation index and a numeric code.
use super::{ErrorKind::*, Failure};
const SSH_STEPS: &[&str] = &[
    "Проверка задания",
    "dism",
    "sc config",
    "sc start",
    "netsh",
    "OpenSSH",
    "sshd -t",
    "Брандмауэр SSH",
    "Служба sshd",
    "Откат SSH",
    "icacls",
    "whoami",
    "Папка ProgramData",
    "Файл ключей",
    "ошибка работы с файлом",
    "доступ запрещён",
];
pub fn ssh_exit(err: &Failure) -> u32 {
    let index = SSH_STEPS.iter().position(|&s| s == err.step).unwrap_or(0);
    // DISM can return a full HRESULT instead of a Win32 error.
    let code = err.code.unwrap_or(0) as u32;
    if code > 65535 {
        return code;
    }
    0x49000000 | ((index as u32) << 16) | code
}
pub fn ssh_failure(exit: u32) -> Failure {
    if exit >> 16 == 0x800f {
        return Failure::from(Other).at(format!("dism: код 0x{exit:08X}"));
    }
    let index = ((exit >> 16) & 255) as usize;
    if exit >> 24 != 0x49 || index >= SSH_STEPS.len() {
        return Failure::exit(Other, "Повышенный процесс", Some(exit as i32));
    }
    let code = (exit & 65535) as i32;
    Failure::exit(Other, SSH_STEPS[index], (code != 0).then_some(code))
}

use super::{fs, Path, PathBuf, Result};

pub(super) struct KeyChange {
    file: PathBuf,
    backup: Option<PathBuf>,
    created_dir: bool,
    written: Vec<u8>,
}

pub(super) fn finish_key(change: Option<KeyChange>, result: Result<()>) -> Result<()> {
    if let Some(change) = change {
        if result.is_ok() {
            if let Some(old) = change.backup {
                // The service transaction has committed. Never undo a successful install
                // merely because a backup is locked by a scanner.
                let _ = fs::remove_file(old);
            }
        } else {
            if !fs::symlink_metadata(&change.file)?.file_type().is_file() {
                return Err(Failure::from(Other).at("Откат SSH"));
            }
            if fs::read(&change.file)? != change.written {
                return Err(Failure::from(Other).at("Откат SSH"));
            }
            if let Some(old) = change.backup {
                fs::rename(old, change.file)?;
            } else {
                fs::remove_file(&change.file)?;
                if change.created_dir {
                    let _ = fs::remove_dir(change.file.parent().unwrap());
                }
            }
        }
    }
    result
}

pub(super) fn publish_key(
    temp: &Path,
    file: PathBuf,
    existed: bool,
    created_dir: bool,
    data: Vec<u8>,
) -> Result<KeyChange> {
    // Preserve the original file object, including owner and DACL.
    let backup = if existed {
        let old = temp.with_extension("bak");
        fs::hard_link(&file, &old)?;
        Some(old)
    } else {
        None
    };
    if let Err(e) = fs::rename(temp, &file) {
        if let Some(old) = backup {
            let _ = fs::remove_file(old);
        }
        return Err(e.into());
    }
    Ok(KeyChange {
        file,
        backup,
        created_dir,
        written: data,
    })
}

#[test]
fn ssh_activation_order_and_scope() {
    let src = include_str!("windows/ssh.rs");
    let mut rest = src.split("fn elevated(").nth(1).unwrap();
    for marker in [
        "key_ok(key)",
        "administrators_authorized_keys",
        "sshd.exe') -t",
        "Set-NetFirewallRule -Name $name -RemoteAddress LocalSubnet -Profile Private,Domain",
        "Set-Service sshd -StartupType Automatic",
        "Start-Service",
        "New-NetFirewallRule",
        "-RemoteAddress LocalSubnet",
        "-Profile Private,Domain",
        "if ($created) { Undo { Remove-NetFirewallRule",
        "if ($started)",
        "Stop-Service sshd",
        "Set-Service sshd -StartupType $mode",
        "Remove-WindowsCapability",
        "-RemoteAddress $remote -Profile $old.Profile -Enabled $old.Enabled",
    ] {
        rest = rest
            .split_once(marker)
            .unwrap_or_else(|| panic!("{marker}"))
            .1;
    }
}

#[test]
fn ssh_key_rollback_preserves_original_and_external_edits() {
    let dir = super::Temp::new().unwrap();
    let file = dir.0.join("authorized_keys");
    let temp = dir.0.join("new");
    for existing in [false, true] {
        if existing {
            fs::write(&file, b"original").unwrap();
        }
        fs::write(&temp, b"updated").unwrap();
        let change =
            publish_key(&temp, file.clone(), existing, false, b"updated".to_vec()).unwrap();
        assert!(finish_key(Some(change), Err(Other.into())).is_err());
        assert_eq!(file.exists(), existing);
        if existing {
            assert_eq!(fs::read(&file).unwrap(), b"original");
        }
        assert!(!temp.with_extension("bak").exists());
    }
    fs::write(&temp, b"updated").unwrap();
    let change = publish_key(&temp, file.clone(), true, false, b"updated".to_vec()).unwrap();
    fs::write(&file, b"external").unwrap();
    assert!(finish_key(Some(change), Err(Other.into())).is_err());
    assert_eq!(fs::read(file).unwrap(), b"external");
    assert_eq!(fs::read(temp.with_extension("bak")).unwrap(), b"original");
}
