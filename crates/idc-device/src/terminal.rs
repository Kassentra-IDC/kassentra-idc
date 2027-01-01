//! Terminal agent (Codex). Mirrors TerminalAgent in scripts/sites_linux_info.py: spawns
//! `idc-agent mcp` (same binary) with a generated config, speaks MCP over stdio, maps idc_* ops,
//! validates arguments exactly like session_args(), screenshots/blobs, desktop ops via
//! `idc-agent desktop ...` on Windows.

use crate::{
    bridge::{decode, options},
    pairing::sha256_hex as sha256,
    transport::{now, uuid, HttpsQueue},
};
use anyhow::{anyhow, bail, ensure, Result};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
    time::timeout,
};

const ANDROID_KEYS:&str="HOME BACK APP_SWITCH ENTER DEL TAB ESCAPE MENU POWER WAKEUP SLEEP VOLUME_UP VOLUME_DOWN DPAD_UP DPAD_DOWN DPAD_LEFT DPAD_RIGHT DPAD_CENTER PAGE_UP PAGE_DOWN MOVE_HOME MOVE_END";
pub const RUN_OP: &str = "idc_run";
// Keep the three allowlists in sync without repeating operation names.
macro_rules! session_ops {
    (files [$($file:literal),*], phone [$($phone:literal),*], other [$($other:literal),*]) => {
        pub const FILE_SESSION_OPS:&[&str]=&[$($file),*];
        pub const ADB_OPS:&[&str]=&[$($phone),*];
        pub const SESSION_OPS:&[&str]=&[$($file,)* $($phone,)* $($other),*];
    };
}
session_ops! {
    files [
        "idc_file_read",
        "idc_file_info",
        "idc_write_file",
        "idc_edit_file",
        "idc_move",
        "idc_search",
        "idc_doc_read",
        "idc_read_lines",
        "idc_edit_lines",
        "idc_backup_list",
        "idc_restore",
        "idc_image_read"
    ],
    phone [
        "idc_adb_devices",
        "idc_adb_shell",
        "idc_adb_push",
        "idc_adb_pull",
        "idc_adb_install",
        "idc_adb_connect",
        "idc_adb_pair",
        "idc_adb_screenshot",
        "idc_adb_input",
        "idc_adb_logcat",
        "idc_adb_awake",
        "idc_adb_launch",
        "idc_adb_info",
        "idc_adb_app_stop",
        "idc_adb_record"
    ],
    other [
        "idc_process_output",
        "idc_process_input",
        "idc_kill",
        "idc_android_build",
        "idc_screen_screenshot",
        "idc_screen_input",
        "idc_screen_batch",
        "idc_app_launch",
        "idc_system_health",
        "idc_agent_list",
        "idc_agent_start",
        "idc_window_list",
        "idc_window_activate",
        "idc_clipboard_get",
        "idc_clipboard_set",
        "idc_a11y_tree",
        "idc_a11y_act",
        "idc_batch",
        "idc_shell_exec"
    ]
}

/// C421: what a read-only shift may do, checked on this computer (the server checks the same list).
pub const READ_OPS: &[&str] = &[
    "idc_file_read",
    "idc_file_info",
    "idc_search",
    "idc_doc_read",
    "idc_read_lines",
    "idc_image_read",
    "idc_backup_list",
    "idc_system_health",
    "idc_process_output",
    "idc_window_list",
    "idc_screen_screenshot",
    "idc_adb_devices",
    "idc_adb_screenshot",
    "idc_adb_info",
    "idc_clipboard_get",
    "idc_a11y_tree",
    "idc_agent_list",
];

// Python rejects Unicode Cc and Cf except newline and tab. Rust strings
// cannot contain surrogate code points.
fn clean(s: &str, limit: usize) -> bool {
    s.len() <= limit
        && s.chars().all(|c| {
            if matches!(c, '\n' | '\t') {
                return true;
            }
            let format = matches!(c as u32,
            0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x890..=0x891 |
            0x8e2 | 0x180e | 0x200b..=0x200f | 0x202a..=0x202e |
            0x2060..=0x2064 | 0x2066..=0x206f | 0xfeff | 0xfff9..=0xfffb |
            0x110bd | 0x110cd | 0x13430..=0x1343f | 0x1bca0..=0x1bca3 |
            0x1d173..=0x1d17a | 0xe0001 | 0xe0020..=0xe007f);
            !c.is_control() && !format
        })
}
pub fn command_hash(s: &str) -> Result<String> {
    ensure!(
        clean(s, crate::extra::CMD_MAX) && !s.trim().is_empty(),
        "terminal command denied"
    );
    Ok(sha256(s.as_bytes()))
}
fn relative(s: &str) -> bool {
    clean(s, 512)
        && !s.contains(['\n', '\t'])
        && (!cfg!(windows) || !s.contains(['\\', ':']))
        && s.split('/').all(|p| !matches!(p, "" | "." | ".."))
}
/// Names Windows would change or treat as a device. The server does not know the system of the
/// computer, so this is an ordinary refusal of one call and not an invalid lease.
fn names_ok(a: &Value) -> bool {
    ["path", "from", "to", "apk", "local", "workdir", "project"]
        .iter()
        .filter_map(|key| a[*key].as_str())
        .flat_map(|path| path.split('/'))
        .all(|name| name == "." || idc_core::pathguard::windows_name_ok(name))
}
fn session(s: &str) -> bool {
    s.len() == 34
        && s.starts_with("s-")
        && s[2..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn keys(s: &str) -> bool {
    let mut parts = s.rsplit('+');
    let key = parts.next().unwrap_or("");
    let modifier = |v: &str| matches!(v, "ctrl" | "shift" | "alt" | "super");
    (parts.clone().count() <= 3 && parts.all(modifier))
        && (modifier(key)
            || key.len() == 1
                && key
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            || matches!(
                key,
                "esc"
                    | "enter"
                    | "backspace"
                    | "tab"
                    | "space"
                    | "delete"
                    | "up"
                    | "down"
                    | "left"
                    | "right"
                    | "home"
                    | "end"
                    | "pageup"
                    | "pagedown"
                    | "insert"
                    | "print"
                    | "f1"
                    | "f2"
                    | "f3"
                    | "f4"
                    | "f5"
                    | "f6"
                    | "f7"
                    | "f8"
                    | "f9"
                    | "f10"
                    | "f11"
                    | "f12"
            ))
}
fn digits(s: &str, n: usize) -> bool {
    !s.is_empty() && s.len() <= n && s.bytes().all(|b| b.is_ascii_digit())
}
fn lan(s: &str) -> bool {
    endpoint(s).is_some()
}
fn endpoint(s: &str) -> Option<String> {
    let (ip, port) = s.split_once(':')?;
    if !digits(port, 5) {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    let mut parts = ip.split('.');
    let mut bytes = [0u8; 4];
    for byte in &mut bytes {
        let v = parts.next()?;
        if !digits(v, 3) {
            return None;
        }
        *byte = v.parse().ok()?;
    }
    let ip = std::net::Ipv4Addr::from(bytes);
    (parts.next().is_none() && ip.is_private() && port != 0).then(|| format!("{ip}:{port}"))
}
fn package(s: &str) -> bool {
    s.len() <= 128
        && s.contains('.')
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && s.split('.')
            .all(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}
pub fn session_args(op: &str, a: &Value) -> Result<()> {
    let m = a
        .as_object()
        .ok_or_else(|| anyhow!("session object required"))?;
    let shape = |required: &str, optional: &str| {
        required.split_whitespace().all(|k| m.contains_key(k))
            && m.keys().all(|key| {
                required
                    .split_whitespace()
                    .chain(optional.split_whitespace())
                    .any(|k| k == key)
            })
    };
    let exact = |s: &str| shape(s, "");
    let s = |k: &str| a[k].as_str().unwrap_or("");
    let text = |k: &str, n| a[k].as_str().is_some_and(|v| clean(v, n));
    let num = |k: &str, l, h| a[k].as_u64().is_some_and(|v| (l..=h).contains(&v));
    let has = |k: &str| m.contains_key(k);
    let offset = num("offset_bytes", 0, (1 << 53) - 1);
    let command =
        || (!has("background") || a["background"] == true) && command_hash(s("command")).is_ok();
    let xy = |max, second: bool| {
        num("x", 0, max) && num("y", 0, max) && (!second || num("x2", 0, max) && num("y2", 0, max))
    };
    let app = || {
        (1..=64).contains(&s("app").chars().count())
            && s("app")
                .chars()
                .all(|c| c.is_alphanumeric() || "_ .+-".contains(c))
    };
    if ADB_OPS.contains(&op)
        && !matches!(op, "idc_adb_devices" | "idc_adb_pair" | "idc_adb_connect")
    {
        ensure!(serial_ok(s("serial")), "invalid serial");
    }
    let valid = match op {
        RUN_OP => {
            shape("command", "background wait_seconds")
                && command()
                && (!has("wait_seconds") || num("wait_seconds", 1, 50) && !has("background"))
        }
        "idc_read_lines" => {
            shape("path", "start_line count tail grep")
                && relative(s("path"))
                && (!has("start_line") || num("start_line", 1, 100_000_000))
                && (!has("count") || num("count", 1, 2000))
                && (!has("tail") || num("tail", 1, 2000) && !has("start_line"))
                && (!has("grep")
                    || !s("grep").is_empty() && text("grep", 200) && !s("grep").contains('\n'))
        }
        "idc_edit_lines" => {
            shape("path start_line end_line new_text", "expected_sha256")
                && relative(s("path"))
                && num("start_line", 1, 100_000_000)
                && a["end_line"].as_u64().is_some_and(|e| {
                    e + 1 >= a["start_line"].as_u64().unwrap_or(1) && e <= 100_000_000
                })
                && a["new_text"].is_string()
                && s("new_text").len() <= crate::extra::TEXT_MAX
                && (!has("expected_sha256")
                    || s("expected_sha256").len() == 64
                        && s("expected_sha256")
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
        }
        "idc_batch" => {
            exact("commands stop_on_error")
                && a["stop_on_error"].is_boolean()
                && a["commands"].as_array().is_some_and(|l| {
                    (1..=10).contains(&l.len())
                        && l.iter()
                            .all(|c| c.as_str().is_some_and(|c| command_hash(c).is_ok()))
                })
        }
        "idc_shell_exec" => {
            exact("session_id command wait_seconds")
                && session(s("session_id"))
                && command_hash(s("command")).is_ok()
                && !s("command").contains('\n')
                && num("wait_seconds", 1, 50)
        }
        "idc_backup_list" => m.is_empty() || exact("path") && relative(s("path")),
        "idc_restore" => exact("backup_id") && crate::extra::valid_id(s("backup_id")),
        "idc_image_read" => {
            shape("path", "page")
                && relative(s("path"))
                && [".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".pdf"]
                    .iter()
                    .any(|e| s("path").to_ascii_lowercase().ends_with(e))
                && (!has("page") || num("page", 1, 9999))
        }
        "idc_adb_info" => {
            exact("serial kind")
                && matches!(
                    s("kind"),
                    "battery" | "notifications" | "packages" | "display" | "storage"
                )
        }
        "idc_adb_app_stop" => exact("serial package") && package(s("package")),
        "idc_adb_record" => {
            exact("serial seconds local")
                && num("seconds", 1, 180)
                && relative(s("local"))
                && s("local").ends_with(".mp4")
        }
        "idc_process_output" => {
            exact("session_id stream offset_bytes")
                && session(s("session_id"))
                && matches!(s("stream"), "stdout" | "stderr")
                && offset
        }
        "idc_process_input" => {
            exact("session_id data add_newline")
                && session(s("session_id"))
                && text("data", crate::extra::CMD_MAX)
                && a["add_newline"].is_boolean()
        }
        "idc_kill" => exact("session_id") && session(s("session_id")),
        "idc_file_read" => exact("path offset_bytes") && relative(s("path")) && offset,
        "idc_file_info" => exact("path") && relative(s("path")),
        "idc_write_file" => {
            (exact("path content create_dirs")
                || (exact("path content create_dirs append") && a["append"].is_boolean()))
                && relative(s("path"))
                && a["content"].is_string()
                && s("content").len() <= crate::extra::TEXT_MAX
                && a["create_dirs"].is_boolean()
        }
        "idc_edit_file" => {
            exact("path old_string new_string expected_replacements")
                && relative(s("path"))
                && !s("old_string").is_empty()
                && a["new_string"].is_string()
                && s("new_string").len() + s("old_string").len() <= crate::extra::TEXT_MAX
                && num("expected_replacements", 1, 1000)
        }
        "idc_search" => {
            exact("path pattern mode max_results")
                && (s("path") == "." || relative(s("path")))
                && !s("pattern").is_empty()
                && text("pattern", 200)
                && matches!(s("mode"), "content" | "filename")
                && num("max_results", 1, 200)
        }
        "idc_doc_read" => {
            exact("path offset_chars") && relative(s("path")) && num("offset_chars", 0, 1 << 40)
        }
        "idc_move" => {
            exact("from to overwrite")
                && relative(s("from"))
                && relative(s("to"))
                && a["overwrite"].is_boolean()
        }
        "idc_screen_screenshot"
        | "idc_system_health"
        | "idc_agent_list"
        | "idc_window_list"
        | "idc_clipboard_get"
        | "idc_adb_devices" => m.is_empty(),
        "idc_clipboard_set" => exact("text") && text("text", 1000),
        "idc_window_activate" => {
            exact("window_id")
                && s("window_id")
                    .strip_prefix('{')
                    .and_then(|v| v.strip_suffix('}'))
                    .is_some_and(uuid)
        }
        "idc_a11y_tree" => shape("", "app") && (!has("app") || app()),
        "idc_a11y_act" => {
            shape("app path action", "name text")
                && app()
                && s("path").split('/').count() <= 41
                && s("path").split('/').all(|p| digits(p, 3))
                && matches!(s("action"), "press" | "focus" | "set_text")
                && (!has("name") || text("name", 200))
                && (has("text") == (s("action") == "set_text"))
                && (!has("text") || text("text", 1000))
        }
        "idc_agent_start" => {
            shape("agent prompt", "mode resume workdir")
                && (matches!(s("agent"), "codex" | "claude")
                    || cfg!(windows)
                        && s("agent") == "mcode"
                        && s("mode") == "edit"
                        && a["resume"] != true)
                && text("prompt", 8000)
                && !s("prompt").trim().is_empty()
                && (!has("mode") || matches!(s("mode"), "read" | "edit"))
                && (!has("resume") || a["resume"].is_boolean())
                && (!has("workdir") || relative(s("workdir")))
        }
        "idc_app_launch" => {
            exact("app")
                && !s("app").trim().is_empty()
                && s("app").chars().count() <= 512
                && !s("app").chars().any(|c| c.is_ascii_control())
        }
        "idc_screen_batch" => {
            exact("actions screenshot")
                && a["screenshot"].is_boolean()
                && a["actions"].as_array().is_some_and(|items| {
                    (1..=20).contains(&items.len())
                        && items.iter().all(|v| {
                            if v["action"] == "wait" {
                                v.as_object().is_some_and(|m| m.len() == 2)
                                    && v["ms"].as_u64().is_some_and(|n| n <= 2000)
                            } else {
                                session_args("idc_screen_input", v).is_ok()
                            }
                        })
                })
        }
        "idc_screen_input" => match s("action") {
            "move" | "click" | "double_click" | "right_click" => {
                exact("action x y") && xy(8192, false)
            }
            "scroll" => {
                exact("action x y amount")
                    && xy(8192, false)
                    && a["amount"]
                        .as_i64()
                        .is_some_and(|n| (1..=20).contains(&n.unsigned_abs()))
            }
            "drag" => exact("action x y x2 y2") && xy(8192, true),
            "keys" => exact("action keys") && keys(s("keys")),
            "text" => exact("action text") && !s("text").is_empty() && text("text", 1000),
            _ => false,
        },
        "idc_android_build" => {
            exact("project task")
                && relative(s("project"))
                && matches!(
                    s("task"),
                    "assembleDebug" | "testDebugUnitTest" | "lintDebug" | "clean"
                )
        }
        "idc_adb_connect" => m.is_empty() || exact("address") && lan(s("address")),
        "idc_adb_pair" => {
            exact("address code")
                && lan(s("address"))
                && s("code").len() == 6
                && digits(s("code"), 6)
        }
        "idc_adb_screenshot" => exact("serial"),
        "idc_adb_awake" => exact("serial on") && a["on"].is_boolean(),
        "idc_adb_launch" => exact("serial package") && package(s("package")),
        "idc_adb_logcat" => {
            shape("serial", "level package")
                && (!has("package") || package(s("package")))
                && (!has("level") || matches!(s("level"), "V" | "D" | "I" | "W" | "E"))
        }
        "idc_adb_shell" => shape("serial command", "background") && command(),
        "idc_adb_push" | "idc_adb_pull" => {
            exact("serial local remote")
                && relative(s("local"))
                && text("remote", 512)
                && s("remote").starts_with('/')
                && !s("remote").contains(['\n', '\t'])
                && !s("remote").split('/').any(|x| x == "..")
        }
        "idc_adb_install" => {
            exact("serial apk") && relative(s("apk")) && s("apk").ends_with(".apk")
        }
        "idc_adb_input" => match s("action") {
            "tap" => exact("serial action x y") && xy(4096, false),
            "swipe" => {
                exact("serial action x y x2 y2 duration_ms")
                    && xy(4096, true)
                    && num("duration_ms", 50, 5000)
            }
            "text" => {
                exact("serial action text")
                    && (1..=200).contains(&s("text").len())
                    && s("text").bytes().all(|c| (32..=126).contains(&c))
            }
            "key" => {
                exact("serial action key") && ANDROID_KEYS.split_whitespace().any(|k| k == s("key"))
            }
            _ => false,
        },
        _ => false,
    };
    ensure!(valid, "session arguments denied");
    Ok(())
}

// json.dumps(ensure_ascii=True) includes a space after every separator.
pub(crate) fn ascii_len(v: &Value) -> usize {
    match v {
        Value::String(s) => {
            2 + s
                .chars()
                .map(|c| match c {
                    '\n' | '\t' | '\r' | '\x08' | '\x0c' | '"' | '\\' => 2,
                    ' '..='~' => 1,
                    _ => 6 * c.len_utf16(),
                })
                .sum::<usize>()
        }
        Value::Object(m) => {
            2 + m.len().saturating_sub(1) * 2
                + m.iter()
                    .map(|(k, v)| ascii_len(&json!(k)) + 2 + ascii_len(v))
                    .sum::<usize>()
        }
        Value::Array(a) => {
            2 + a.len().saturating_sub(1) * 2 + a.iter().map(ascii_len).sum::<usize>()
        }
        _ => v.to_string().len(),
    }
}
/// Transport budget of one result (C324: 96 KB, the server accepts 128 KB bodies).
pub const RESULT_BUDGET: usize = 96000;
pub fn bounded(mut v: Value, keys: &[&str]) -> Result<Value> {
    while ascii_len(&v) > RESULT_BUDGET {
        let k = *keys
            .iter()
            .rev()
            .max_by_key(|k| ascii_len(&v[**k]))
            .ok_or_else(|| anyhow!("no output"))?;
        let s = string(&v[k])?;
        ensure!(!s.is_empty(), "oversized metadata");
        v[k] = json!(s.chars().take(s.chars().count() / 2).collect::<String>());
        v["truncated"] = json!(true);
    }
    Ok(v)
}
fn string(v: &Value) -> Result<&str> {
    v.as_str().ok_or_else(|| anyhow!("string required"))
}

pub(crate) fn stop_generation(data: &Path) -> Result<Vec<u8>> {
    let state = data.join("state");
    match fs::symlink_metadata(state.join("STOP")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => bail!("IDC_STOPPED"),
    }
    let mut generation = Vec::new();
    match options().read(true).open(state.join("STOP_GEN")) {
        Ok(file) => {
            ensure!(file.metadata()?.is_file());
            file.take(21).read_to_end(&mut generation)?;
            ensure!(
                (1..=20).contains(&generation.len()) && generation.iter().all(u8::is_ascii_digit),
                "invalid STOP generation"
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(generation)
}
use crate::shift::Config;
#[cfg(windows)]
const WINDOWS_ENV:&str="SYSTEMROOT WINDIR SYSTEMDRIVE COMSPEC PATH PATHEXT TEMP TMP USERPROFILE USERNAME USERDOMAIN HOMEDRIVE HOMEPATH APPDATA LOCALAPPDATA PROGRAMDATA PROGRAMFILES PROGRAMFILES(X86) PROGRAMW6432 COMMONPROGRAMFILES PROCESSOR_ARCHITECTURE NUMBER_OF_PROCESSORS OS PSMODULEPATH COMPUTERNAME";
struct Pipe {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
impl Pipe {
    fn spawn(mut cmd: Command, cfg: &Config, data: &Path) -> Result<Self> {
        #[cfg(target_os = "linux")]
        let scoped = cmd.as_std().get_program() == "/usr/bin/systemd-run";
        cmd.env_clear()
            .env("IDC_DATA_DIR", data)
            .env("IDC_STATE_DIR", data.join("state"))
            .env("IDC_SPOOL_DIR", data.join("spool"));
        #[cfg(windows)]
        {
            cmd.creation_flags(0x08000000);
            for (k, v) in std::env::vars_os() {
                if WINDOWS_ENV
                    .split_whitespace()
                    .any(|name| k.to_string_lossy().eq_ignore_ascii_case(name))
                {
                    cmd.env(k, v);
                }
            }
        }
        #[cfg(unix)]
        {
            let home =
                PathBuf::from(std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME required"))?);
            ensure!(home.is_absolute());
            let mut path = vec![home.join(".local/bin")];
            if let Some(p) = cfg.adb.as_deref().and_then(Path::parent) {
                path.push(p.to_owned());
            }
            path.extend(["/usr/local/bin", "/usr/bin", "/bin"].map(PathBuf::from));
            cmd.env("HOME", home)
                .env("PATH", std::env::join_paths(path)?)
                .env(
                    "LANG",
                    std::env::var("LANG").unwrap_or_else(|_| "C.UTF-8".into()),
                );
        }
        #[cfg(target_os = "linux")]
        if scoped {
            for key in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
                if let Some(v) = std::env::var_os(key) {
                    cmd.env(key, v);
                }
            }
        }
        if let Some(p) = &cfg.java_home {
            cmd.env("JAVA_HOME", p);
        }
        if let Some(p) = cfg
            .adb
            .as_deref()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .filter(|p| p.join("platform-tools").is_dir())
        {
            cmd.env("ANDROID_HOME", p);
        }
        let mut child = cmd
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
        })
    }
    async fn send(&mut self, msg: &Value) -> Result<()> {
        let mut buf = serde_json::to_vec(msg)?;
        buf.push(b'\n');
        self.input.write_all(&buf).await?;
        self.input.flush().await?;
        Ok(())
    }
    async fn recv(&mut self) -> Result<Value> {
        let mut line = Vec::new();
        let n = (&mut self.output)
            .take(4194305)
            .read_until(b'\n', &mut line)
            .await?;
        ensure!(
            n <= 4194304 && line.last() == Some(&b'\n'),
            "invalid child frame"
        );
        Ok(serde_json::from_slice(&line)?)
    }
    async fn close(self) {
        let Self {
            mut child, input, ..
        } = self;
        drop(input);
        if timeout(Duration::from_secs(8), child.wait()).await.is_err() {
            let _ = child.kill().await;
        }
    }
}
struct Mcp {
    pipe: Pipe,
    id: u64,
}
impl Mcp {
    async fn rpc(&mut self, method: &str, params: Value, seconds: u64) -> Result<Value> {
        self.id += 1;
        timeout(Duration::from_secs(seconds), async {
            self.pipe
                .send(&json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}))
                .await?;
            loop {
                let mut msg = self.pipe.recv().await?;
                ensure!(msg.is_object(), "invalid agent response");
                if msg["id"].is_null() {
                    continue;
                }
                ensure!(
                    msg["id"] == self.id
                        && msg["jsonrpc"] == "2.0"
                        && msg.get("error").is_none()
                        && msg.get("result").is_some(),
                    "agent response"
                );
                return Ok(msg["result"].take());
            }
        })
        .await?
    }
    async fn tool(&mut self, op: &str, args: Value) -> Result<Value> {
        let secs = args["timeout_ms"]
            .as_u64()
            .map(|ms| ms / 1000 + 6)
            .unwrap_or(8)
            .max(8);
        let r = self
            .rpc("tools/call", json!({"name":op,"arguments":args}), secs)
            .await?;
        if r["isError"] == true
            && r["content"][0]["text"]
                .as_str()
                .is_some_and(|s| s.contains(idc_core::pathguard::PRIVATE_FOLDER))
        {
            bail!(idc_core::pathguard::PRIVATE_FOLDER);
        }
        ensure!(
            r["isError"] != true
                && r["content"].as_array().is_some_and(|a| a.len() == 1)
                && r["content"][0]["type"] == "text",
            "agent denied"
        );
        Ok(serde_json::from_str(string(&r["content"][0]["text"])?)?)
    }
}
fn short(s: &str) -> &str {
    std::str::from_utf8(&s.as_bytes()[..crate::extra::TEXT_MAX.min(s.len())])
        .unwrap_or_else(|e| &s[..e.valid_up_to()])
}
// Keep nested desktop JSON valid when the ASCII transport budget is tighter
// than the UTF-8 limit. Only drop whole windows or whole characters.
#[cfg(any(windows, test))]
fn win_output(mut d: Value) -> Result<Value> {
    let first = run_output(&d, false)?;
    if first["truncated"] != true || d["truncated"] == true || d["exit_code"] != 0 {
        return Ok(first);
    }
    let Ok(mut data) = serde_json::from_str::<Value>(string(&d["output"])?) else {
        return Ok(first);
    };
    loop {
        if let Some(rows) = data["windows"].as_array_mut() {
            if rows.pop().is_none() {
                return Ok(first);
            }
        } else if let Some(text) = data["text"].as_str().filter(|s| !s.is_empty()) {
            data["text"] = json!(text
                .chars()
                .take(text.chars().count() * 9 / 10)
                .collect::<String>());
            data["truncated"] = json!(true);
        } else {
            return Ok(first);
        }
        d["output"] = json!(data.to_string());
        let mut result = run_output(&d, false)?;
        if result["truncated"] != true {
            result["truncated"] = json!(true);
            return Ok(result);
        }
    }
}

fn run_output(d: &Value, bg: bool) -> Result<Value> {
    let out = string(&d["output"])?;
    let err = string(&d["stderr"])?;
    let mut v = json!({"exit_code":d["exit_code"],"output":short(out),"stderr":short(err),"truncated":d["truncated"]==true||out.len()>crate::extra::TEXT_MAX||err.len()>crate::extra::TEXT_MAX});
    if bg {
        v["session_id"] = d["session_id"].clone();
        v["running"] = d["running"].clone()
    }
    bounded(v, &["output", "stderr"])
}
fn page(d: &Value, offset: u64) -> Result<Value> {
    let dropped = !d["dropped_from"].is_null();
    ensure!(
        d["next_offset"]
            .as_u64()
            .is_some_and(|n| n >= offset || dropped)
            && d["running"].is_boolean(),
        "invalid process page"
    );
    let mut v = bounded(
        json!({"data":short(string(&d["data"])?),"next_offset":d["next_offset"],"dropped":dropped,"running":d["running"],"exit_code":d["exit_code"],"truncated":false}),
        &["data"],
    )?;
    if v["truncated"] == true {
        let start = if dropped {
            d["dropped_to"].as_u64().unwrap_or(offset)
        } else {
            offset
        };
        v["next_offset"] = json!(start
            .checked_add(string(&v["data"])?.len() as u64)
            .ok_or_else(|| anyhow!("invalid offset"))?);
    }
    Ok(v)
}
fn project(d: &Value, fields: &str) -> Value {
    let mut out = json!({});
    for k in fields.split_whitespace() {
        out[k] = d[k].clone()
    }
    out
}
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
pub struct TerminalAgent {
    mcp: Mcp,
    helper: Option<Pipe>,
    cfg: Config,
    data: PathBuf,
    /// C378: root of the file tools (workspace or home folder).
    files: PathBuf,
    temp: Scratch,
    generation: Vec<u8>,
    #[cfg(windows)]
    screen: Option<Screen>,
    #[cfg(windows)]
    jobs: Vec<std::os::windows::io::OwnedHandle>,
    #[cfg(windows)]
    adb_server: bool,
    #[cfg(target_os = "linux")]
    scope: Option<String>,
    phone_transfers: PhoneTransfers,
    awake: HashMap<String, String>,
    widths: HashMap<String, u64>,
    /// A run with wait_seconds keeps a command that outlives the wait as a background session.
    keep_running: bool,
    /// Where the last idc_shell_exec of each shell session stopped reading.
    shell_offsets: HashMap<String, u64>,
    pub(crate) apps: tokio::sync::watch::Sender<bool>,
}
impl TerminalAgent {
    pub async fn open(cfg: &Config, data: &Path) -> Result<Self> {
        Self::open_with(cfg, data, false, false).await
    }
    /// C339: with `sandbox` the shift's commands may change files only in the workspace, the shift
    /// folder and /tmp (Linux Landlock through setpriv, no root). Without Landlock the shift refuses to start.
    pub async fn open_with(
        cfg: &Config,
        data: &Path,
        sandbox: bool,
        files_home: bool,
    ) -> Result<Self> {
        ensure!(
            cfg.workspace.is_absolute()
                && data.is_absolute()
                && crate::platform::ordinary_user()
                && crate::platform::is_private(&data.symlink_metadata()?, true),
            "private terminal required"
        );
        let generation = stop_generation(data)?;
        // C378: the root of the file tools: the workspace, or the user's home folder when the owner chose it.
        let files = if files_home && !sandbox {
            std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                .map(PathBuf::from)
                .filter(|h| h.is_absolute() && h.is_dir() && cfg.workspace.starts_with(h))
                .unwrap_or_else(|| cfg.workspace.clone())
        } else {
            cfg.workspace.clone()
        };
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let mut builder = builder;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        let path = data.join(format!(".mcp-{}-{}", std::process::id(), now()));
        builder.create(&path)?;
        let temp = Scratch(path);
        let file = temp.0.join("config.toml");
        let mut config = options().write(true).create_new(true).open(&file)?;
        writeln!(
            config,
            "protected_dirs = {}",
            serde_json::to_string(&crate::platform::protected_dirs())?
        )?;
        writeln!(config,"profile = \"trusted\"\nshell_enabled = true\nremote_shell_enabled = true\nroots = [{}]\npolicy_default = \"deny\"\n[policy.tools]",serde_json::to_string(&files)?)?;
        for name in [
            "run",
            "process_output",
            "process_input",
            "kill",
            "read_file",
            "file_info",
            "write_file",
            "edit_file",
            "move",
            "search",
        ] {
            writeln!(config, "idc_{name} = \"allow\"")?
        }
        if sandbox {
            // C421: only the commands are confined (idc-agent does it for each one), so they cannot
            // touch the shift's own state, backups or logs. Files of the workspace go through the
            // agent's folder handles. "scratch" is for programs that need a private folder.
            let scratch = data.join("scratch");
            if !scratch.is_dir() {
                builder.create(&scratch)?;
            }
            let dirs = [
                cfg.workspace.canonicalize()?,
                scratch,
                PathBuf::from("/tmp"),
                PathBuf::from("/dev"),
            ];
            writeln!(
                config,
                "[limits]\nread_only_workspace_view = {}\nshell_write_dirs = {}",
                cfg.limits.read_only_workspace_view,
                serde_json::to_string(&dirs)?
            )?;
        }
        drop(config);
        #[cfg(target_os = "linux")]
        let scope = shift_scope(data).await;
        #[cfg(unix)]
        let mut cmd = {
            #[cfg(target_os = "linux")]
            let mut c = scope
                .as_deref()
                .map(scope_command)
                .unwrap_or_else(|| Command::new("/usr/bin/setpriv"));
            #[cfg(not(target_os = "linux"))]
            let mut c = Command::new("/usr/bin/setpriv");
            c.arg("--no-new-privs");
            if sandbox {
                ensure!(
                    landlock_available(),
                    "workspace-only mode needs Landlock (setpriv 2.40+)"
                );
            }
            c.arg("--").arg(cfg.agent.canonicalize()?);
            c
        };
        #[cfg(windows)]
        let mut cmd = {
            ensure!(
                !sandbox,
                "workspace-only mode is not available on Windows yet"
            );
            Command::new(&cfg.agent)
        };
        cmd.args(["mcp", "--config"]).arg(file);
        let mut mcp = Mcp {
            pipe: Pipe::spawn(cmd, cfg, data)?,
            id: 1,
        };
        let init = json!({
            "protocolVersion":"2025-11-25",
            "capabilities":{},
            "clientInfo":{"name":"kassentra-terminal","version":"1"}
        });
        let reply = mcp.rpc("initialize", init, 5).await?;
        ensure!(reply["protocolVersion"] == "2025-11-25", "agent protocol");
        timeout(
            Duration::from_secs(5),
            mcp.pipe
                .send(&json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})),
        )
        .await??;
        Ok(Self {
            mcp,
            helper: None,
            cfg: cfg.clone(),
            data: data.to_owned(),
            files,
            temp,
            generation,
            #[cfg(windows)]
            screen: None,
            #[cfg(windows)]
            jobs: Vec::new(),
            #[cfg(windows)]
            adb_server: false,
            #[cfg(target_os = "linux")]
            scope,
            phone_transfers: HashMap::new(),
            awake: HashMap::new(),
            widths: HashMap::new(),
            keep_running: false,
            shell_offsets: HashMap::new(),
            apps: tokio::sync::watch::channel(false).0,
        })
    }
    async fn run_command(&mut self, command: &str, background: bool, cwd: &Path) -> Result<Value> {
        self.shell(command, background, cwd, 2500).await
    }
    async fn shell(
        &mut self,
        command: &str,
        background: bool,
        cwd: &Path,
        ms: u64,
    ) -> Result<Value> {
        run_output(
            &self.shell_result(command, background, cwd, ms).await?,
            background,
        )
    }
    async fn shell_result(
        &mut self,
        command: &str,
        background: bool,
        cwd: &Path,
        ms: u64,
    ) -> Result<Value> {
        let shell = if cfg!(windows) { "cmd" } else { "/bin/sh" };
        let d=self.mcp.tool(RUN_OP,json!({"command":command,"background":background,"cwd":cwd,"shell":shell,"timeout_ms":ms})).await?;
        ensure!(
            session(string(&d["session_id"])?)
                && d["running"].is_boolean()
                && d.get("exit_code")
                    .is_some_and(|x| x.is_null() || x.is_i64()),
            "terminal result invalid"
        );
        if !background && d["running"] == true && !self.keep_running {
            self.mcp
                .tool(
                    "idc_kill",
                    json!({"session_id":d["session_id"],"grace_ms":500}),
                )
                .await?;
            bail!("terminal result not final")
        }
        Ok(d)
    }
    /// Commands one after another, each up to 20 s and all of them up to 50 s; one result per command.
    async fn run_batch(&mut self, list: &[Value], stop_on_error: bool) -> Result<Value> {
        let started = std::time::Instant::now();
        let cwd = self.cfg.workspace.clone();
        let share = crate::extra::TEXT_MAX / list.len().max(1);
        let mut results = Vec::new();
        for c in list {
            let left = 50_000u64.saturating_sub(started.elapsed().as_millis() as u64);
            if left < 500 {
                break;
            }
            let command = string(c)?;
            let d = self
                .shell_result(command, false, &cwd, left.min(20_000))
                .await;
            let row = match d {
                Ok(d) => {
                    let (out, t1) = crate::extra::shorten(string(&d["output"])?, share);
                    let (err, t2) = crate::extra::shorten(string(&d["stderr"])?, share / 4);
                    json!({"exit_code": d["exit_code"].as_i64().unwrap_or(-1), "output": out, "stderr": err, "truncated": d["truncated"] == true || t1 || t2})
                }
                Err(_) => {
                    json!({"exit_code": -1, "output": "", "stderr": "timed out or failed", "truncated": false})
                }
            };
            let failed = row["exit_code"] != 0;
            results.push(row);
            if failed && stop_on_error {
                break;
            }
        }
        Ok(json!({ "results": results }))
    }
    /// One command line in a background shell session; waits for an end marker with the exit code.
    async fn shell_exec(&mut self, a: &Value) -> Result<Value> {
        let sid = string(&a["session_id"])?.to_owned();
        let nonce = crate::extra::marker_nonce();
        let tail = if cfg!(windows) {
            format!(" & echo __IDC_{nonce}_%errorlevel%")
        } else {
            format!("; echo \"__IDC_{nonce}_$?\"")
        };
        let line = format!("{}{tail}", string(&a["command"])?);
        let w = self
            .mcp
            .tool(
                "idc_process_input",
                json!({"session_id": sid, "data": line, "add_newline": true}),
            )
            .await?;
        ensure!(w["bytes_written"].is_u64(), "shell session is not writable");
        let mut offset = *self.shell_offsets.get(&sid).unwrap_or(&0);
        let deadline = std::time::Instant::now()
            + Duration::from_secs(a["wait_seconds"].as_u64().unwrap_or(10));
        let mut text = String::new();
        let mut base = offset;
        loop {
            let d = self
                .mcp
                .tool("idc_process_output", json!({"session_id": sid, "stream": "stdout", "offset": offset, "max_bytes": crate::extra::TEXT_MAX}))
                .await?;
            let chunk = string(&d["data"])?;
            let next = d["next_offset"]
                .as_u64()
                .unwrap_or(offset + chunk.len() as u64);
            if d["dropped_from"].is_u64() && text.is_empty() {
                base = d["dropped_to"].as_u64().unwrap_or(offset);
            }
            text.push_str(chunk);
            offset = next;
            if let Some((out, code, end)) = crate::extra::find_marker(&text, &nonce) {
                let done_at = base + end as u64;
                self.shell_offsets.insert(sid.clone(), done_at);
                let (out, cut) = crate::extra::shorten(&out, crate::extra::TEXT_MAX);
                return Ok(
                    json!({"output": out, "done": true, "exit_code": code, "next_offset": done_at, "truncated": cut}),
                );
            }
            if d["running"] == false {
                self.shell_offsets.insert(sid.clone(), offset);
                let (out, cut) = crate::extra::shorten(&text, crate::extra::TEXT_MAX);
                return Ok(
                    json!({"output": out, "done": true, "exit_code": d["exit_code"].as_i64(), "next_offset": offset, "truncated": cut}),
                );
            }
            if std::time::Instant::now() >= deadline {
                self.shell_offsets.insert(sid.clone(), offset);
                let (out, cut) = crate::extra::shorten(&text, crate::extra::TEXT_MAX);
                return Ok(
                    json!({"output": out, "done": false, "exit_code": null, "next_offset": offset, "truncated": cut}),
                );
            }
            if chunk.is_empty() {
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
    }
    async fn file(&mut self, op: &str, a: &Value) -> Result<Value> {
        if op == "idc_doc_read" {
            return doc_read(&self.files, &self.temp.0, a).await;
        }
        // C376: a part of a large file goes to its end; the path stays inside the workspace and is not a link.
        if op == "idc_write_file" && a["append"] == true {
            return append_part(&self.files, a);
        }
        let mut args = a.clone();
        if let Some(m) = args.as_object_mut() {
            m.remove("append");
        }
        for key in ["path", "from", "to"] {
            if let Some(v) = a.get(key) {
                args[key] = json!(self.files.join(string(v)?))
            }
        }
        if op == "idc_file_read" {
            args["encoding"] = json!("base64");
            args["max_bytes"] = json!(crate::extra::TEXT_MAX);
            let d = self.mcp.tool("idc_read_file", args).await?;
            let raw = decode(string(&d["data"])?).ok_or_else(|| anyhow!("invalid file page"))?;
            ensure!(
                raw.len() <= crate::extra::TEXT_MAX
                    && d["total_bytes"].is_u64()
                    && d["next_offset"] == a["offset_bytes"].as_u64().unwrap() + raw.len() as u64,
                "invalid file page"
            );
            return Ok(project(&d, "data next_offset total_bytes"));
        }
        // C324: keep the old content before it is replaced, so the AI or the owner can put it back.
        let backup_id = match op {
            "idc_write_file" | "idc_edit_file" => {
                crate::extra::backup(&self.files, &self.data, string(&a["path"])?)
                    .ok()
                    .flatten()
            }
            "idc_move" if a["overwrite"] == true => {
                crate::extra::backup(&self.files, &self.data, string(&a["to"])?)
                    .ok()
                    .flatten()
            }
            _ => None,
        };
        let with_backup = |mut v: Value| {
            if let Some(id) = &backup_id {
                v["backup_id"] = json!(id);
            }
            v
        };
        let d = self.mcp.tool(op, args).await?;
        Ok(match op {
            "idc_file_info" => project(&d, "size is_dir is_file is_symlink modified_unix readonly"),
            "idc_write_file" => with_backup(project(&d, "bytes_written sha256")),
            "idc_edit_file" => with_backup(project(&d, "replacements bytes_written sha256")),
            "idc_move" => json!({"moved":true}),
            "idc_search" => search_result(&d, &self.files),
            _ => bail!("invalid file operation"),
        })
    }
    pub async fn execute(
        &mut self,
        op: &str,
        a: &Value,
        approved: Option<&str>,
        q: &mut HttpsQueue,
    ) -> Result<Value> {
        ensure!(
            !cfg!(windows) || names_ok(a),
            "this file name is not allowed on Windows"
        );
        ensure!(
            self.mcp.pipe.child.try_wait()?.is_none()
                && stop_generation(&self.data)? == self.generation,
            "terminal stopped"
        );
        session_args(op, a)?;
        match op {
            RUN_OP => {
                let command = string(&a["command"])?;
                ensure!(
                    approved == Some(command_hash(command)?.as_str()),
                    "command does not match approval"
                );
                if let Some(wait) = a["wait_seconds"].as_u64() {
                    self.keep_running = true;
                    let d = self
                        .shell_result(command, false, &self.cfg.workspace.clone(), wait * 1000)
                        .await;
                    self.keep_running = false;
                    let d = d?;
                    return run_output(&d, d["running"] == true);
                }
                self.run_command(
                    command,
                    a["background"] == true,
                    &self.cfg.workspace.clone(),
                )
                .await
            }
            "idc_process_output" => {
                let d=self.mcp.tool(op,json!({"session_id":a["session_id"],"stream":a["stream"],"offset":a["offset_bytes"],"max_bytes":crate::extra::TEXT_MAX})).await?;
                finish_phone(&mut self.phone_transfers, string(&a["session_id"])?, &d)?;
                page(&d, a["offset_bytes"].as_u64().unwrap())
            }
            "idc_process_input" => {
                let d = self.mcp.tool(op, a.clone()).await?;
                ensure!(d["bytes_written"].is_u64());
                Ok(project(&d, "bytes_written"))
            }
            "idc_kill" => {
                let d = self
                    .mcp
                    .tool(op, json!({"session_id":a["session_id"],"grace_ms":2000}))
                    .await?;
                Ok(json!({"stopped":d["stopped"]==true,"exit_code":d["exit_code"].as_i64()}))
            }
            "idc_batch" => {
                let list = a["commands"].as_array().cloned().unwrap_or_default();
                ensure!(
                    approved == Some(crate::extra::batch_hash(&a["commands"])?.as_str()),
                    "batch does not match approval"
                );
                self.run_batch(&list, a["stop_on_error"] != false).await
            }
            "idc_shell_exec" => self.shell_exec(a).await,
            "idc_read_lines" => crate::extra::read_lines(&self.files, a),
            "idc_edit_lines" => crate::extra::edit_lines(&self.files, &self.data, a),
            "idc_backup_list" => crate::extra::backup_list(&self.files, &self.data, a),
            "idc_restore" => crate::extra::restore(&self.files, &self.data, a),
            "idc_image_read" => crate::extra::image_read(&self.files, &self.temp.0, a).await,
            op if FILE_SESSION_OPS.contains(&op) => self.file(op, a).await,
            "idc_agent_list" | "idc_system_health" => {
                let health = op == "idc_system_health";
                let read_only = q.read_only;
                let ws = self.cfg.workspace.clone();
                let output = timeout(
                    Duration::from_secs(15),
                    tokio::task::spawn_blocking(move || {
                        if health {
                            crate::health::snapshot().to_string()
                        } else {
                            crate::agents::list_in(
                                crate::platform::Os::current(),
                                None,
                                Some(&ws),
                                read_only,
                            )
                            .into_iter()
                            .map(|(name, v)| format!("{name} {v}\n"))
                            .collect()
                        }
                    }),
                )
                .await??;
                run_output(
                    &json!({"exit_code":0,"output":output,"stderr":"","truncated":false}),
                    false,
                )
            }
            "idc_agent_start" => self.agent_start(a).await,
            "idc_android_build" => self.build(a).await,
            #[cfg(unix)]
            "idc_adb_screenshot" => {
                ensure!(self.cfg.adb.is_some(), "phone tools unavailable");
                self.helper_call(op, a, q).await
            }
            #[cfg(windows)]
            "idc_adb_screenshot" => {
                self.adb_server().await?;
                self.phone_shot(string(&a["serial"])?).await
            }
            op if ADB_OPS.contains(&op) => {
                #[cfg(windows)]
                self.adb_server().await?;
                self.phone(op, a).await
            }
            #[cfg(windows)]
            "idc_screen_screenshot"
            | "idc_app_launch"
            | "idc_screen_input"
            | "idc_screen_batch"
            | "idc_window_list"
            | "idc_window_activate"
            | "idc_clipboard_get"
            | "idc_clipboard_set" => self.desktop(op, a, q).await,
            #[cfg(windows)]
            "idc_a11y_tree" | "idc_a11y_act" => Ok(json!({"error":true})),
            #[cfg(windows)]
            _ => bail!("unsupported operation"),
            #[cfg(unix)]
            _ => {
                let result = self.helper_call(op, a, q).await?;
                if op == "idc_app_launch" && result["pid"].is_u64() {
                    self.apps.send_replace(true);
                }
                Ok(result)
            }
        }
    }
    async fn agent_start(&mut self, a: &Value) -> Result<Value> {
        let cwd = self.cfg.workspace.join(a["workdir"].as_str().unwrap_or(""));
        ensure!(
            cwd.is_dir()
                && cwd
                    .canonicalize()?
                    .starts_with(self.cfg.workspace.canonicalize()?),
            "invalid agent workdir"
        );
        let mark = crate::agents::session_mark(
            &self.cfg.state_dir,
            &cwd,
            string(&a["agent"])?,
            a["resume"] == true,
        )?;
        let plan = crate::agents::start_argv(
            string(&a["agent"])?,
            match a["mode"].as_str().unwrap_or("read") {
                "read" => crate::agents::Mode::Read,
                "edit" => crate::agents::Mode::Edit,
                _ => bail!("invalid mode"),
            },
            a["resume"] == true,
            crate::platform::Os::current(),
        )?;
        ensure!(!plan.argv.is_empty());
        let prompt = self.temp.0.join(format!("prompt-{}", self.mcp.id));
        let mut f = options().write(true).create_new(true).open(&prompt)?;
        f.write_all(string(&a["prompt"])?.as_bytes())?;
        drop(f);
        let mut cmd = String::new();
        for crate::agents::EnvChange { key, value } in plan.env {
            ensure!(!key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
            #[cfg(unix)]
            match value {
                Some(v) => cmd.push_str(&format!("export {key}={}; ", quote(&v)?)),
                None => cmd.push_str(&format!("unset {key}; ")),
            }
            #[cfg(windows)]
            cmd.push_str(&format!(
                "set {} && ",
                quote(&format!("{key}={}", value.unwrap_or_default()))?
            ));
        }
        #[cfg(unix)]
        cmd.push_str("exec ");
        for (index, arg) in plan.argv.iter().enumerate() {
            // The final /c argument for an npm shim is already quoted by agents.
            if index + 1 == plan.argv.len() && plan.raw_command.as_ref() == Some(arg) {
                cmd.push_str(arg);
            } else if cfg!(windows) && plain_arg(arg) {
                // cmd.exe reads a quoted "/c" together with the next quote.
                cmd.push_str(arg);
            } else {
                cmd.push_str(&quote(arg)?);
            }
            cmd.push(' ');
        }
        cmd.push_str("< ");
        cmd.push_str(&quote(
            prompt.to_str().ok_or_else(|| anyhow!("invalid path"))?,
        )?);
        let out = self.run_command(&cmd, true, &cwd).await?;
        if (out["running"] == true || out["exit_code"] == 0) && !mark.try_exists()? {
            options()
                .write(true)
                .create_new(true)
                .open(mark)?
                .write_all(b"started")?;
        }
        Ok(out)
    }
    #[cfg(unix)]
    async fn helper_call(&mut self, op: &str, a: &Value, q: &mut HttpsQueue) -> Result<Value> {
        if self.helper.is_none() {
            let cfg = &self.cfg;
            ensure!(
                cfg.scripts.is_absolute(),
                "absolute helper directory required"
            );
            let mut cmd = Command::new("/usr/bin/python3");

            cmd.args(["-I", "-B", "-u", "-c", HELPER]).arg(&cfg.scripts);
            let mut pipe = Pipe::spawn(cmd, cfg, &self.data)?;
            pipe.send(&json!({
                "agent":cfg.agent,"workspace_root":cfg.workspace,"terminal_data":self.data,
                "adb":cfg.adb,"gradle":cfg.gradle,"java_home":cfg.java_home
            }))
            .await?;
            self.helper = Some(pipe);
        }
        let helper = self.helper.as_mut().unwrap();
        let result = timeout(
            Duration::from_secs(if op == "idc_screen_batch" { 90 } else { 35 }),
            async {
                helper.send(&json!({"op":op,"args":a})).await?;
                relay(helper, &mut self.mcp, q, op).await
            },
        )
        .await;
        match result {
            Ok(Ok(out)) => Ok(out),
            _ => {
                if let Some(helper) = self.helper.take() {
                    helper.close().await
                }
                bail!("helper failed")
            }
        }
    }
    pub async fn close(mut self) {
        #[cfg(windows)]
        self.jobs.clear();
        // EOF also interrupts a pending authorization callback. Never service
        // another helper tool request after STOP or grant revocation.
        if let Some(helper) = self.helper.take() {
            helper.close().await
        }
        for (serial, old) in std::mem::take(&mut self.awake) {
            let _ = self.restore_timeout(&serial, &old).await;
        }
        self.mcp.pipe.close().await;
        #[cfg(target_os = "linux")]
        stop_shift_scope(self.scope.as_deref(), &self.data).await;
    }
}
/// Switches and simple paths that cmd.exe must get without quotes.
fn plain_arg(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/\\:._-=".contains(&c))
}
#[cfg(unix)]
fn quote(s: &str) -> Result<String> {
    Ok(unix_quote(s))
}
#[cfg(windows)]
fn quote(s: &str) -> Result<String> {
    ensure!(
        !s.contains(['%', '!', '"', '\r', '\n']),
        "unsafe cmd argument"
    );
    Ok(format!("\"{s}\""))
}

// The helper has no credentials or MCP child. Tool requests go through this
// shift's one audited agent. Each guarded batch step rechecks the pinned epoch.
#[cfg(unix)]
async fn relay(
    helper: &mut Pipe,
    mcp: &mut Mcp,
    queue: &mut HttpsQueue,
    op: &str,
) -> Result<Value> {
    loop {
        let msg = helper.recv().await?;
        if let Some(out) = msg.get("outcome") {
            ensure!(out.is_object());
            return Ok(out.clone());
        }
        let answer = if msg["active"] == true {
            let active = queue
                .grant()
                .await
                .is_ok_and(|v| v.is_some_and(|end| end > now()))
                && queue.allows(op);
            json!(active)
        } else {
            let name = string(&msg["tool"])?;
            ensure!(matches!(name, "idc_run" | "idc_kill"));
            mcp.tool(name, msg["args"].clone())
                .await
                .unwrap_or(Value::Null)
        };
        helper.send(&answer).await?;
    }
}

// Linux keeps the existing desktop helpers and Pillow phone image conversion.
#[cfg(unix)]
const HELPER: &str = r#"
import sys, os, json, base64, threading, signal
# systemd signals the whole control group. The service closes this helper by EOF, so
# programs are closed first. A handler (not SIG_IGN) is reset in launched programs.
signal.signal(signal.SIGTERM,lambda *_:None)
sys.path.insert(0,sys.argv[1])
from sites_linux_info import TerminalAgent
def read():
    line=sys.stdin.buffer.readline()
    if not line:raise SystemExit
    return json.loads(line)
def send(v):
    print(json.dumps(v,allow_nan=False),flush=True)
def ask(v):
    send(v)
    reply=read()
    if reply is None: raise RuntimeError('agent denied')
    return reply
os.umask(0o077)
t=TerminalAgent(**read(),user_env=True)
t.desktop_env=dict(os.environ)
t._tool=lambda name,args:ask(dict(tool=name,args=args))
# Rust watches the pinned grant concurrently while an app is open.
# The helper monitor checks STOP locally. Only the main thread owns stdio.
t.active=lambda:threading.current_thread() is not threading.main_thread() or ask(dict(active=True))
def dispatch(op,a):
    if op=='idc_adb_screenshot':return t._adb(op,a)
    if op in ('idc_screen_batch','idc_app_launch'):
        t.generation=t._stop_generation()
        t._intent(op)
        return t._batch(a) if op=='idc_screen_batch' else t._launch(a['app'])
    if op=='idc_screen_screenshot':return t._desktop_shot()
    if op=='idc_screen_input':return t._desktop_input(a)
    return t._desktop(op,a)
try:
    while True:
        job=read()
        try:
            result=dispatch(job['op'],job['args'])
            if '_blob' in result:result['_blob']=base64.b64encode(result['_blob']).decode()
        except Exception:
            result={'error':True}
        send(dict(outcome=result))
finally:
    t.closing.set()
    t._close_apps()

"#;

/// C376: append one part (<= TEXT_MAX) to a workspace file; the file may grow to 512 MB.
fn append_part(workspace: &std::path::Path, a: &Value) -> Result<Value> {
    let rel = a["path"]
        .as_str()
        .ok_or_else(|| anyhow!("invalid file path"))?;
    if a["create_dirs"] == true {
        if let Some(parent) = std::path::Path::new(rel).parent() {
            if !parent.as_os_str().is_empty() {
                crate::wsdir::create_dirs(workspace, parent)?;
            }
        }
    }
    let data = a["content"]
        .as_str()
        .ok_or_else(|| anyhow!("invalid content"))?
        .as_bytes();
    let total = crate::wsdir::append(workspace, rel, data, 512 * 1024 * 1024)?;
    Ok(json!({"bytes_written": data.len(), "total_bytes": total, "appended": true}))
}

#[cfg(test)]
mod name_tests {
    use super::*;
    #[test]
    fn odd_windows_names_are_a_plain_refusal() {
        for bad in ["a/NUL.txt", "dir./b", "com1", "b "] {
            let a = json!({"path":bad,"content":"x","create_dirs":false});
            assert!(!names_ok(&a), "{bad}");
        }
        let odd = json!({"path":"a/NUL.txt","content":"x","create_dirs":false});
        assert!(session_args("idc_write_file", &odd).is_ok());
        assert!(names_ok(&json!({"path":"."})));
        assert!(names_ok(&json!({"from":"a/b.txt","to":"тест/c.txt"})));
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn append_part_grows_a_file_inside_the_workspace() {
        let w = std::env::temp_dir().join(format!("idc-append-{}", std::process::id()));
        std::fs::create_dir_all(&w).unwrap();
        let a = |p: &str, c: &str| json!({"path": p, "content": c, "create_dirs": true, "append": true});
        assert_eq!(
            super::append_part(&w, &a("d/x.txt", "ab")).unwrap()["total_bytes"],
            2
        );
        assert_eq!(
            super::append_part(&w, &a("d/x.txt", "cd")).unwrap()["total_bytes"],
            4
        );
        assert_eq!(std::fs::read_to_string(w.join("d/x.txt")).unwrap(), "abcd");
        assert!(super::append_part(&w, &a("../escape.txt", "x")).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hostname", w.join("link.txt")).unwrap();
            assert!(super::append_part(&w, &a("link.txt", "x")).is_err());
        }
        std::fs::remove_dir_all(&w).ok();
    }

    use super::*;
    #[test]
    fn desktop_json_survives_transport_limits() {
        for payload in [
            json!({"text":"я".repeat(20000),"truncated":false}),
            json!({"screen":{},"windows":vec!["я".repeat(3000);12]}),
        ] {
            let d =
                json!({"output":payload.to_string(),"stderr":"","exit_code":0,"truncated":false});
            let v = win_output(d).unwrap();
            assert!(ascii_len(&v) <= RESULT_BUDGET);
            let data: Value = serde_json::from_str(v["output"].as_str().unwrap()).unwrap();
            if payload["text"].is_string() {
                assert_eq!(data["truncated"], true);
                assert!(data["text"].as_str().unwrap().starts_with('я'));
            } else {
                let n = data["windows"].as_array().unwrap().len();
                assert!((1..12).contains(&n), "{n}");
            }
        }
    }
    #[test]
    fn mapped_desktop() {
        let screen = Screen {
            w: 101,
            h: 51,
            ow: 201,
            oh: 101,
            x: -200,
            y: 10,
        };
        let a = screen
            .map(&json!({"action":"drag","x":0,"y":50,"x2":100,"y2":0}))
            .unwrap();
        assert_eq!(a, json!({"action":"drag","x":-200,"y":110,"x2":0,"y2":10}));
    }
    #[test]
    fn shortened_page_resumes_at_actual_bytes() {
        let v=page(&json!({"data":"\u{1}".repeat(20000),"next_offset":30000,"dropped_from":1,"dropped_to":200,"running":true,"exit_code":null}),0).unwrap();
        assert_eq!(v["next_offset"], 10200);
    }
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
struct Screen {
    w: i64,
    h: i64,
    ow: i64,
    oh: i64,
    x: i64,
    y: i64,
}
#[cfg(any(windows, test))]
impl Screen {
    fn map(self, a: &Value) -> Result<Value> {
        let mut out = a.clone();
        for (key, origin, src, size) in [
            ("x", self.x, self.ow, self.w),
            ("x2", self.x, self.ow, self.w),
            ("y", self.y, self.oh, self.h),
            ("y2", self.y, self.oh, self.h),
        ] {
            if let Some(n) = a[key].as_i64() {
                ensure!(
                    src > 0 && size > 0 && src <= i32::MAX as i64 && i32::try_from(origin).is_ok()
                );
                out[key] = json!(
                    origin
                        + (n as f64 * (src - 1) as f64 / (size - 1).max(1) as f64).round_ties_even()
                            as i64
                );
            }
        }
        Ok(out)
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    fn quoted(p: &Path) -> Result<String> {
        quote(p.to_str().ok_or_else(|| anyhow!("invalid path"))?)
    }
    fn failure(code: i64, why: &str) -> Value {
        json!({"exit_code":code,"output":"","stderr":why,"truncated":false})
    }
    impl TerminalAgent {
        async fn launch(&mut self, app: &str, q: &mut HttpsQueue) -> Result<Value> {
            if !self.authorized(q).await {
                return Ok(failure(1, "IDC_STOPPED"));
            }
            let guard = self
                .win_run(&format!("{} desktop guard", quoted(&self.cfg.agent)?))
                .await?;
            if guard["exit_code"] == 75 {
                return Ok(failure(75, "IDC_PAUSED"));
            }
            if guard["exit_code"] != 0 {
                return Ok(failure(1, "IDC_GUARD_FAILED"));
            }
            if app.starts_with("\\\\")
                || app.starts_with("//")
                || app.chars().skip(2).any(|c| c == ':')
            {
                return Ok(failure(1, "IDC_LOCAL_PROGRAM_REQUIRED"));
            }
            let path = Path::new(app);
            let executable = if path.is_absolute() {
                path.to_owned()
            } else {
                if path.components().count() != 1 || app.contains(['/', '\\', ':']) {
                    return Ok(failure(1, "IDC_ABSOLUTE_PATH_REQUIRED"));
                }
                let name = if app.to_ascii_lowercase().ends_with(".exe") {
                    app.to_owned()
                } else {
                    format!("{app}.exe")
                };
                let path = std::env::var_os("PATH").unwrap_or_default();
                let Some(exe) = std::env::split_paths(&path)
                    .filter(|p| p.is_absolute())
                    .map(|p| p.join(&name))
                    .find(|p| p.is_file())
                else {
                    return Ok(failure(1, "IDC_PROGRAM_NOT_FOUND"));
                };
                exe
            };
            if !executable.is_file()
                || !executable
                    .extension()
                    .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
            {
                return Ok(failure(1, "IDC_PROGRAM_NOT_FOUND"));
            }
            let Ok((job, pid)) = launch_job(&executable, &self.data) else {
                return Ok(failure(1, "IDC_LAUNCH_FAILED"));
            };
            self.jobs.push(job);
            self.apps.send_replace(true);
            let window = async {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                while tokio::time::Instant::now() < deadline {
                    let v = self.win_desktop(&format!("pid --pid {pid}")).await.ok()?;
                    if v["exit_code"] == 0 {
                        return Some(v["output"].as_str()?.trim().to_owned());
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                None
            }
            .await;
            if !self.authorized(q).await {
                self.jobs.clear();
                return Ok(failure(1, "IDC_STOPPED"));
            }
            Ok(json!({"pid":pid,"window":window}))
        }
        async fn win_run(&mut self, cmd: &str) -> Result<Value> {
            let cwd = self.cfg.workspace.clone();
            // Prevent cmd /C from stripping the first and last quotes of a
            // generated command with multiple quoted path arguments.
            let mut v = win_output(
                self.shell_result(&format!("@{cmd}"), false, &cwd, 30000)
                    .await?,
            )?;
            if v["exit_code"] == 3 {
                return Ok(failure(
                    75,
                    v["stderr"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("IDC_PAUSED"),
                ));
            }
            if v["exit_code"] == 4 {
                let mut reason = v["stderr"].as_str().unwrap_or("").trim().to_owned();
                if reason.is_empty() {
                    reason = "IDC_INPUT_DROPPED".into()
                }
                if let Ok(d) = serde_json::from_str::<Value>(string(&v["output"])?) {
                    if d["diag"].is_object() {
                        reason.push_str(&format!("\ndiag {}", d["diag"]));
                    }
                }
                v = failure(4, &reason.chars().take(1800).collect::<String>());
            }
            Ok(v)
        }
        async fn win_desktop(&mut self, args: &str) -> Result<Value> {
            self.win_run(&format!("{} desktop {args}", quoted(&self.cfg.agent)?))
                .await
        }
        pub(super) async fn phone_shot(&mut self, serial: &str) -> Result<Value> {
            let raw = self.temp.0.join("phone.png");
            let text = self.temp.0.join("phone.b64");
            let cmd = format!(
                "{} -s {} exec-out screencap -p > {}",
                self.phone_base()?,
                quote(serial)?,
                quoted(&raw)?
            );
            let result = self.win_run(&cmd).await?;
            if result["exit_code"] != 0 {
                let _ = fs::remove_file(raw);
                return Ok(failure(
                    result["exit_code"].as_i64().unwrap_or(1),
                    &format!(
                        "IDC_ADB_SCREENSHOT_FAILED: {}",
                        string(&result["stderr"])?.trim()
                    )
                    .chars()
                    .take(500)
                    .collect::<String>(),
                ));
            }
            ensure!(raw.metadata()?.len() <= 32 * 1024 * 1024);
            let converted = self
                .win_desktop(&format!(
                    "jpeg --file {} --out {}",
                    quoted(&raw)?,
                    quoted(&text)?
                ))
                .await;
            let _ = fs::remove_file(raw);
            let result = converted?;
            ensure!(result["exit_code"] == 0);
            let meta: Value = serde_json::from_str(string(&result["output"])?)?;
            let mut data = String::new();
            options()
                .read(true)
                .open(&text)?
                .take(64 * 49152 + 1)
                .read_to_string(&mut data)?;
            fs::remove_file(text)?;
            ensure!(!data.is_empty() && data.len() <= 64 * 49152);
            Ok(json!({"_blob":data,"meta":meta}))
        }
        async fn shot(&mut self) -> Result<Value> {
            let raw = self.temp.0.join("capture.rgb");
            let png = self.temp.0.join("capture.b64");
            for width in [1280, 960, 800] {
                let v = self
                    .win_run(&format!(
                        "{} desktop shot --out {} --max-width {width}",
                        quoted(&self.cfg.agent)?,
                        quoted(&raw)?
                    ))
                    .await?;
                if v["exit_code"] != 0 {
                    return Ok(failure(
                        v["exit_code"].as_i64().unwrap_or(1),
                        &format!("IDC_SCREENSHOT_FAILED: {}", string(&v["stderr"])?.trim())
                            .chars()
                            .take(500)
                            .collect::<String>(),
                    ));
                }
                let meta: Value = serde_json::from_str(string(&v["output"])?)?;
                let result = self
                    .win_desktop(&format!(
                        "png --file {} --out {}",
                        quoted(&raw)?,
                        quoted(&png)?
                    ))
                    .await;
                let _ = fs::remove_file(&raw);
                let result = result?;
                if result["exit_code"] == 2 {
                    continue;
                }
                ensure!(result["exit_code"] == 0, "capture conversion failed");
                let dims: Vec<i64> = serde_json::from_str(string(&result["output"])?)?;
                let [w, h, ow, oh, x, y] = dims.as_slice() else {
                    bail!("invalid capture")
                };
                ensure!(meta["width"] == *w && meta["height"] == *h);
                let mut text = String::new();
                options()
                    .read(true)
                    .open(&png)?
                    .take(64 * 49152 + 1)
                    .read_to_string(&mut text)?;
                fs::remove_file(&png)?;
                ensure!(!text.is_empty() && text.len() <= 64 * 49152);
                self.screen = Some(Screen {
                    w: *w,
                    h: *h,
                    ow: *ow,
                    oh: *oh,
                    x: *x,
                    y: *y,
                });
                // C345: the agent saves JPEG and falls back to PNG; base64 of a JPEG starts with "/9j/".
                let mime = if text.starts_with("/9j/") {
                    "image/jpeg"
                } else {
                    "image/png"
                };
                return Ok(json!({"_blob":text,"meta":{"mime":mime,"width":w,"height":h}}));
            }
            bail!("capture too large")
        }
        async fn batch(&mut self, a: &Value, q: &mut HttpsQueue) -> Result<Value> {
            let actions = a["actions"].as_array().unwrap();
            let mut mapped = Vec::new();
            for action in actions {
                if action.get("x").is_some() && self.screen.is_none() {
                    break;
                }
                mapped.push(if let Some(screen) = self.screen {
                    screen.map(action)?
                } else {
                    action.clone()
                });
            }
            let count = mapped.len();
            if count == 0 {
                return Ok(json!({"index":0,"error":"IDC_NEED_SCREENSHOT"}));
            }
            let path = self.temp.0.join("batch.json");
            options()
                .create_new(true)
                .write(true)
                .open(&path)?
                .write_all(&serde_json::to_vec(&json!({"actions":mapped}))?)?;
            let mut cmd = Command::new(&self.cfg.agent);
            cmd.args(["desktop", "batch", "--file"]).arg(&path);
            let mut child = Pipe::spawn(cmd, &self.cfg, &self.data)?;
            let result = async {
                for i in 0..=count {
                    let mut line = Vec::new();
                    timeout(
                        Duration::from_secs(30),
                        (&mut child.output).take(65537).read_until(b'\n', &mut line),
                    )
                    .await??;
                    ensure!(line.len() <= 65536 && line.ends_with(b"\n"));
                    if line.starts_with(b"{") {
                        let result: Value = serde_json::from_slice(&line)?;
                        if result.get("error").is_some() {
                            return Ok(result);
                        }
                        ensure!(i == count && result["completed"] == count);
                        if count < actions.len() {
                            return Ok(json!({"index":count,"error":"IDC_NEED_SCREENSHOT"}));
                        }
                        if a["screenshot"] == true {
                            if !self.authorized(q).await {
                                return Ok(json!({"index":count-1,"error":"IDC_STOPPED"}));
                            }
                            return self.shot().await;
                        }
                        return Ok(result);
                    }
                    if i == count || line != format!("READY {i}\n").as_bytes() {
                        return Ok(json!({"index":i.min(count-1),"error":"IDC_BATCH_PROTOCOL"}));
                    }
                    if !self.authorized(q).await {
                        return Ok(json!({"index":i,"error":"IDC_STOPPED"}));
                    }
                    child
                        .input
                        .write_all(format!("GO {i}\n").as_bytes())
                        .await?;
                }
                bail!("missing batch result")
            }
            .await;
            let _ = child.child.kill().await;
            let _ = fs::remove_file(path);
            result
        }
        async fn authorized(&self, q: &mut HttpsQueue) -> bool {
            q.grant()
                .await
                .is_ok_and(|end| end.is_some_and(|v| v > now()))
                && !q.read_only
                && stop_generation(&self.data).is_ok_and(|v| v == self.generation)
        }
        pub(super) async fn desktop(
            &mut self,
            op: &str,
            a: &Value,
            q: &mut HttpsQueue,
        ) -> Result<Value> {
            match op {
                "idc_screen_screenshot" => self.shot().await,
                "idc_screen_batch" | "idc_app_launch" => {
                    let mut f = options()
                        .append(true)
                        .create(true)
                        .open(self.data.join("desktop-intent.jsonl"))?;
                    ensure!(crate::platform::is_private(&f.metadata()?, false));
                    writeln!(f, "{}", json!({"op":op,"at":now()*1000000}))?;
                    f.sync_all()?;
                    if op == "idc_app_launch" {
                        return self.launch(string(&a["app"])?, q).await;
                    }
                    self.batch(a, q).await
                }
                "idc_screen_input" => {
                    let mut cmd = format!("{} desktop input --action ", quoted(&self.cfg.agent)?);
                    let path = self.temp.0.join("input.txt");
                    match string(&a["action"])? {
                        "keys" => cmd.push_str(&format!("key --key {}", string(&a["keys"])?)),
                        "text" => {
                            options()
                                .create_new(true)
                                .write(true)
                                .open(&path)?
                                .write_all(string(&a["text"])?.as_bytes())?;
                            cmd.push_str(&format!("text --text-file {}", quoted(&path)?))
                        }
                        action => {
                            let Some(screen) = self.screen else {
                                return Ok(failure(64,"IDC_NEED_SCREENSHOT: take idc_screen_screenshot first (coordinates are image pixels)"));
                            };
                            let mapped = screen.map(a)?;
                            cmd.push_str(action);
                            for k in ["x", "y", "x2", "y2", "amount"] {
                                if let Some(n) = mapped[k].as_i64() {
                                    cmd.push_str(&format!(" --{k}={n}"))
                                }
                            }
                        }
                    }
                    let r = self.win_run(&cmd).await;
                    let _ = fs::remove_file(path);
                    r
                }
                "idc_clipboard_get" => self.win_desktop("get").await,
                "idc_clipboard_set" => {
                    let path = self.temp.0.join("clipboard.txt");
                    options()
                        .create_new(true)
                        .write(true)
                        .open(&path)?
                        .write_all(string(&a["text"])?.as_bytes())?;
                    let r = self
                        .win_desktop(&format!("set --file {}", quoted(&path)?))
                        .await;
                    let _ = fs::remove_file(path);
                    r
                }
                "idc_window_activate" => {
                    let value = self
                        .win_desktop(&format!("find --id {}", quote(string(&a["window_id"])?)?))
                        .await?;
                    if value["exit_code"] != 0 {
                        return Ok(value);
                    }
                    let hwnd = string(&value["output"])?.trim().parse::<i64>()?;
                    self.win_run(&format!(
                        "{} desktop activate --hwnd {hwnd}",
                        quoted(&self.cfg.agent)?
                    ))
                    .await
                }
                "idc_window_list" => {
                    let mut v = self.win_desktop("windows").await?;
                    if let Some(s) = self.screen {
                        if let Ok(mut data) = serde_json::from_str::<Value>(string(&v["output"])?) {
                            if let Some(rows) = data["windows"].as_array_mut() {
                                for row in rows {
                                    let coord = |k: &str, origin: i64, size: i64, src: i64| {
                                        ((row[k].as_f64().unwrap_or_default() - origin as f64)
                                            * size as f64
                                            / src.max(1) as f64)
                                            .round_ties_even()
                                            as i64
                                    };
                                    row["image_rect"] = json!([
                                        coord("x", s.x, s.w, s.ow),
                                        coord("y", s.y, s.h, s.oh),
                                        coord("width", 0, s.w, s.ow),
                                        coord("height", 0, s.h, s.oh)
                                    ]);
                                }
                                v["output"] = json!(data.to_string());
                            }
                        }
                    }
                    Ok(v)
                }
                _ => bail!("unsupported desktop operation"),
            }
        }
    }
}

#[cfg(test)]
mod phone_tests {
    use super::*;
    #[test]
    fn deduplicates_wireless_transports() {
        let input="List of devices attached\n10.0.0.1:100 offline\nphone-mdns device model:Pixel\n10.0.0.1:200 device model:Pixel\nusb unauthorized\nHW phone-mdns ABC\nHW 10.0.0.1:200 ABC\n";
        assert_eq!(
            devices(input),
            json!({"devices":[{"serial":"10.0.0.1:200","state":"device","model":"Pixel"},{"serial":"usb","state":"unauthorized","model":null}]})
        );
    }
    #[cfg(unix)]
    #[test]
    fn phone_script_keeps_quotes_status_and_stdin() {
        let mut child = std::process::Command::new("/bin/sh")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let script = phone_script("cat; echo \"100% 'да'\"; echo err >&2; exit 5");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), "100% 'да'\n");
        assert_eq!(out.stderr, b"err\n");
        assert_eq!(out.status.code(), Some(5));
    }
    #[test]
    fn android_scale() {
        assert_eq!(
            input_command(
                &json!({"action":"swipe","x":1,"y":3,"x2":5,"y2":7,"duration_ms":100}),
                1080
            )
            .unwrap(),
            "input swipe 2 4 8 10 100"
        );
    }
}

use std::collections::{HashMap, HashSet};

fn hardware_id(raw: &str) -> &str {
    let v = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw);
    if v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        v
    } else {
        ""
    }
}
fn serial_ok(v: &str) -> bool {
    !v.starts_with('-')
        && (1..=64).contains(&v.len())
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
}
fn devices(input: &str) -> Value {
    let hardware: HashMap<_, _> = input
        .lines()
        .filter_map(|line| {
            let parts: Vec<_> = line.split_whitespace().collect();
            match parts.as_slice() {
                ["HW", serial, id] if serial_ok(serial) && !hardware_id(id).is_empty() => {
                    Some((*serial, *id))
                }
                _ => None,
            }
        })
        .collect();
    let mut seen = HashMap::<&str, usize>::new();
    let mut entries = Vec::<Value>::new();
    for line in input.lines().skip(1) {
        let mut words = line.split_whitespace();
        let (Some(serial), Some(state)) = (words.next(), words.next()) else {
            continue;
        };
        if serial == "HW" || !serial_ok(serial) {
            continue;
        }
        if let Some(&id) = hardware.get(serial) {
            if let Some(&i) = seen.get(id) {
                if serial.contains(':') && !entries[i]["serial"].as_str().unwrap().contains(':') {
                    entries[i]["serial"] = json!(serial)
                }
                continue;
            }
            seen.insert(id, entries.len());
        }
        let model = words
            .find_map(|w| w.strip_prefix("model:"))
            .filter(|v| serial_ok(v) && !v.contains(':'));
        let state =
            if state.len() <= 24 && state.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
                state
            } else {
                "unknown"
            };
        entries.push(json!({"serial":serial,"state":state,"model":model}));
    }
    let live: HashSet<String> = entries
        .iter()
        .filter(|e| e["state"] == "device")
        .filter_map(|e| Some(e["serial"].as_str()?.rsplit_once(':')?.0.to_owned()))
        .collect();
    entries.retain(|e| {
        e["state"] == "device"
            || e["serial"]
                .as_str()
                .unwrap()
                .rsplit_once(':')
                .is_none_or(|(ip, _)| !live.contains(ip))
    });
    entries.truncate(16);
    json!({"devices":entries})
}

fn unix_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}
fn input_command(a: &Value, width: u64) -> Result<String> {
    let action = string(&a["action"])?;
    Ok(match action {
        "tap" | "swipe" => {
            ensure!(width > 0);
            let mut command = format!("input {action}");
            for k in ["x", "y", "x2", "y2"] {
                if let Some(n) = a[k].as_u64() {
                    let scaled = (n as f64 * (width as f64 / width.min(720) as f64))
                        .round_ties_even() as u64;
                    command.push_str(&format!(" {scaled}"))
                }
            }
            if action == "swipe" {
                command.push_str(&format!(" {}", a["duration_ms"]))
            }
            command
        }
        "text" => format!(
            "input text {}",
            unix_quote(&string(&a["text"])?.replace(' ', "%s"))
        ),
        "key" => format!("input keyevent KEYCODE_{}", string(&a["key"])?),
        _ => bail!("invalid phone input"),
    })
}
/// The phone shell reads the whole group first, so the command cannot eat the script.
#[cfg(any(windows, test))]
fn phone_script(command: &str) -> String {
    format!("{{\n{command}\n}} </dev/null\n")
}
fn path_arg(path: &Path) -> Result<String> {
    quote(path.to_str().ok_or_else(|| anyhow!("invalid path"))?)
}
impl TerminalAgent {
    fn inside(&self, rel: &str, parent_only: bool) -> Result<PathBuf> {
        ensure!(relative(rel));
        let guard = crate::wsdir::guard(&self.cfg.workspace, Path::new(rel))?;
        let target = self.cfg.workspace.join(rel);
        for name in ["settings.gradle", "settings.gradle.kts"] {
            guard.check_path(&target.join(name), false)?;
        }
        let check = if parent_only {
            target.parent().ok_or_else(|| anyhow!("missing parent"))?
        } else {
            &target
        };
        ensure!(
            check
                .canonicalize()?
                .starts_with(self.cfg.workspace.canonicalize()?)
                && !target.is_symlink()
                && (parent_only || target.is_file()),
            "invalid workspace path"
        );
        Ok(target)
    }
    async fn build(&mut self, a: &Value) -> Result<Value> {
        let Some((gradle, jdk)) = self.cfg.gradle.as_ref().zip(self.cfg.java_home.as_ref()) else {
            bail!("gradle not configured")
        };
        let project = self.inside(string(&a["project"])?, true)?;
        let root = self.cfg.workspace.canonicalize()?;
        let real = project.canonicalize()?;
        ensure!(
            real != root
                && real.starts_with(root)
                && ["settings.gradle", "settings.gradle.kts"]
                    .iter()
                    .any(|name| real.join(name).is_file()),
            "gradle project required"
        );
        let command = format!(
            "{} --offline --console=plain {}",
            path_arg(gradle)?,
            string(&a["task"])?
        );
        ensure!(jdk.is_absolute());
        self.run_command(&command, true, &project).await
    }
    fn phone_base(&self) -> Result<String> {
        let adb = self
            .cfg
            .adb
            .as_deref()
            .ok_or_else(|| anyhow!("phone tools unavailable"))?;
        // cmd.exe does not start a program by the verbatim path of canonicalize().
        if cfg!(windows) {
            return path_arg(&std::path::absolute(adb)?);
        }
        path_arg(&adb.canonicalize()?)
    }
    /// A command on Windows ends together with its job, so an adb server started by
    /// `adb devices` would die at once and lose the phone. Keep one server for the shift.
    #[cfg(windows)]
    async fn adb_server(&mut self) -> Result<()> {
        if !self.adb_server {
            let base = self.phone_base()?;
            self.phone_run(&format!("{base} server nodaemon"), true, 8000)
                .await?;
            self.adb_server = true;
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        Ok(())
    }
    async fn phone_run(&mut self, cmd: &str, bg: bool, ms: u64) -> Result<Value> {
        #[cfg(windows)]
        let generated = format!("@{cmd}");
        #[cfg(windows)]
        let cmd = generated.as_str();
        self.shell(cmd, bg, &self.cfg.workspace.clone(), ms).await
    }
    async fn phone_shell(&mut self, dev: &str, command: &str, bg: bool, ms: u64) -> Result<Value> {
        // cmd.exe has no safe quoting for " and %: such a command travels through a file.
        #[cfg(windows)]
        if quote(command).is_err() {
            let path = self.temp.0.join(format!("phone-{}.sh", self.mcp.id));
            options()
                .write(true)
                .create_new(true)
                .open(&path)?
                .write_all(phone_script(command).as_bytes())?;
            let line = format!("{dev} shell sh < {}", path_arg(&path)?);
            let result = self.phone_run(&line, bg, ms).await;
            if !bg {
                let _ = fs::remove_file(path);
            }
            return result;
        }
        self.phone_run(&format!("{dev} shell {}", quote(command)?), bg, ms)
            .await
    }
    async fn restore_timeout(&mut self, serial: &str, old: &str) -> Result<Value> {
        let dev = format!("{} -s {}", self.phone_base()?, quote(serial)?);
        self.phone_run(
            &format!("{dev} shell settings put system screen_off_timeout {old}"),
            false,
            6000,
        )
        .await
    }
    async fn discover(&mut self, base: &str) -> Result<Value> {
        let list = self
            .phone_run(&format!("{base} devices"), false, 6000)
            .await?;
        let mut connected = HashSet::new();
        for line in string(&list["output"])?.lines().skip(1) {
            let mut p = line.split_whitespace();
            let (Some(serial), Some(state)) = (p.next(), p.next()) else {
                continue;
            };
            if state == "device" {
                connected.insert(serial);
            }
        }
        let found = self
            .phone_run(&format!("{base} mdns services"), false, 6000)
            .await?;
        let mut output = String::new();
        let phones = known(&self.cfg.state_dir)?;
        let mut attempts = 0;
        for (name, address) in services(string(&found["output"])?, false) {
            if connected.contains(format!("{name}._adb-tls-connect._tcp").as_str())
                || connected.contains(address.as_str())
            {
                continue;
            }
            if !phones.contains(&address) && (endpoint(name).is_some() || !phones.contains(name)) {
                output.push_str(&format!("a new phone was found; to connect it, ask the owner and call idc_adb_connect with the address {address}\n"));
                continue;
            }
            if attempts >= 4 {
                continue;
            }
            attempts += 1;
            let v = self
                .phone_run(&format!("{base} connect {address}"), false, 6000)
                .await?;
            output.push_str(string(&v["output"])?);
        }
        let mut result = self
            .phone_run(&format!("{base} devices -l"), false, 6000)
            .await?;
        output.push_str(string(&result["output"])?);
        result["output"] = json!(output);
        run_output(&result, false)
    }
    async fn phone(&mut self, op: &str, a: &Value) -> Result<Value> {
        let base = self.phone_base()?;
        let serial = a["serial"].as_str().unwrap_or("");
        let dev = format!("{base} -s {}", quote(serial)?);
        let (cmd, bg, ms) = match op {
            "idc_adb_devices" => {
                let v = self
                    .phone_run(&format!("{base} devices -l"), false, 8000)
                    .await?;
                let mut out = string(&v["output"])?.to_owned();
                for line in string(&v["output"])?.lines().skip(1) {
                    let mut parts = line.split_whitespace();
                    let Some(id) = parts.next().filter(|id| serial_ok(id)) else {
                        continue;
                    };
                    if parts.next() != Some("device") {
                        continue;
                    }
                    // For Wi-Fi get-serialno returns the transport name, not the phone.
                    let hw = self
                        .phone_run(
                            &format!("{base} -s {} shell getprop ro.serialno", quote(id)?),
                            false,
                            8000,
                        )
                        .await?;
                    out.push_str(&format!(
                        "\nHW {id} {}",
                        hardware_id(string(&hw["output"])?)
                    ));
                }
                return Ok(devices(&out));
            }
            "idc_adb_connect" | "idc_adb_pair" => {
                let pair = op == "idc_adb_pair";
                if !pair && a.get("address").is_none() {
                    return self.discover(&base).await;
                }
                let address =
                    endpoint(string(&a["address"])?).ok_or_else(|| anyhow!("invalid address"))?;
                let root = self.cfg.state_dir.clone();
                let stamp = now();
                let cmd = if pair {
                    let code = string(&a["code"])?;
                    ensure!(digits(code, 6) && code.len() == 6);
                    reserve_pair(&root, stamp)?;
                    format!("{base} pair {address} {code}")
                } else {
                    format!("{base} connect {address}")
                };
                let result = self.phone_run(&cmd, false, 6000).await?;
                if phone_success(&result, &address, pair) {
                    if pair {
                        release_pair(&root, stamp)?;
                    }
                    let found = self
                        .phone_run(&format!("{base} mdns services"), false, 6000)
                        .await
                        .unwrap_or_default();
                    remember(&root, &address, found["output"].as_str().unwrap_or(""))?;
                    let guid = string(&result["output"])?
                        .split_once("[guid=")
                        .and_then(|(_, rest)| rest.split_once(']'))
                        .map(|(id, _)| id)
                        .filter(|id| pair && serial_ok(id));
                    if let Some(id) = guid {
                        save_phones(&root, [id.to_owned()])?;
                    }
                }
                return Ok(result);
            }
            "idc_adb_shell" => {
                return self
                    .phone_shell(&dev, string(&a["command"])?, a["background"] == true, 2500)
                    .await
            }
            "idc_adb_push" | "idc_adb_pull" => {
                let rel = string(&a["local"])?;
                let remote = quote(string(&a["remote"])?)?;
                if op == "idc_adb_pull" {
                    return self
                        .phone_download(rel, &format!("{dev} pull {remote}"), "")
                        .await;
                }
                let local = self.phone_upload(rel)?;
                (format!("{dev} push {local} {remote}"), true, 2500)
            }
            "idc_adb_install" => (
                format!(
                    "{dev} install -r {}",
                    self.phone_upload(string(&a["apk"])?)?
                ),
                true,
                2500,
            ),
            "idc_adb_info" => {
                let remote = match string(&a["kind"])? {
                    "battery" => "dumpsys battery",
                    "notifications" => "dumpsys notification --noredact | grep -E 'pkg=|android.title=|android.text=|android.bigText=' | head -n 200",
                    "packages" => "pm list packages -3 | sort",
                    "display" => "wm size; wm density; settings get system user_rotation; dumpsys power | grep -E 'mWakefulness=|mHoldingDisplaySuspendBlocker='",
                    "storage" => "df -h /data /sdcard 2>/dev/null",
                    _ => bail!("invalid info kind"),
                };
                return self.phone_shell(&dev, remote, false, 8000).await;
            }
            "idc_adb_app_stop" => {
                let remote = format!("am force-stop {}", string(&a["package"])?);
                return self.phone_shell(&dev, &remote, false, 6000).await;
            }
            "idc_adb_record" => {
                let seconds = a["seconds"].as_u64().unwrap_or(10);
                let remote = "/sdcard/Download/idc-record.mp4";
                return self.phone_download(string(&a["local"])?, &format!("{dev} shell screenrecord --time-limit {seconds} {remote} && {dev} pull {remote}"), &format!(" && {dev} shell rm {remote}")).await;
            }
            "idc_adb_launch" => (
                format!(
                    "{dev} shell monkey -p {} -c android.intent.category.LAUNCHER 1",
                    string(&a["package"])?
                ),
                false,
                10000,
            ),
            "idc_adb_logcat" => {
                let filter = a["package"]
                    .as_str()
                    .map(|p| format!(" --pid=$(pidof -s {p})"))
                    .unwrap_or_default();
                let remote = format!(
                    "logcat -v time{filter} *:{}",
                    a["level"].as_str().unwrap_or("V")
                );
                (format!("{dev} shell {}", quote(&remote)?), true, 2500)
            }
            "idc_adb_awake" => {
                if a["on"] == false {
                    if let Some(old) = self.awake.get(serial).cloned() {
                        let result = self.restore_timeout(serial, &old).await?;
                        if result["exit_code"] == 0 {
                            self.awake.remove(serial);
                        }
                        return Ok(result);
                    }
                    return self
                        .phone_run(
                            if cfg!(windows) { "exit /b 0" } else { "true" },
                            false,
                            2500,
                        )
                        .await;
                }
                if !self.awake.contains_key(serial) {
                    let v = self
                        .phone_run(
                            &format!("{dev} shell settings get system screen_off_timeout"),
                            false,
                            6000,
                        )
                        .await?;
                    let old = string(&v["output"])?.trim();
                    ensure!(
                        v["exit_code"] == 0 && digits(old, 10),
                        "invalid screen timeout"
                    );
                    self.awake.insert(serial.to_owned(), old.to_owned());
                }
                (format!("{dev} shell {}",quote("input keyevent KEYCODE_WAKEUP; settings put system screen_off_timeout 2147483647")?),false,6000)
            }
            "idc_adb_input" => {
                if a.get("x").is_some() && !self.widths.contains_key(serial) {
                    let result = self
                        .phone_run(&format!("{dev} shell wm size"), false, 2500)
                        .await?;
                    let width = string(&result["output"])?
                        .split_whitespace()
                        .rev()
                        .find_map(|word| {
                            let (w, h) = word.split_once('x')?;
                            h.parse::<u64>().ok()?;
                            w.parse::<u64>().ok()
                        })
                        .ok_or_else(|| anyhow!("display size unknown"))?;
                    self.widths.insert(serial.to_owned(), width);
                }
                let rc = input_command(a, self.widths.get(serial).copied().unwrap_or(720))?;
                return self.phone_shell(&dev, &rc, false, 2500).await;
            }
            _ => bail!("invalid phone operation"),
        };
        self.phone_run(&cmd, bg, ms).await
    }
}

// The process is suspended until it belongs to a kill-on-close Job. Like
// idc-agent's process manager, recover the initial thread from Toolhelp
// because std::process::Child exposes only the process handle.
#[cfg(windows)]
fn launch_job(exe: &Path, data: &Path) -> Result<(std::os::windows::io::OwnedHandle, u32)> {
    use std::os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
        process::CommandExt,
    };
    use std::{io, mem::size_of, ptr::null};
    #[repr(C)]
    #[derive(Default)]
    struct BasicLimits {
        times: [i64; 2],
        flags: u32,
        working_set: [usize; 2],
        active: u32,
        affinity: usize,
        priority: u32,
        scheduling: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimits {
        basic: BasicLimits,
        io: [u64; 6],
        memory: [usize; 4],
    }
    #[repr(C)]
    #[derive(Default)]
    struct ThreadEntry {
        size: u32,
        usage: u32,
        id: u32,
        owner: u32,
        priority: i32,
        delta: i32,
        flags: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(attrs: *const std::ffi::c_void, name: *const u16) -> RawHandle;
        fn SetInformationJobObject(
            job: RawHandle,
            class: i32,
            limits: *const ExtendedLimits,
            size: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: RawHandle, proc: RawHandle) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> RawHandle;
        fn Thread32First(snapshot: RawHandle, entry: *mut ThreadEntry) -> i32;
        fn Thread32Next(snapshot: RawHandle, entry: *mut ThreadEntry) -> i32;
        fn OpenThread(access: u32, inherit: i32, id: u32) -> RawHandle;
        fn GetProcessIdOfThread(thread: RawHandle) -> u32;
        fn ResumeThread(thread: RawHandle) -> u32;
    }
    fn owned(handle: RawHandle) -> io::Result<OwnedHandle> {
        if handle.is_null() || handle as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: called only with newly returned, owned kernel handles.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
    let mut limits = ExtendedLimits::default();
    limits.basic.flags = 0x2000;
    // SAFETY: null selects default security and an unnamed job. All structures
    // have Win32 layout and their backing memory lives through each call.
    let job = owned(unsafe { CreateJobObjectW(null(), null()) })?;
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            9,
            &limits,
            size_of::<ExtendedLimits>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    let mut child = std::process::Command::new(exe)
        .current_dir(exe.parent().ok_or_else(|| anyhow!("invalid program"))?)
        .env_clear()
        .envs(std::env::vars_os().filter(|(k, _)| {
            WINDOWS_ENV
                .split_whitespace()
                .any(|name| k.to_string_lossy().eq_ignore_ascii_case(name))
        }))
        .env("IDC_DATA_DIR", data)
        .env("IDC_STATE_DIR", data.join("state"))
        .env("IDC_SPOOL_DIR", data.join("spool"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x08000004)
        .spawn()?;
    let pid = child.id();
    // SAFETY: child and job are both live. On assignment failure the suspended
    // process must be explicitly terminated. Later failures drop the job.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } == 0 {
        let e = io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        return Err(e.into());
    }
    // SAFETY: each API receives a live owned handle and a correctly-sized entry.
    unsafe {
        let snap = owned(CreateToolhelp32Snapshot(4, 0))?;
        let mut entry = ThreadEntry {
            size: size_of::<ThreadEntry>() as u32,
            ..ThreadEntry::default()
        };
        let mut more = Thread32First(snap.as_raw_handle(), &mut entry);
        while more != 0 {
            if entry.owner == pid {
                let thread = owned(OpenThread(0x0802, 0, entry.id))?;
                ensure!(GetProcessIdOfThread(thread.as_raw_handle()) == pid);
                if ResumeThread(thread.as_raw_handle()) == u32::MAX {
                    return Err(io::Error::last_os_error().into());
                }
                return Ok((job, pid));
            }
            entry.size = size_of::<ThreadEntry>() as u32;
            more = Thread32Next(snap.as_raw_handle(), &mut entry);
        }
    }
    bail!("missing app thread")
}

#[cfg(all(test, unix))]
mod helper_tests {
    use super::*;

    #[test]
    fn cmd_switches_stay_unquoted() {
        for arg in ["/d", "/v:off", "/s", "/c", "C:\\Windows\\System32\\cmd.exe"] {
            assert!(plain_arg(arg), "{arg}");
        }
        for arg in ["", "a b", "a&b", "%PATH%", "a\"b", "a^b", "файл"] {
            assert!(!plain_arg(arg), "{arg}");
        }
    }

    // systemd stops the whole control group: the helper gets SIGTERM together with
    // the service and must still close the launched programs when the service asks.
    #[tokio::test]
    async fn helper_closes_apps_after_sigterm() {
        let dir = std::env::temp_dir().join(format!("idc-helper-term-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let marker = dir.join("closed");
        fs::write(
            dir.join("sites_linux_info.py"),
            "import threading,pathlib\nclass TerminalAgent:\n def __init__(s,marker,user_env):s.m=marker;s.closing=threading.Event()\n def _close_apps(s):pathlib.Path(s.m).write_text('1')\n def _desktop_shot(s):return {'ok':1}\n",
        )
        .unwrap();
        let mut child = Command::new("/usr/bin/python3")
            .args(["-I", "-B", "-u", "-c", HELPER])
            .arg(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipe = Pipe {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
        };
        let job = json!({"op":"idc_screen_screenshot","args":{}});
        pipe.send(&json!({"marker":marker})).await.unwrap();
        pipe.send(&job).await.unwrap();
        assert_eq!(pipe.recv().await.unwrap()["outcome"]["ok"], 1);
        let pid = pipe.child.id().unwrap().to_string();
        let sent = std::process::Command::new("/bin/kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap();
        assert!(sent.success());
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!marker.exists());
        pipe.close().await;
        assert!(marker.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

/// A hit's path as the AI sends paths back: forward slashes on Windows, no leading "./".
fn search_rel(rel: &str, windows: bool) -> String {
    let rel = if windows {
        rel.replace('\\', "/")
    } else {
        rel.to_owned()
    };
    let mut r = rel.as_str();
    while let Some(x) = r.strip_prefix("./") {
        r = x;
    }
    r.to_owned()
}

/// Search hits with paths relative to the workspace (the agent gives full paths) and short lines.
fn search_result(d: &Value, root: &std::path::Path) -> Value {
    let base = root.display().to_string();
    let items: Vec<Value> = d["results"]
        .as_array()
        .map(|a| {
            a.iter()
                .take(200)
                .filter_map(|r| {
                    let p = r["path"].as_str()?;
                    let rel = p
                        .strip_prefix(base.as_str())
                        .map(|x| x.trim_start_matches(['/', '\\']))
                        .unwrap_or(p);
                    // C345: Windows answers ".\dir\file"; the AI may send back only "dir/file".
                    let rel = search_rel(rel, cfg!(windows));
                    let mut o = json!({ "path": rel });
                    if let Some(l) = r["line"].as_u64() {
                        o["line"] = json!(l);
                    }
                    if let Some(t) = r["text"].as_str() {
                        o["text"] = json!(t.chars().take(300).collect::<String>());
                    }
                    Some(o)
                })
                .collect()
        })
        .unwrap_or_default();
    json!({ "results": items, "truncated": d["truncated"] == true })
}

/// DOCX and XLSX to text with the Python standard library only; a size check stops zip bombs.
const DOC_PY: &str = r#"
import sys, zipfile, re, html
z = zipfile.ZipFile(sys.argv[1])
names = z.namelist()
def read(n):
    if z.getinfo(n).file_size > 64 << 20: sys.exit(4)
    return z.read(n).decode('utf-8', 'replace')
def text(x): return html.unescape(re.sub(r'<[^>]+>', '', x))
out = sys.stdout
if 'word/document.xml' in names:
    x = read('word/document.xml')
    x = x.replace('</w:p>', '\n').replace('<w:tab/>', '\t').replace('<w:br/>', '\n')
    out.write(text(x))
elif 'xl/workbook.xml' in names:
    shared = []
    if 'xl/sharedStrings.xml' in names:
        shared = [text(si) for si in re.findall(r'<si>(.*?)</si>', read('xl/sharedStrings.xml'), re.S)]
    sheets = sorted((n for n in names if re.match(r'xl/worksheets/sheet\d+\.xml$', n)), key=lambda n: int(re.findall(r'\d+', n)[-1]))
    for n in sheets:
        out.write('# ' + n.rsplit('/', 1)[-1][:-4] + '\n')
        for row in re.findall(r'<row[^>]*>(.*?)</row>', read(n), re.S):
            cells = []
            for attrs, body in re.findall(r'<c([^>]*?)(?:/>|>(.*?)</c>)', row, re.S):
                v = re.search(r'<v>(.*?)</v>', body or '', re.S)
                t = re.search(r'<t[^>]*>(.*?)</t>', body or '', re.S)
                val = v.group(1) if v else (t.group(1) if t else '')
                if 't="s"' in attrs and v:
                    i = int(val)
                    val = shared[i] if 0 <= i < len(shared) else ''
                cells.append(text(val))
            out.write('\t'.join(cells).rstrip('\t') + '\n')
else:
    sys.exit(3)
"#;

/// DOCX and XLSX to text on Windows: the same rules as DOC_PY, with .NET's zip reader. The path comes in IDC_DOC
/// (-Command does not pass extra arguments as $args); R and T are built-in aliases, hence the long names.
const DOC_PS: &str = r#"
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
Add-Type -AssemblyName System.IO.Compression.FileSystem
$z=[IO.Compression.ZipFile]::OpenRead($env:IDC_DOC)
function Get-Part($n){$e=$z.GetEntry($n);if(-not $e){return $null};if($e.Length -gt 64MB){exit 4};$s=New-Object IO.StreamReader($e.Open(),[Text.Encoding]::UTF8);$t=$s.ReadToEnd();$s.Close();$t}
function Get-Text($x){[Net.WebUtility]::HtmlDecode(($x -replace '<[^>]+>',''))}
$d=Get-Part 'word/document.xml'
if($d){$d=$d -replace '</w:p>',"`n" -replace '<w:tab/>',"`t" -replace '<w:br/>',"`n";[Console]::Out.Write((Get-Text $d));exit 0}
if(-not $z.GetEntry('xl/workbook.xml')){exit 3}
$shared=@();$ss=Get-Part 'xl/sharedStrings.xml'
if($ss){$shared=[regex]::Matches($ss,'(?s)<si>(.*?)</si>')|ForEach-Object{Get-Text $_.Groups[1].Value}}
$sheets=$z.Entries|Where-Object{$_.FullName -match '^xl/worksheets/sheet\d+\.xml$'}|Sort-Object{[int]([regex]::Match($_.FullName,'(\d+)\.xml$').Groups[1].Value)}
foreach($sh in $sheets){
 [Console]::Out.Write('# '+[IO.Path]::GetFileNameWithoutExtension($sh.Name)+"`n")
 $x=Get-Part $sh.FullName
 foreach($row in [regex]::Matches($x,'(?s)<row[^>]*>(.*?)</row>')){
  $cells=@()
  foreach($c in [regex]::Matches($row.Groups[1].Value,'(?s)<c([^>]*?)(?:/>|>(.*?)</c>)')){
   $v=[regex]::Match($c.Groups[2].Value,'(?s)<v>(.*?)</v>');$t=[regex]::Match($c.Groups[2].Value,'(?s)<t[^>]*>(.*?)</t>')
   $val=if($v.Success){$v.Groups[1].Value}elseif($t.Success){$t.Groups[1].Value}else{''}
   if($c.Groups[1].Value -match 't="s"' -and $v.Success){$i=[int]$val;$val=if($i -ge 0 -and $i -lt $shared.Count){$shared[$i]}else{''}}
   $cells+=Get-Text $val
  }
  [Console]::Out.Write((($cells -join "`t").TrimEnd("`t"))+"`n")
 }
}
"#;

/// Text of a PDF, DOCX or XLSX file inside the workspace, in pages of 8000 characters.
async fn doc_read(workspace: &Path, scratch: &Path, a: &Value) -> Result<Value> {
    let mut opened = crate::wsdir::open(workspace, string(&a["path"])?)?;
    ensure!(opened.meta.len() <= 50 << 20, "document too large");
    let ext = opened
        .rel
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    ensure!(
        matches!(ext.as_str(), "pdf" | "docx" | "xlsx"),
        "unsupported document type (pdf, docx, xlsx)"
    );
    let copy = crate::wsdir::private_copy(&mut opened.file, scratch, &ext)?;
    let file = &copy.0;
    let mut cmd = match ext.as_str() {
        "pdf" if cfg!(windows) => bail!("PDF text is not available on Windows yet"),
        // C326: Windows has no python3 by default; PowerShell reads DOCX/XLSX (zip + XML) the same way.
        "docx" | "xlsx" if cfg!(windows) => {
            let mut c = Command::new("powershell.exe");
            c.env_remove("PSModulePath");
            c.args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                DOC_PS,
            ]);
            let p = file.to_string_lossy();
            c.env("IDC_DOC", p.strip_prefix(r"\\?\").unwrap_or(&p));
            c
        }
        "pdf" => {
            let mut c = Command::new("pdftotext");
            c.args(["-layout", "-enc", "UTF-8"]).arg(file).arg("-");
            c
        }
        "docx" | "xlsx" => {
            let mut c = Command::new("python3");
            c.args(["-I", "-c", DOC_PY]).arg(file);
            c
        }
        _ => bail!("unsupported document type (pdf, docx, xlsx)"),
    };
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let out = timeout(Duration::from_secs(30), cmd.output())
        .await
        .map_err(|_| anyhow!("document reading timed out"))?
        .map_err(|_| anyhow!("document tool missing (pdftotext or python3)"))?;
    ensure!(out.status.success(), "could not read the document");
    let raw = &out.stdout[..out.stdout.len().min(8 << 20)];
    let chars: Vec<char> = String::from_utf8_lossy(raw).chars().collect();
    let start = (a["offset_chars"].as_u64().unwrap_or(0) as usize).min(chars.len());
    let end = (start + 8000).min(chars.len());
    Ok(json!({
        "text": chars[start..end].iter().collect::<String>(),
        "next_offset": end,
        "total_chars": chars.len()
    }))
}

#[cfg(test)]
mod search_doc_tests {
    use super::*;

    #[test]
    fn search_and_doc_arguments_are_checked() {
        let ok = json!({"path":".","pattern":"fn main","mode":"content","max_results":50});
        assert!(session_args("idc_search", &ok).is_ok());
        for bad in [
            json!({"path":"../x","pattern":"a","mode":"content","max_results":5}),
            json!({"path":".","pattern":"","mode":"content","max_results":5}),
            json!({"path":".","pattern":"a","mode":"other","max_results":5}),
            json!({"path":".","pattern":"a","mode":"content","max_results":500}),
            json!({"path":".","pattern":"a","mode":"content"}),
        ] {
            assert!(session_args("idc_search", &bad).is_err(), "{bad}");
        }
        assert!(session_args("idc_doc_read", &json!({"path":"a/b.docx","offset_chars":0})).is_ok());
        assert!(session_args(
            "idc_doc_read",
            &json!({"path":"/etc/passwd","offset_chars":0})
        )
        .is_err());
        assert!(session_args("idc_doc_read", &json!({"path":"a.pdf"})).is_err());
    }

    #[test]
    fn search_paths_become_relative_and_lines_short() {
        let root = std::path::Path::new("/w/space");
        let long = "x".repeat(1000);
        let d = json!({"results":[{"path":"/w/space/src/a.rs","line":3,"text":long},{"path":"/w/space/b.txt"}],"truncated":true});
        let r = search_result(&d, root);
        assert_eq!(r["results"][0]["path"], "src/a.rs");
        assert_eq!(r["results"][0]["line"], 3);
        assert_eq!(r["results"][0]["text"].as_str().unwrap().len(), 300);
        assert_eq!(r["results"][1], json!({"path":"b.txt"}));
        assert_eq!(search_rel(".\\c345\\notes.txt", true), "c345/notes.txt");
        assert_eq!(search_rel("./a/b", false), "a/b");
        assert_eq!(search_rel("a\\b", false), "a\\b");
        assert_eq!(r["truncated"], true);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn docx_and_xlsx_are_read_and_paths_stay_inside() {
        let dir = std::env::temp_dir().join(format!("idc-doc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("w")).unwrap();
        let w = dir.join("w");
        let made = std::process::Command::new("python3")
            .args(["-c", r#"
import zipfile, sys
w = sys.argv[1]
with zipfile.ZipFile(w + '/a.docx', 'w') as z:
    z.writestr('word/document.xml', '<w:document><w:body><w:p><w:r><w:t>Hello &amp; world</w:t></w:r></w:p><w:p><w:r><w:t>Second</w:t></w:r></w:p></w:body></w:document>')
with zipfile.ZipFile(w + '/b.xlsx', 'w') as z:
    z.writestr('xl/workbook.xml', '<workbook/>')
    z.writestr('xl/sharedStrings.xml', '<sst><si><t>Name</t></si><si><t>Ann</t></si></sst>')
    z.writestr('xl/worksheets/sheet1.xml', '<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1"><v>42</v></c></row><row r="2"><c r="A2" t="s"><v>1</v></c></row></sheetData></worksheet>')
"#])
            .arg(&w)
            .status();
        if !made.map(|s| s.success()).unwrap_or(false) {
            return; // no python3 here: nothing to check
        }
        let d = doc_read(&w, &w, &json!({"path":"a.docx","offset_chars":0}))
            .await
            .unwrap();
        assert_eq!(d["text"], "Hello & world\nSecond\n");
        let x = doc_read(&w, &w, &json!({"path":"b.xlsx","offset_chars":0}))
            .await
            .unwrap();
        assert_eq!(x["text"], "# sheet1\nName\t42\nAnn\n");
        let page = doc_read(&w, &w, &json!({"path":"a.docx","offset_chars":6}))
            .await
            .unwrap();
        assert_eq!(page["text"], "& world\nSecond\n");
        std::os::unix::fs::symlink("/etc/hostname", w.join("out.docx")).unwrap();
        assert!(
            doc_read(&w, &w, &json!({"path":"out.docx","offset_chars":0}))
                .await
                .is_err()
        );
        std::fs::write(w.join("c.txt"), "x").unwrap();
        assert!(doc_read(&w, &w, &json!({"path":"c.txt","offset_chars":0}))
            .await
            .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Whether this machine can confine the shift: setpriv knows Landlock and the kernel enables it.
#[cfg(unix)]
pub fn landlock_available() -> bool {
    let help = std::process::Command::new("/usr/bin/setpriv")
        .arg("--help")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("--landlock-access"))
        .unwrap_or(false);
    help && std::fs::read_to_string("/sys/kernel/security/lsm")
        .map(|l| l.split(',').any(|x| x.trim() == "landlock"))
        .unwrap_or(false)
}

#[cfg(any(target_os = "linux", windows))]
#[path = "leftovers.rs"]
pub mod leftovers;
#[cfg(any(windows, test))]
#[path = "wmi_children.rs"]
pub mod wmi_children;

#[cfg(all(test, target_os = "linux"))]
mod device_checks {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn temp(label: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!("device-{label}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Scratch(path)
    }
    #[tokio::test]
    async fn phone_protocol() {
        let root = temp("protocol");
        let dir = &root.0;
        let agent = dir.join("agent");
        let adb = dir.join("adb");
        fs::write(
            &agent,
            r#"#!/usr/bin/python3 -I
import json, subprocess, sys
for line in sys.stdin:
    r = json.loads(line)
    if 'id' not in r:
        continue
    if r['method'] == 'initialize':
        result = {'protocolVersion':'2025-11-25'}
    else:
        cmd = r['params']['arguments']['command']
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        value = dict(session_id='s-'+'0'*32, running=False, exit_code=p.returncode,
                     output=p.stdout, stderr=p.stderr, truncated=False)
        result = dict(content=[dict(type='text',text=json.dumps(value))])
    print(json.dumps(dict(jsonrpc='2.0', id=r['id'], result=result)),flush=True)
"#,
        )
        .unwrap();
        fs::write(
            &adb,
            r#"#!/bin/sh
echo "$*" >> "$IDC_DATA_DIR/log"
case "$1" in
 devices) printf 'List of devices attached\n10.0.0.9:1234 offline\nusb device\n' ;;
 mdns) printf 'phone _adb-tls-connect._tcp. 10.0.0.1:1234\n' ;;
 connect) echo "connected to $2" ;;
 -s) printf 'hw\nsecond device\n' ;;
esac
"#,
        )
        .unwrap();
        for path in [&agent, &adb] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cfg = Config {
            agent,
            adb: Some(adb),
            workspace: dir.clone(),
            state_dir: dir.clone(),
            scripts: dir.clone(),
            gradle: None,
            java_home: None,
            limits: Default::default(),
        };
        let mut terminal = TerminalAgent::open(&cfg, dir).await.unwrap();
        let result = terminal.phone("idc_adb_connect", &json!({})).await.unwrap();
        assert!(result["output"]
            .as_str()
            .unwrap()
            .contains("a new phone was found"));
        let log = || fs::read_to_string(dir.join("log")).unwrap();
        assert!(!log().contains("connect "));
        assert!(known(dir).unwrap().is_empty());
        terminal
            .phone("idc_adb_connect", &json!({"address": "010.0.0.001:01234"}))
            .await
            .unwrap();
        terminal.phone("idc_adb_connect", &json!({})).await.unwrap();
        assert_eq!(log().matches("connect 10.0.0.1:1234").count(), 2);
        assert!(!log().contains("disconnect"));
        let list = terminal.phone("idc_adb_devices", &json!({})).await.unwrap();
        assert!(!list.to_string().contains("second"));
        terminal.mcp.pipe.close().await;
    }
    #[test]
    fn phone_values() {
        assert!(!serial_ok("-id"));
        assert_eq!(hardware_id("abc\r\n"), "abc");
        for v in ["abc\nsecond device", "abc ", "a:b", &"x".repeat(65)] {
            assert_eq!(hardware_id(v), "");
        }
        assert_eq!(endpoint("010.000.012.001:01234").unwrap(), "10.0.12.1:1234");
    }
    #[test]
    fn phone_history() {
        let d = temp("history");
        let addr = "10.0.0.1:1234";
        let services = "phone _adb-tls-connect._tcp. 10.0.0.1:1234\nother _adb-tls-connect._tcp. 10.0.0.2:1234";
        assert!(!known(&d.0).unwrap().contains(addr));
        remember(
            &d.0,
            addr,
            &format!("{services}\nextra _adb-tls-connect._tcp. {addr}"),
        )
        .unwrap();
        assert_eq!(known(&d.0).unwrap(), HashSet::from([addr.to_string()]));
        remember(&d.0, addr, services).unwrap();
        let set = known(&d.0).unwrap();
        assert!(set.contains(addr) && set.contains("phone") && !set.contains("other"));
        assert_eq!(
            fs::metadata(d.0.join("known-phones.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(!phone_success(
            &json!({"exit_code": 0, "output": "failed to connect to 10.0.0.1:1234"}),
            addr,
            false
        ));
        assert!(phone_success(
            &json!({"exit_code": 0, "output": "Successfully paired to 10.0.0.1:1234 [guid=phone]"}),
            addr,
            true
        ));
    }
    #[test]
    fn pair_window() {
        let d = temp("pair");
        for i in 0..5 {
            reserve_pair(&d.0, i).unwrap();
        }
        assert!(reserve_pair(&d.0, 599999).is_err());
        reserve_pair(&d.0, 600000).unwrap();
    }
    #[test]
    fn transfer_status() {
        let d = temp("status");
        for (i, result) in [
            json!({"running": true, "exit_code": null}),
            json!({"running": false, "exit_code": 1}),
            json!({"running": false, "exit_code": 0}),
        ]
        .iter()
        .enumerate()
        {
            let mut pending = HashMap::new();
            let src = PhonePath::new(&d.0, "stage").unwrap();
            fs::write(src.path(), b"file").unwrap();
            pending.insert("s".to_owned(), (src, PhonePath::new(&d.0, "out").unwrap()));
            finish_phone(&mut pending, "s", result).unwrap();
            assert_eq!(d.0.join("out").exists(), i == 2);
            assert_eq!(pending.is_empty(), i != 0);
        }
    }
    #[test]
    fn transfer_directory() {
        let d = temp("transfer");
        let root = &d.0;
        fs::create_dir(root.join("out")).unwrap();
        let dest = PhonePath::new(root, "out/file").unwrap();
        fs::rename(root.join("out"), root.join("saved")).unwrap();
        fs::create_dir(root.join("out")).unwrap();
        let src = PhonePath::new(root, "stage").unwrap();
        fs::write(src.path(), b"data").unwrap();
        fs::hard_link(src.path(), root.join("link")).unwrap();
        assert!(src.regular().is_err());
        fs::remove_file(root.join("link")).unwrap();
        dest.publish(&src).unwrap();
        assert!(root.join("saved/file").is_file());
        assert!(!root.join("out/file").exists());
    }
    #[tokio::test]
    async fn shift_controller() {
        let d = temp("controller");
        let control = d.0.join("systemctl");
        let runner = d.0.join("systemd-run");
        let data = d.0.join("terminal-42");
        fs::write(
            &control,
            r#"#!/bin/sh
echo "$*" >> "$0.log"
test "$2" != stop
"#,
        )
        .unwrap();
        fs::set_permissions(&control, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(probe_scope(&data, &runner, &control).await.is_none());
        fs::write(&runner, "#!/bin/sh\nexit 0").unwrap();
        assert!(probe_scope(&data, &runner, &control).await.is_none());
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o700)).unwrap();
        let unit = probe_scope(&data, &runner, &control).await.unwrap();
        assert!(unit.starts_with("kassentra-idc-shift-42-"));
        assert!(stop_unit(&control, &unit).await);
        let log = fs::read_to_string(d.0.join("systemctl.log")).unwrap();
        assert!(log.contains(&format!(
            "--user stop {unit}.scope\n--user kill {unit}.scope"
        )));
    }

    #[test]
    fn shift_process_selection() {
        let d = temp("proc");
        for (pid, env) in [
            (
                "9000045",
                b"IDC_DATA_DIR=/s\0IDC_SHIFT_SHELL=1\0".as_slice(),
            ),
            ("46", b"IDC_DATA_DIR=/s2\0IDC_SHIFT_SHELL=1\0"),
            ("47", b"IDC_DATA_DIR=/s\0"),
        ] {
            let path = d.0.join(pid);
            fs::create_dir(&path).unwrap();
            fs::write(path.join("environ"), env).unwrap();
        }
        let uid = crate::platform::current_euid();
        let selected = |user| {
            let mut ids = Vec::new();
            visit_shells(&d.0, Path::new("/s"), user, Some, |pid| ids.push(pid));
            ids
        };
        assert_eq!(selected(uid), [9000045]);
        assert!(selected(uid.wrapping_add(1)).is_empty());
    }

    #[test]
    fn shift_commands() {
        let cmd = scope_command("kassentra-idc-shift-42");
        let args: Vec<_> = cmd.as_std().get_args().collect();
        for arg in [
            "--user",
            "--scope",
            "--collect",
            "MemoryMax=75%",
            "TasksMax=2048",
            "CPUWeight=50",
            "/usr/bin/setpriv",
        ] {
            assert!(args.contains(&std::ffi::OsStr::new(arg)));
        }
        assert!(shift_env(
            b"IDC_DATA_DIR=/s\0IDC_SHIFT_SHELL=1\0",
            Path::new("/s")
        ));
        assert!(!shift_env(
            b"IDC_DATA_DIR=/s2\0IDC_SHIFT_SHELL=1\0",
            Path::new("/s")
        ));
        assert!(!shift_env(b"IDC_DATA_DIR=/s\0", Path::new("/s")));
    }
}

fn services(lines: &str, pair: bool) -> impl Iterator<Item = (&str, String)> {
    lines.lines().filter_map(move |line| {
        let mut parts = line.split_whitespace();
        let name = parts.next()?;
        let ty = parts.next()?.trim_end_matches('.');
        if !serial_ok(name)
            || !(ty == "_adb-tls-connect._tcp" || pair && ty == "_adb-tls-pairing._tcp")
        {
            return None;
        }
        Some((name, endpoint(parts.next()?)?))
    })
}
fn phone_success(result: &Value, address: &str, pair: bool) -> bool {
    if result["exit_code"] != 0 {
        return false;
    }
    let line = result["output"].as_str().unwrap_or("").trim();
    if pair {
        let prefix = format!("Successfully paired to {address}");
        line == prefix || line.starts_with(&format!("{prefix} [guid="))
    } else {
        line == format!("connected to {address}")
            || line == format!("already connected to {address}")
    }
}

static PHONE_STATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn read_state<T: serde::de::DeserializeOwned + Default>(path: &Path) -> Result<T> {
    match options().read(true).open(path) {
        Ok(file) => {
            ensure!(file.metadata()?.is_file());
            Ok(serde_json::from_reader(file)?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e.into()),
    }
}
fn save_state(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}-{}", std::process::id(), now()));
    let mut file = options().write(true).create_new(true).open(&tmp)?;
    let res = (|| -> Result<()> {
        serde_json::to_writer(&mut file, value)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(tmp);
    }
    res
}
fn known(root: &Path) -> Result<HashSet<String>> {
    read_state(&root.join("known-phones.json"))
}
fn save_phones(root: &Path, values: impl IntoIterator<Item = String>) -> Result<()> {
    let _lock = PHONE_STATE
        .lock()
        .map_err(|_| anyhow!("phone state unavailable"))?;
    let mut set = known(root)?;
    set.extend(values);
    save_state(&root.join("known-phones.json"), &set)
}
fn remember(root: &Path, address: &str, lines: &str) -> Result<()> {
    let names: HashSet<_> = services(lines, true)
        .filter(|(name, a)| a == address && endpoint(name).is_none())
        .map(|(name, _)| name.to_owned())
        .collect();
    // Conflicting advertisements do not identify the phone that answered.
    let unique = names.len() == 1;
    save_phones(
        root,
        std::iter::once(address.to_owned()).chain(names.into_iter().filter(|_| unique)),
    )
}
fn reserve_pair(root: &Path, stamp: u64) -> Result<()> {
    update_pairs(root, stamp, true)
}
fn release_pair(root: &Path, stamp: u64) -> Result<()> {
    update_pairs(root, stamp, false)
}
fn update_pairs(root: &Path, stamp: u64, reserve: bool) -> Result<()> {
    let _lock = PHONE_STATE
        .lock()
        .map_err(|_| anyhow!("phone state unavailable"))?;
    let path = root.join("pair-attempts.json");
    let mut times: Vec<u64> = read_state(&path)?;
    times.retain(|t| stamp.saturating_sub(*t) < 600_000);
    if reserve {
        ensure!(
            times.len() < 5,
            "too many failed pairing attempts, wait 10 minutes"
        );
        times.push(stamp);
    } else if let Some(i) = times.iter().position(|t| *t == stamp) {
        times.remove(i);
    }
    save_state(&path, &times)
}

struct PhonePath {
    #[cfg(target_os = "linux")]
    _dir: fs::File,
    path: PathBuf,
}
impl PhonePath {
    fn new(root: &Path, rel: &str) -> Result<Self> {
        ensure!(relative(rel), "invalid phone file");
        let rel = Path::new(rel);
        let parent = rel.parent().ok_or_else(|| anyhow!("missing directory"))?;
        let name = rel.file_name().ok_or_else(|| anyhow!("missing name"))?;
        #[cfg(target_os = "linux")]
        {
            use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
            // O_PATH | O_DIRECTORY | O_NOFOLLOW. Each step starts at the pinned parent.
            let open = |p: &Path| {
                fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(0o10000000 | 0o200000 | 0o400000)
                    .open(p)
            };
            let fd_path = |f: &fs::File| PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()));
            let mut dir = open(root)?;
            for component in parent {
                dir = open(&fd_path(&dir).join(component))?;
            }
            Ok(Self {
                path: fd_path(&dir).join(name),
                _dir: dir,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut path = root.to_owned();
            for component in parent {
                path.push(component);
                ensure!(path.symlink_metadata()?.is_dir(), "invalid directory");
            }
            Ok(Self {
                path: path.join(name),
            })
        }
    }
    fn path(&self) -> &Path {
        &self.path
    }
    fn regular(&self) -> Result<fs::File> {
        ensure!(
            self.path().symlink_metadata()?.is_file(),
            "regular file required"
        );
        let file = options().read(true).open(self.path())?;
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "regular file required");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            ensure!(meta.nlink() == 1, "single link required");
        }
        Ok(file)
    }
    fn destination(&self) -> Result<()> {
        match self.path().symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
            Ok(_) => self.regular().map(drop),
        }
    }
    fn publish(&self, source: &Self) -> Result<()> {
        let mut from = source.regular()?;
        self.destination()?;
        if fs::rename(source.path(), self.path()).is_ok() {
            return Ok(());
        }
        // The service folder and the workspace may be on different disks: copy next to the target, then rename.
        let part =
            self.path()
                .with_file_name(format!(".idc-phone-{}-{}", std::process::id(), now()));
        let result = (|| -> Result<()> {
            let mut to = options().write(true).create_new(true).open(&part)?;
            std::io::copy(&mut from, &mut to)?;
            to.sync_all()?;
            fs::rename(&part, self.path())?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&part);
        }
        let _ = fs::remove_file(source.path());
        result
    }
}
type PhoneTransfers = HashMap<String, (PhonePath, PhonePath)>;
fn finish_phone(pending: &mut PhoneTransfers, id: &str, result: &Value) -> Result<()> {
    if result["running"] == false {
        if let Some((source, dest)) = pending.remove(id) {
            if result["exit_code"] == 0 {
                dest.publish(&source)?
            } else {
                let _ = fs::remove_file(source.path());
            }
        }
    }
    Ok(())
}
impl TerminalAgent {
    /// Where adb may write: in a workspace-only shift a command reaches only the "scratch" folder.
    fn stage(&self) -> PathBuf {
        let scratch = self.data.join("scratch");
        if scratch.is_dir() {
            scratch
        } else {
            self.temp.0.clone()
        }
    }
    async fn phone_download(&mut self, rel: &str, command: &str, tail: &str) -> Result<Value> {
        crate::wsdir::guard(&self.cfg.workspace, Path::new(rel))?;
        let dest = PhonePath::new(&self.cfg.workspace, rel)?;
        dest.destination()?;
        let name = format!("download-{}", self.mcp.id);
        let stage = self.stage();
        let source = PhonePath::new(&stage, &name)?;
        options().create_new(true).write(true).open(source.path())?;
        let path = path_arg(&stage.join(name))?;
        let result = self
            .phone_run(&format!("{command} {path}{tail}"), true, 2500)
            .await?;
        let id = string(&result["session_id"])?;
        self.phone_transfers.insert(id.to_owned(), (source, dest));
        finish_phone(&mut self.phone_transfers, id, &result)?;
        Ok(result)
    }
    fn phone_upload(&self, rel: &str) -> Result<String> {
        crate::wsdir::guard(&self.cfg.workspace, Path::new(rel))?;
        let source = PhonePath::new(&self.cfg.workspace, rel)?;
        let mut input = source.regular()?;
        let dir = self.temp.0.join(format!("upload-{}", self.mcp.id));
        fs::create_dir(&dir)?;
        let path = dir.join(
            Path::new(rel)
                .file_name()
                .ok_or_else(|| anyhow!("missing name"))?,
        );
        let mut output = options().create_new(true).write(true).open(&path)?;
        std::io::copy(&mut input, &mut output)?;
        path_arg(&path)
    }
}

#[cfg(target_os = "linux")]
fn scope_command(name: &str) -> Command {
    let mut cmd = Command::new("/usr/bin/systemd-run");
    cmd.args([
        "--user",
        "--scope",
        "--collect",
        "--quiet",
        "-p",
        "MemoryMax=75%",
        "-p",
        "TasksMax=2048",
        "-p",
        "CPUWeight=50",
        "--unit",
        name,
        "--",
        "/usr/bin/env",
        "-u",
        "XDG_RUNTIME_DIR",
        "-u",
        "DBUS_SESSION_BUS_ADDRESS",
        "/usr/bin/setpriv",
    ]);
    cmd
}

#[cfg(target_os = "linux")]
async fn shift_scope(data: &Path) -> Option<String> {
    probe_scope(
        data,
        Path::new("/usr/bin/systemd-run"),
        Path::new("/usr/bin/systemctl"),
    )
    .await
}

#[cfg(target_os = "linux")]
async fn probe_scope(data: &Path, runner: &Path, control: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let epoch = data.file_name()?.to_str()?.strip_prefix("terminal-")?;
    let meta = runner.metadata().ok()?;
    if epoch.is_empty()
        || !epoch.bytes().all(|v| v.is_ascii_digit())
        || !meta.is_file()
        || meta.permissions().mode() & 0o111 == 0
    {
        return None;
    }
    control_ok(control, &["show", "--property=Version"], 2)
        .await
        .then(|| {
            // Two servers may give the same end of access: their state folders tell them apart.
            let place = sha256(data.as_os_str().as_encoded_bytes());
            format!("kassentra-idc-shift-{epoch}-{}", &place[..8])
        })
}

#[cfg(target_os = "linux")]
async fn control_ok(control: &Path, args: &[&str], seconds: u64) -> bool {
    let result = timeout(
        Duration::from_secs(seconds),
        Command::new(control)
            .arg("--user")
            .args(args)
            .kill_on_drop(true)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    )
    .await;
    matches!(result, Ok(Ok(status)) if status.success())
}

#[cfg(target_os = "linux")]
fn shift_env(env: &[u8], data: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let mut fields = env.split(|b| *b == 0);
    fields.clone().any(|v| v == b"IDC_SHIFT_SHELL=1")
        && fields.any(|v| v.strip_prefix(b"IDC_DATA_DIR=") == Some(data.as_os_str().as_bytes()))
}

#[cfg(target_os = "linux")]
fn visit_shells<T>(
    root: &Path,
    data: &Path,
    uid: u32,
    pin: impl Fn(i32) -> Option<T>,
    mut stop: impl FnMut(T),
) {
    use std::os::unix::fs::MetadataExt;
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|v| v.parse::<i32>().ok())
        else {
            continue;
        };
        if pid <= 1 || pid == std::process::id() as i32 {
            continue;
        }
        let path = entry.path();
        if !path.metadata().is_ok_and(|m| m.uid() == uid) {
            continue;
        }
        let Some(handle) = pin(pid) else {
            continue;
        };
        if fs::read(path.join("environ")).is_ok_and(|env| shift_env(&env, data)) {
            stop(handle);
        }
    }
}

#[cfg(target_os = "linux")]
fn stop_shells(data: &Path) {
    use std::ffi::c_long;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    unsafe extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
    }
    visit_shells(
        Path::new("/proc"),
        data,
        crate::platform::current_euid(),
        |pid| {
            // pidfd_open pins the process identity while its environment is checked.
            let raw = unsafe { syscall(434, pid, 0u32) };
            (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw as i32) })
        },
        |fd| {
            // pidfd_send_signal(SIGKILL), no siginfo or flags.
            unsafe {
                syscall(424, fd.as_raw_fd(), 9i32, std::ptr::null::<u8>(), 0u32);
            }
        },
    );
}

#[cfg(target_os = "linux")]
async fn stop_unit(control: &Path, name: &str) -> bool {
    let unit = format!("{name}.scope");
    control_ok(control, &["stop", &unit], 4).await
        || control_ok(control, &["kill", &unit, "--signal=KILL"], 4).await
}

#[cfg(target_os = "linux")]
async fn stop_shift_scope(scope: Option<&str>, data: &Path) {
    if let Some(name) = scope {
        stop_unit(Path::new("/usr/bin/systemctl"), name).await;
    }
    stop_shells(data)
}
