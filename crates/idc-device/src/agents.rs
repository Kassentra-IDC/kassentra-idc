//! AI agent command lines (MiniMax). Mirrors the Linux and Windows branches of idc_agent_list /
//! idc_agent_start in scripts/sites_linux_info.py: find codex/claude/mcode (incl. %APPDATA%\npm on
//! Windows), versions, build argv per mode (edit/read/resume), prompt via stdin file, PATH without
//! WindowsApps on Windows. Returns argv + env changes; spawning is done by terminal.rs.
//!
//! The task text never reaches the command line: it is written to the stdin of the child
//! (codex reads it from "-", claude from its standard input).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};

use crate::health::{run_capture, run_capture_raw};

pub use crate::platform::Os;

/// The agents of the platform: mcode exists on Windows only.
pub const LINUX_AGENTS: [&str; 2] = ["codex", "claude"];
pub const WINDOWS_AGENTS: [&str; 3] = ["codex", "claude", "mcode"];

/// The mode of the agent: read only or edit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Read,
    Edit,
}

impl Mode {
    /// The name of the mode as the client sends it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Mode::Read => "read",
            Mode::Edit => "edit",
        }
    }

    /// The sandbox of codex for this mode.
    const fn sandbox(self) -> &'static str {
        match self {
            Mode::Read => "read-only",
            Mode::Edit => "workspace-write",
        }
    }

    /// The permission mode of claude for this mode.
    const fn permission(self) -> &'static str {
        match self {
            Mode::Read => "plan",
            Mode::Edit => "acceptEdits",
        }
    }
}

/// A change of the environment of the child process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvChange {
    pub key: String,
    /// None removes the variable.
    pub value: Option<String>,
}

impl EnvChange {
    pub fn set(key: &str, value: impl Into<String>) -> Self {
        EnvChange {
            key: key.to_string(),
            value: Some(value.into()),
        }
    }
}

/// The plan of the start of an agent: the command line, the changes of the environment,
/// the working directory and the fact that the task text goes to the stdin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentStart {
    pub argv: Vec<String>,
    pub env: Vec<EnvChange>,
    pub cwd: Option<PathBuf>,
    /// The task text is written to the stdin of the child, it is not in argv.
    pub stdin_prompt: bool,
    /// The raw command line of cmd.exe (Windows, .cmd/.bat shim): the last element of argv
    /// must be passed to the child verbatim (CommandExt::raw_arg), otherwise the quotes of
    /// the shim path are broken by the quoting of std::process::Command.
    pub raw_command: Option<String>,
}

/// The agents of the platform.
pub fn agent_names(os: Os) -> &'static [&'static str] {
    match os {
        Os::Windows => &WINDOWS_AGENTS,
        Os::Linux => &LINUX_AGENTS,
    }
}

/// The installed agents and their versions: (agent, version).
pub fn list() -> Vec<(String, String)> {
    list_with(Os::current(), None)
}

/// The installed agents and their versions, with an extra directory in the PATH.
pub fn list_with(os: Os, extra: Option<&Path>) -> Vec<(String, String)> {
    list_in(os, extra, None, false)
}
pub(crate) fn list_in(
    os: Os,
    extra: Option<&Path>,
    workspace: Option<&Path>,
    read_only: bool,
) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for name in agent_names(os) {
        let executable = match os {
            Os::Linux => find_linux_agent(name, &linux_search_path(extra)),
            Os::Windows => find_agent_in(Os::Windows, name, &windows_search_path()),
        };
        let Some(executable) = executable else {
            continue;
        };
        if read_only {
            found.push((name.to_string(), String::new()));
            continue;
        }
        if workspace.is_some_and(|ws| !trusted(&executable, ws)) {
            continue;
        }
        let version = agent_version(&executable, os);
        found.push((name.to_string(), version));
    }
    found
}

/// The version of the agent: the first line of "--version".
pub fn agent_version(executable: &Path, os: Os) -> String {
    let args = vec!["--version".to_string()];
    let output = match os {
        Os::Linux => run_capture(
            &[&executable.to_string_lossy(), "--version"],
            Duration::from_secs(4),
        ),
        Os::Windows => {
            if is_shim(executable) {
                let raw = match windows_shim_command(executable, &args) {
                    Ok(raw) => raw,
                    Err(_) => return String::new(),
                };
                run_capture_raw(
                    &[cmd_path().as_str(), "/d", "/v:off", "/s", "/c"],
                    Some(raw.as_str()),
                    Duration::from_secs(4),
                )
            } else {
                run_capture(
                    &[&executable.to_string_lossy(), "--version"],
                    Duration::from_secs(4),
                )
            }
        }
    };
    let stdout = output.stdout.trim();
    if !stdout.is_empty() {
        return stdout.lines().next().unwrap_or("").trim().to_string();
    }
    let stderr = output.stderr.trim();
    if stderr.is_empty() {
        return String::new();
    }
    stderr.lines().next().unwrap_or("").trim().to_string()
}

/// The full plan of the start of the agent.
pub fn start_argv(agent: &str, mode: Mode, resume: bool, os: Os) -> Result<AgentStart> {
    let search = match os {
        Os::Linux => linux_search_path(None),
        Os::Windows => windows_search_path(),
    };
    start_plan_with_search(agent, mode, resume, os, None, &search)
}

/// The plan of the start with an explicit PATH (the tests and the terminal
/// may search the agents in another PATH).
pub fn start_plan_with_search(
    agent: &str,
    mode: Mode,
    resume: bool,
    os: Os,
    cwd: Option<&Path>,
    search_path: &str,
) -> Result<AgentStart> {
    let names = agent_names(os);
    if !names.contains(&agent) {
        bail!("unsupported agent: {agent}");
    }
    if os == Os::Windows && agent == "mcode" && (mode != Mode::Edit || resume) {
        bail!("unsupported agent mode");
    }
    let mut env: Vec<EnvChange> = Vec::new();
    let mut raw_command = None;
    let argv = match os {
        Os::Linux => {
            env.push(EnvChange::set("PATH", search_path.to_string()));
            let mut argv = vec![agent.to_string()];
            argv.extend(agent_args(agent, mode, resume, os, cwd)?);
            argv
        }
        Os::Windows => {
            env.push(EnvChange::set("PATH", search_path.to_string()));
            let executable = find_agent_in(Os::Windows, agent, search_path)
                .ok_or_else(|| anyhow!("{agent} not found in PATH"))?;
            let args = agent_args(agent, mode, resume, os, cwd)?;
            if is_shim(&executable) {
                let raw = windows_shim_command(&executable, &args)?;
                raw_command = Some(raw.clone());
                vec![
                    cmd_path(),
                    "/d".to_string(),
                    "/v:off".to_string(),
                    "/s".to_string(),
                    "/c".to_string(),
                    raw,
                ]
            } else {
                let mut argv = vec![executable.to_string_lossy().to_string()];
                argv.extend(args);
                argv
            }
        }
    };
    Ok(AgentStart {
        argv,
        env,
        cwd: cwd.map(Path::to_path_buf),
        stdin_prompt: true,
        raw_command,
    })
}

/// The arguments of the agent, without the program name.
/// The task text is not here: it goes to the stdin of the child.
pub fn agent_args(
    agent: &str,
    mode: Mode,
    resume: bool,
    os: Os,
    cwd: Option<&Path>,
) -> Result<Vec<String>> {
    let mut args: Vec<String> = Vec::new();
    match agent {
        "codex" => {
            args.push("exec".to_string());
            args.push("--skip-git-repo-check".to_string());
            match os {
                Os::Linux => {
                    args.push("-s".to_string());
                    args.push(mode.sandbox().to_string());
                    if let Some(dir) = cwd {
                        args.push("-C".to_string());
                        args.push(dir.to_string_lossy().to_string());
                    }
                }
                Os::Windows => {
                    args.push("--sandbox".to_string());
                    args.push(mode.sandbox().to_string());
                    args.push("-c".to_string());
                    args.push("approval_policy=never".to_string());
                    args.push("-c".to_string());
                    args.push("windows.sandbox=unelevated".to_string());
                }
            }
            if resume {
                args.push("resume".to_string());
                args.push("--last".to_string());
            }
            // The task text comes from the stdin.
            args.push("-".to_string());
        }
        "claude" => {
            args.push("-p".to_string());
            args.push("--permission-mode".to_string());
            args.push(mode.permission().to_string());
            if resume {
                args.push("--continue".to_string());
            }
        }
        "mcode" => {
            if os != Os::Windows {
                bail!("mcode is supported on Windows only");
            }
            if mode != Mode::Edit || resume {
                bail!("unsupported agent mode");
            }
            args.push("exec".to_string());
            args.push("--cwd".to_string());
            args.push(".".to_string());
            args.push("--permission".to_string());
            args.push("smart".to_string());
            args.push("--prompt-mode".to_string());
            args.push("coding".to_string());
            args.push("--output-format".to_string());
            args.push("text".to_string());
        }
        other => bail!("unsupported agent: {other}"),
    }
    Ok(args)
}

/// The PATH of the Linux agents: the extra directory, $HOME/.local/bin and the PATH.
pub fn linux_search_path(extra: Option<&Path>) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(extra) = extra {
        parts.push(extra.to_string_lossy().to_string());
    }
    let home = crate::platform::home_dir();
    parts.push(
        home.join(".local")
            .join("bin")
            .to_string_lossy()
            .to_string(),
    );
    parts.push(std::env::var("PATH").unwrap_or_default());
    parts.join(":")
}

/// The PATH of the Windows agents: %LOCALAPPDATA%\Microsoft\WindowsApps is removed
/// (the alias of the Store would start the wrong binary) and %APPDATA%\npm is added.
pub fn windows_search_path() -> String {
    let local = std::env::var("LOCALAPPDATA").ok();
    let app_data = std::env::var("APPDATA").ok();
    windows_path(
        &std::env::var("PATH").unwrap_or_default(),
        local.as_deref(),
        app_data.as_deref(),
    )
}

/// The transformation of the PATH for Windows.
pub fn windows_path(path: &str, local_app_data: Option<&str>, app_data: Option<&str>) -> String {
    let alias = match local_app_data {
        Some(local) => windows_normcase(&windows_normpath(&format!(
            "{local}\\Microsoft\\WindowsApps"
        ))),
        None => windows_normcase(&windows_normpath("")),
    };
    let mut paths: Vec<String> = Vec::new();
    for entry in path.split(';') {
        let entry = entry.trim().trim_matches('"');
        if entry.is_empty() {
            continue;
        }
        if windows_normcase(&windows_normpath(entry)) == alias {
            continue;
        }
        paths.push(entry.to_string());
    }
    if let Some(app_data) = app_data {
        if !app_data.is_empty() {
            let npm = format!("{app_data}\\npm");
            if !paths.iter().any(|value| value == &npm) {
                paths.push(npm);
            }
        }
    }
    paths.join(";")
}

/// The path of the agent in the PATH (Windows: .exe, .cmd and .bat are looked up).
pub fn find_agent_in(os: Os, name: &str, path: &str) -> Option<PathBuf> {
    let separator = if os == Os::Windows { ';' } else { ':' };
    for folder in path.split(separator) {
        if folder.is_empty() || !is_absolute(os, folder) {
            continue;
        }
        for extension in [".exe", ".cmd", ".bat"] {
            let candidate = Path::new(folder).join(format!("{name}{extension}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// The path of the agent in the PATH (Linux: an executable file).
pub fn find_linux_agent(name: &str, path: &str) -> Option<PathBuf> {
    for folder in path.split(':') {
        if folder.is_empty() {
            continue;
        }
        let candidate = Path::new(folder).join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn is_absolute(os: Os, folder: &str) -> bool {
    if os == Os::Windows {
        // Like ntpath.isabs: a rooted path or a path with a drive letter.
        let bytes = folder.as_bytes();
        (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/'))
            || folder.starts_with("\\\\")
            || folder.starts_with('/')
    } else {
        folder.starts_with('/')
    }
}

/// The .cmd and .bat shims of npm must be started through cmd.exe.
pub fn is_shim(path: &Path) -> bool {
    let name = path.to_string_lossy().to_lowercase();
    name.ends_with(".cmd") || name.ends_with(".bat")
}

/// The command line of cmd.exe for a .cmd/.bat shim: the quotes of the shim path
/// must survive, so the line is passed to the child verbatim.
pub fn windows_shim_command(executable: &Path, args: &[String]) -> Result<String> {
    let exe = executable.to_string_lossy().to_string();
    if exe.contains(['"', '%', '!', '\r', '\n', '&', '|', '<', '>', '^']) {
        bail!("unsafe shim path");
    }
    Ok(format!("\"\"{exe}\" {}\"", list2cmdline(args)))
}

/// cmd.exe of the system.
pub fn cmd_path() -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    format!("{root}\\System32\\cmd.exe")
}

/// The quoting of the Windows command line (the rules of list2cmdline).
pub fn list2cmdline(args: &[String]) -> String {
    let mut result = String::new();
    for (index, arg) in args.iter().enumerate() {
        if index > 0 {
            result.push(' ');
        }
        let need_quote = arg.contains(' ') || arg.contains('\t') || arg.is_empty();
        if need_quote {
            result.push('"');
        }
        let mut backslashes = 0usize;
        for character in arg.chars() {
            if character == '\\' {
                backslashes += 1;
                continue;
            }
            if backslashes > 0 {
                for _ in 0..backslashes {
                    result.push('\\');
                }
                backslashes = 0;
            }
            if character == '"' {
                result.push('\\');
            }
            result.push(character);
        }
        if backslashes > 0 {
            for _ in 0..backslashes {
                result.push('\\');
            }
            if need_quote {
                for _ in 0..backslashes {
                    result.push('\\');
                }
            }
        }
        if need_quote {
            result.push('"');
        }
    }
    result
}

/// The path of Windows in its canonical form.
pub fn windows_normpath(path: &str) -> String {
    let path = path.replace('/', "\\");
    let prefix = if path.starts_with("\\\\") { "\\\\" } else { "" };
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut out = format!("{prefix}{}", parts.join("\\"));
    if out.is_empty() {
        out = ".".to_string();
    }
    out
}

/// The path of Windows in lower case (the comparison of the PATH entries).
pub fn windows_normcase(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

#[cfg(unix)]
#[test]
fn local_agent_paths_and_marks() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!(
        "agent-check-{}-{}",
        std::process::id(),
        crate::transport::now()
    ));
    let ws = root.join("workspace");
    std::fs::create_dir_all(&ws).unwrap();
    let exe = root.join("fake");
    std::fs::write(&exe, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(trusted(&exe, &ws));
    assert!(!trusted(&exe, &root));
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o722)).unwrap();
    assert!(!trusted(&exe, &ws));
    assert!(session_mark(&root, &ws, "codex", true).is_err());
    let mark = session_mark(&root, &ws, "codex", false).unwrap();
    std::fs::write(&mark, "invalid").unwrap();
    assert!(session_mark(&root, &ws, "codex", true).is_err());
    std::fs::write(mark, "started").unwrap();
    assert!(session_mark(&root, &ws, "codex", true).is_ok());
    assert!(session_mark(&root, &root, "codex", true).is_err());
    assert!(session_mark(&root, &ws, "claude", true).is_err());
    std::fs::remove_dir_all(root).unwrap();
}

fn trusted(path: &Path, workspace: &Path) -> bool {
    let (Ok(real), Ok(ws)) = (path.canonicalize(), workspace.canonicalize()) else {
        return false;
    };
    if !path.is_absolute()
        || path.starts_with(workspace)
        || real.starts_with(&ws)
        || !real.is_file()
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for p in [path, real.as_path()] {
            for ancestor in p.ancestors() {
                let Ok(m) = ancestor.metadata() else {
                    return false;
                };
                // The private group of the user (the usual umask 002) is the user.
                let group = m.gid() != crate::platform::current_gid() || m.gid() == 0;
                let shared = m.mode() & 0o002 != 0 || group && m.mode() & 0o020 != 0;
                if m.is_file() && ![0, crate::platform::current_uid()].contains(&m.uid())
                    || shared && !(m.is_dir() && m.mode() & 0o1000 != 0)
                {
                    return false;
                }
            }
        }
        true
    }
    #[cfg(windows)]
    {
        !windows_normcase(&real.to_string_lossy())
            .starts_with(&windows_normcase(&ws.to_string_lossy()))
            && crate::platform::check_acl(&real).is_ok()
            && real
                .parent()
                .is_some_and(|p| crate::platform::check_acl(p).is_ok())
    }
}

pub(crate) fn session_mark(state: &Path, cwd: &Path, agent: &str, resume: bool) -> Result<PathBuf> {
    use std::io::Read;
    let dir = cwd.canonicalize()?;
    let dir = dir.to_str().ok_or_else(|| anyhow!("invalid workspace"))?;
    let key = crate::pairing::sha256_hex(format!("{agent}\0{dir}").as_bytes());
    let path = state.join(format!("agent-{key}.started"));
    if resume {
        let valid = crate::bridge::options()
            .read(true)
            .open(&path)
            .is_ok_and(|mut f| {
                let mut buf = [0; 7];
                f.metadata()
                    .is_ok_and(|m| crate::platform::is_private(&m, false) && m.len() == 7)
                    && f.read_exact(&mut buf).is_ok()
                    && &buf == b"started"
            });
        if !valid {
            bail!("No IDC session for this agent in this workspace")
        }
    }
    Ok(path)
}

#[cfg(unix)]
#[test]
fn read_only_inventory() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!("inventory-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let name = agent_names(Os::Linux)[0];
    let exe = root.join(name);
    std::fs::write(&exe, "#!/bin/sh\ntouch \"$0.ran\"\necho version\n").unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
    let found = list_in(Os::Linux, Some(&root), None, true);
    assert!(!exe.with_extension("ran").exists());
    std::fs::remove_dir_all(root).unwrap();
    assert!(found.contains(&(name.to_owned(), String::new())));
}
