//! The command lines of the agents: codex, claude and mcode, both platforms.

use std::fs;
use std::path::{Path, PathBuf};

use idc_device::agents::{
    agent_args, agent_names, is_shim, list2cmdline, start_argv, start_plan_with_search,
    windows_normcase, windows_normpath, windows_path, windows_shim_command, Mode, Os,
};

fn args_of(argv: &[String]) -> Vec<&str> {
    argv.iter().map(String::as_str).collect()
}

#[test]
fn the_agents_of_the_platform() {
    assert_eq!(agent_names(Os::Linux), &["codex", "claude"]);
    assert_eq!(agent_names(Os::Windows), &["codex", "claude", "mcode"]);
}

#[test]
fn codex_on_linux_reads_and_edits() {
    let args = agent_args("codex", Mode::Read, false, Os::Linux, None).expect("args");
    assert_eq!(
        args_of(&args),
        vec!["exec", "--skip-git-repo-check", "-s", "read-only", "-"]
    );
    let args = agent_args("codex", Mode::Edit, false, Os::Linux, None).expect("args");
    assert_eq!(
        args_of(&args),
        vec![
            "exec",
            "--skip-git-repo-check",
            "-s",
            "workspace-write",
            "-"
        ]
    );
    let args = agent_args("codex", Mode::Edit, true, Os::Linux, None).expect("args");
    assert_eq!(
        args_of(&args),
        vec![
            "exec",
            "--skip-git-repo-check",
            "-s",
            "workspace-write",
            "resume",
            "--last",
            "-"
        ]
    );
    // The working directory of the workspace.
    let args = agent_args(
        "codex",
        Mode::Read,
        false,
        Os::Linux,
        Some(Path::new("/workspace")),
    )
    .expect("args");
    assert_eq!(
        args_of(&args),
        vec![
            "exec",
            "--skip-git-repo-check",
            "-s",
            "read-only",
            "-C",
            "/workspace",
            "-"
        ]
    );
}

#[test]
fn claude_on_linux_reads_and_edits() {
    let args = agent_args("claude", Mode::Read, false, Os::Linux, None).expect("args");
    assert_eq!(args_of(&args), vec!["-p", "--permission-mode", "plan"]);
    let args = agent_args("claude", Mode::Edit, false, Os::Linux, None).expect("args");
    assert_eq!(
        args_of(&args),
        vec!["-p", "--permission-mode", "acceptEdits"]
    );
    let args = agent_args("claude", Mode::Edit, true, Os::Linux, None).expect("args");
    assert_eq!(
        args_of(&args),
        vec!["-p", "--permission-mode", "acceptEdits", "--continue"]
    );
}

#[test]
fn codex_on_windows_has_no_privileges() {
    let args = agent_args("codex", Mode::Read, false, Os::Windows, None).expect("args");
    assert_eq!(
        args_of(&args),
        vec![
            "exec",
            "--skip-git-repo-check",
            "--sandbox",
            "read-only",
            "-c",
            "approval_policy=never",
            "-c",
            "windows.sandbox=unelevated",
            "-"
        ]
    );
    let args = agent_args("codex", Mode::Edit, true, Os::Windows, None).expect("args");
    assert_eq!(args_of(&args).last(), Some(&"-"));
    assert!(args_of(&args).contains(&"resume"));
    assert!(args_of(&args).contains(&"--last"));
}

#[test]
fn mcode_is_windows_edit_only() {
    let args = agent_args("mcode", Mode::Edit, false, Os::Windows, None).expect("args");
    assert_eq!(
        args_of(&args),
        vec![
            "exec",
            "--cwd",
            ".",
            "--permission",
            "smart",
            "--prompt-mode",
            "coding",
            "--output-format",
            "text"
        ]
    );
    assert!(agent_args("mcode", Mode::Read, false, Os::Windows, None).is_err());
    assert!(agent_args("mcode", Mode::Edit, true, Os::Windows, None).is_err());
    assert!(agent_args("mcode", Mode::Edit, false, Os::Linux, None).is_err());
}

#[test]
fn the_task_text_is_never_in_the_command_line() {
    let argv = start_argv("codex", Mode::Edit, false, Os::Linux)
        .expect("argv")
        .argv;
    let text = argv.join(" ");
    assert!(!text.contains("prompt"), "{text}");
    // The task goes to the stdin.
    let plan = start_plan_with_search("claude", Mode::Edit, false, Os::Linux, None, "/usr/bin")
        .expect("plan");
    assert!(plan.stdin_prompt);
    assert!(!plan.argv.join(" ").contains("prompt"));
}

#[cfg(unix)] // the PATH of a Linux computer
#[test]
fn the_linux_command_line_is_the_python_one() {
    let plan = start_argv("codex", Mode::Read, true, Os::Linux).expect("argv");
    let (argv, env) = (plan.argv, plan.env);
    assert_eq!(argv[0], "codex");
    assert_eq!(
        args_of(&argv[1..]),
        vec![
            "exec",
            "--skip-git-repo-check",
            "-s",
            "read-only",
            "resume",
            "--last",
            "-"
        ]
    );
    // The PATH of the agents: $HOME/.local/bin and the PATH of the service.
    let path = env
        .iter()
        .find(|change| change.key == "PATH")
        .expect("PATH change")
        .value
        .clone()
        .expect("PATH value");
    assert!(path.contains(".local/bin"), "{path}");
    let argv = start_argv("claude", Mode::Read, false, Os::Linux)
        .expect("argv")
        .argv;
    assert_eq!(argv[0], "claude");
    assert_eq!(args_of(&argv[1..]), vec!["-p", "--permission-mode", "plan"]);
}

#[test]
fn the_windows_path_has_no_windowsapps_and_has_npm() {
    let path = windows_path(
        "C:\\Windows\\system32;C:\\Users\\user\\AppData\\Local\\Microsoft\\WindowsApps",
        Some("C:\\Users\\user\\AppData\\Local"),
        Some("C:\\Users\\user\\AppData\\Roaming"),
    );
    assert_eq!(
        path,
        "C:\\Windows\\system32;C:\\Users\\user\\AppData\\Roaming\\npm"
    );
    // The alias is removed in every spelling.
    let path = windows_path(
        "C:\\Users\\user\\AppData\\Local\\Microsoft\\WindowsApps\\",
        Some("C:\\Users\\user\\AppData\\Local"),
        None,
    );
    assert_eq!(path, "");
    // The npm directory is added once.
    let path = windows_path(
        "C:\\Users\\user\\AppData\\Roaming\\npm",
        None,
        Some("C:\\Users\\user\\AppData\\Roaming"),
    );
    assert_eq!(path, "C:\\Users\\user\\AppData\\Roaming\\npm");
}

#[test]
fn the_windows_paths_are_normalized() {
    assert_eq!(windows_normpath("C:/Users//user/"), "C:\\Users\\user");
    assert_eq!(windows_normpath("C:\\Users\\.\\user"), "C:\\Users\\user");
    assert_eq!(windows_normpath(""), ".");
    assert_eq!(windows_normcase("C:\\Users\\USER"), "c:\\users\\user");
}

#[test]
fn the_shim_of_npm_is_started_through_cmd() {
    let exe = PathBuf::from("C:\\Users\\user\\AppData\\Roaming\\npm\\codex.cmd");
    assert!(is_shim(&exe));
    assert!(!is_shim(Path::new("C:\\codex.exe")));
    let args = vec!["exec".to_string(), "--skip-git-repo-check".to_string()];
    let command = windows_shim_command(&exe, &args).expect("command");
    assert_eq!(
        command,
        "\"\"C:\\Users\\user\\AppData\\Roaming\\npm\\codex.cmd\" exec --skip-git-repo-check\""
    );
    // A path with a quote or a percent is refused.
    assert!(windows_shim_command(Path::new("C:\\a\"b.cmd"), &args).is_err());
    assert!(windows_shim_command(Path::new("C:\\a%b.cmd"), &args).is_err());
}

#[test]
fn the_windows_quoting_is_the_python_one() {
    assert_eq!(
        list2cmdline(&["cmd.exe".to_string(), "/d".to_string(), "/s".to_string()]),
        "cmd.exe /d /s"
    );
    assert_eq!(
        list2cmdline(&["C:\\Program Files\\a b\\codex.cmd".to_string()]),
        "\"C:\\Program Files\\a b\\codex.cmd\""
    );
    assert_eq!(list2cmdline(&[]), "");
}

#[test]
fn the_windows_plan_finds_the_agent_and_the_shim() {
    let dir = std::env::temp_dir().join("idc-agents-path");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    let exe = dir.join("codex.cmd");
    fs::write(&exe, b"@echo off\r\n").expect("write");
    let path = dir.to_string_lossy().to_string();
    let plan =
        start_plan_with_search("codex", Mode::Edit, false, Os::Windows, None, &path).expect("plan");
    // cmd.exe with the raw command line.
    assert!(plan.argv[0].to_lowercase().ends_with("cmd.exe"));
    assert_eq!(&plan.argv[1..5], &["/d", "/v:off", "/s", "/c"]);
    let raw = plan.raw_command.clone().expect("raw command");
    assert!(raw.starts_with("\"\""));
    assert!(raw.contains("codex.cmd\""));
    assert!(raw.contains("--sandbox workspace-write"));
    assert!(raw.contains("approval_policy=never"));
    assert!(raw.contains("windows.sandbox=unelevated"));
    // The task text is not in the command line.
    assert!(!raw.contains("prompt"));
    // An agent that is not installed is an error.
    assert!(start_plan_with_search("claude", Mode::Read, false, Os::Windows, None, &path).is_err());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn an_unknown_agent_is_refused() {
    assert!(start_argv("gemini", Mode::Read, false, Os::Linux).is_err());
    assert!(start_argv("mcode", Mode::Edit, false, Os::Linux).is_err());
    assert!(start_argv("mcode", Mode::Read, false, Os::Windows).is_err());
}
