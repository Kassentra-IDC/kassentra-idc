use std::time::Duration;

use idc_agent::ctx::{Limits, ToolCtx};
use idc_agent::proc::SessionStore;
use idc_agent::tools::default_registry;
use idc_core::pathguard::Guard;
use serde_json::json;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

fn ctx(root: &std::path::Path) -> ToolCtx {
    ToolCtx {
        guard: Arc::new(Guard::open(&[root.to_path_buf()], false).unwrap()),
        sessions: Arc::new(SessionStore::with_spool_dir(
            64,
            32 * 1024 * 1024,
            std::env::temp_dir().join("idc-test-spool"),
        )),
        limits: Limits::default(),
        device_id: "dev".into(),
        client_id: "cli".into(),
        profile: "restricted".into(),
    }
}

async fn call(
    name: &str,
    args: serde_json::Value,
    c: &ToolCtx,
) -> Result<serde_json::Value, String> {
    let reg = default_registry();
    let tool = reg.get(name).ok_or_else(|| "unknown tool".to_string())?;
    tool.call(&args, c, CancellationToken::new())
        .await
        .map_err(|e| e.to_string())
}

#[cfg(unix)]
#[tokio::test]
async fn kills_descendant_in_the_process_group() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    // PID фонового потомка нужен для проверки после остановки группы.
    let out = call(
        "idc_run",
        json!({"command": "sh -c 'sleep 30 & echo $! > pid.txt; sleep 30'", "cwd": dir.path().to_str().unwrap(), "timeout_ms": 1000}),
        &c,
    )
    .await
    .unwrap();
    let sid = out["session_id"].as_str().unwrap().to_string();
    let _ = call("idc_kill", json!({"session_id": sid}), &c).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let pid: i32 = std::fs::read_to_string(dir.path().join("pid.txt"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // kill(pid, 0) отвечает успехом и для зомби, поэтому на Linux смотрим состояние в /proc.
    let exists = unsafe { libc::kill(pid, 0) } == 0;
    #[cfg(target_os = "linux")]
    let state = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| {
            s.rfind(')').map(|i| {
                s[i + 1..]
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
        });
    #[cfg(not(target_os = "linux"))]
    let state: Option<String> = None;
    let running = exists && !matches!(state.as_deref(), Some("Z") | Some("X"));
    assert!(!running, "внучатый процесс остался жив: state={state:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn output_larger_than_buffer_is_readable_from_spool() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let out = call(
        "idc_run",
        json!({"command": "head -c 3000000 /dev/zero | tr '\\0' 'x'", "cwd": dir.path().to_str().unwrap(), "timeout_ms": 60000}),
        &c,
    )
    .await
    .unwrap();
    let sid = out["session_id"].as_str().unwrap().to_string();
    let first = call(
        "idc_process_output",
        json!({"session_id": sid, "offset": 0, "max_bytes": 1024}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(first["dropped_from"], serde_json::Value::Null);
    let last = call(
        "idc_process_output",
        json!({"session_id": sid, "offset": 2999000, "max_bytes": 1000}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(last["data"].as_str().unwrap().len(), 1000);
    assert_eq!(last["exit_code"], 0);
}

#[cfg(unix)] // shell tools of Unix
#[tokio::test]
async fn exit_output_is_complete() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let out = call(
        "idc_run",
        json!({"command": "printf 'a%.0s' $(seq 1 200000)", "cwd": dir.path().to_str().unwrap(), "timeout_ms": 60000}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(out["exit_code"], 0);
    let sid = out["session_id"].as_str().unwrap().to_string();
    let tail = call(
        "idc_process_output",
        json!({"session_id": sid, "offset": 199000, "max_bytes": 1000}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(tail["data"].as_str().unwrap().len(), 1000);
}

#[tokio::test]
async fn sessions_are_scoped_to_owner() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = ctx(dir.path());
    let out = call(
        "idc_run",
        json!({"command": "sleep 5", "background": true}),
        &c,
    )
    .await
    .unwrap();
    let sid = out["session_id"].as_str().unwrap().to_string();
    c.client_id = "other".into();
    let err = call("idc_process_output", json!({"session_id": sid}), &c)
        .await
        .unwrap_err();
    assert!(err.starts_with("not_found:"), "{err}");
    let _ = call("idc_kill", json!({"session_id": sid}), &c).await;
}

#[tokio::test]
async fn list_sessions_does_not_leak_full_command() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let out = call(
        "idc_run",
        json!({"command": "curl -H 'Authorization: Bearer supersecret' https://example.com", "background": true}),
        &c,
    )
    .await
    .unwrap();
    let sid = out["session_id"].as_str().unwrap().to_string();
    let list = call("idc_list_sessions", json!({}), &c).await.unwrap();
    let text = list.to_string();
    assert!(!text.contains("supersecret"), "{text}");
    let _ = call("idc_kill", json!({"session_id": sid}), &c).await;
}

#[tokio::test]
async fn finished_sessions_expire() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let out = call("idc_run", json!({"command": "true"}), &c)
        .await
        .unwrap();
    let sid = out["session_id"].as_str().unwrap().to_string();
    c.sessions.evict_expired(Duration::from_millis(0));
    let err = call("idc_process_output", json!({"session_id": sid}), &c)
        .await
        .unwrap_err();
    assert!(err.starts_with("not_found:"), "{err}");
}

#[cfg(unix)]
#[tokio::test]
async fn process_input_reaches_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let out = call("idc_run", json!({"command": "cat", "background": true}), &c)
        .await
        .unwrap();
    let sid = out["session_id"].as_str().unwrap().to_string();
    call(
        "idc_process_input",
        json!({"session_id": sid, "data": "hello", "add_newline": true}),
        &c,
    )
    .await
    .unwrap();
    let mut got = String::new();
    for _ in 0..40 {
        let o = call(
            "idc_process_output",
            json!({"session_id": sid, "offset": 0, "max_bytes": 1024}),
            &c,
        )
        .await
        .unwrap();
        got = o["data"].as_str().unwrap().to_string();
        if got.contains("hello") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(got.contains("hello"), "{got}");
    let _ = call("idc_kill", json!({"session_id": sid}), &c).await;
}

#[cfg(unix)]
#[tokio::test]
async fn cancellation_stops_the_process() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let reg = default_registry();
    let tool = reg.get("idc_run").unwrap();
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        token.cancel();
    });
    let err = tool
        .call(
            &json!({"command": "sleep 30", "timeout_ms": 60000}),
            &c,
            cancel,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().starts_with("cancelled:"), "{err}");
    let list = call("idc_list_sessions", json!({}), &c).await.unwrap();
    let sessions = list["sessions"].as_array().unwrap();
    for s in sessions {
        assert_eq!(s["running"], false, "отменённая сессия осталась живой: {s}");
    }
}

#[tokio::test]
async fn cwd_outside_roots_is_denied() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let outside = if cfg!(windows) { r"C:\Windows" } else { "/etc" };
    let err = call("idc_run", json!({"command": "echo x", "cwd": outside}), &c)
        .await
        .unwrap_err();
    assert!(err.starts_with("path_denied:"), "{err}");
}

#[tokio::test]
async fn unknown_argument_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let err = call("idc_run", json!({"command": "true", "bogus": 1}), &c)
        .await
        .unwrap_err();
    assert!(err.starts_with("invalid_args:"), "{err}");
}

#[tokio::test]
async fn empty_command_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let err = call("idc_run", json!({"command": "   "}), &c)
        .await
        .unwrap_err();
    assert!(err.starts_with("invalid_args:"), "{err}");
}

#[tokio::test]
async fn stderr_is_separate_stream() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let out = call("idc_run", json!({"command": if cfg!(windows) { "echo out& echo err 1>&2" } else { "echo out; echo err 1>&2" }}), &c)
        .await
        .unwrap();
    let sid = out["session_id"].as_str().unwrap().to_string();
    let o = call(
        "idc_process_output",
        json!({"session_id": sid, "stream": "stdout"}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(o["data"].as_str().unwrap().trim(), "out");
    let e = call(
        "idc_process_output",
        json!({"session_id": sid, "stream": "stderr"}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(e["data"].as_str().unwrap().trim(), "err");
}

/// Ограничение (замечание 2): процесс, ушедший в собственную сессию (`setsid`),
/// не входит в группу и не останавливается ни `idc_kill`, ни аварийной остановкой.
/// Тест фиксирует это поведение, чтобы оно не выдавалось за гарантию.
#[cfg(unix)]
#[tokio::test]
async fn descendant_leaving_the_group_is_not_killed() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let out = call(
        "idc_run",
        json!({
            "command": "setsid sh -c 'echo $$ > escaped.pid; exec sleep 10' </dev/null >/dev/null 2>&1 & exec sleep 10",
            "cwd": dir.path().to_str().unwrap(),
            "timeout_ms": 60000,
            "background": true
        }),
        &c,
    )
    .await
    .unwrap();
    let sid = out["session_id"].as_str().unwrap().to_string();

    let mut pid = None;
    for _ in 0..50 {
        if let Ok(text) = std::fs::read_to_string(dir.path().join("escaped.pid")) {
            if let Ok(p) = text.trim().parse::<i32>() {
                pid = Some(p);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let pid = pid.expect("потомок не записал свой pid");

    let result = call("idc_kill", json!({"session_id": sid}), &c).await;
    let alive = unsafe { libc::kill(pid, 0) } == 0;
    // Убираем процесс, вышедший из группы тестовой сессии.
    if alive {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    assert_eq!(result.unwrap()["stopped"], true);
    assert!(alive, "процесс вне группы не должен останавливаться killpg");
}

/// Квота одновременно выполняющихся сессий: третий запуск отклоняется.
#[tokio::test]
async fn running_session_quota_is_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = ctx(dir.path());
    c.sessions = Arc::new(idc_agent::proc::SessionStore::with_quotas(
        64,
        32 * 1024 * 1024,
        dir.path().join("spool"),
        2,
        1024 * 1024,
    ));
    let a = call(
        "idc_run",
        json!({"command": "sleep 5", "background": true}),
        &c,
    )
    .await
    .unwrap();
    let b = call(
        "idc_run",
        json!({"command": "sleep 5", "background": true}),
        &c,
    )
    .await
    .unwrap();
    let err = call(
        "idc_run",
        json!({"command": "sleep 5", "background": true}),
        &c,
    )
    .await
    .unwrap_err();
    assert!(err.starts_with("too_large:"), "{err}");
    let _ = call("idc_kill", json!({"session_id": a["session_id"]}), &c).await;
    let _ = call("idc_kill", json!({"session_id": b["session_id"]}), &c).await;
}

/// Суммарная квота spool: вывод сверх квоты отбрасывается, после удаления
/// сессии занятый объём возвращается.
#[cfg(unix)] // shell tools of Unix
#[tokio::test]
async fn total_spool_quota_is_enforced_and_released() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = ctx(dir.path());
    c.sessions = Arc::new(idc_agent::proc::SessionStore::with_quotas(
        64,
        32 * 1024 * 1024,
        dir.path().join("spool"),
        4,
        64 * 1024,
    ));
    let out = call(
        "idc_run",
        json!({"command": "head -c 300000 /dev/zero | tr '\\0' 'x'", "timeout_ms": 60000}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(out["exit_code"], 0);

    let quota = c.sessions.spool_quota();
    assert!(
        quota.used() <= quota.max(),
        "квота превышена: {}",
        quota.used()
    );
    assert!(quota.used() > 0, "spool не использовался");

    c.sessions.evict_expired(Duration::from_millis(0));
    assert_eq!(
        quota.used(),
        0,
        "квота не освободилась после удаления сессии"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn full_running_quota_never_starts_rejected_command() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = ctx(dir.path());
    c.sessions = Arc::new(SessionStore::with_quotas(
        8,
        32 * 1024 * 1024,
        dir.path().join("spool"),
        1,
        1024 * 1024,
    ));
    let cwd = dir.path().to_str().unwrap();
    call(
        "idc_run",
        json!({"command": "sleep 5", "cwd": cwd, "background": true}),
        &c,
    )
    .await
    .unwrap();
    let rejected = call(
        "idc_run",
        json!({"command": "printf started > marker", "cwd": cwd, "background": true}),
        &c,
    )
    .await;
    c.sessions.kill_all();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(rejected.unwrap_err().starts_with("too_large:"));
    assert!(!dir.path().join("marker").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn cancelled_run_never_starts_command() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let registry = default_registry();
    let tool = registry.get("idc_run").unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();
    let result = tool
        .call(
            &json!({"command": "printf started > marker", "cwd": dir.path(), "background": true}),
            &c,
            cancel,
        )
        .await;
    c.sessions.kill_all();
    assert!(result.unwrap_err().to_string().starts_with("cancelled:"));
    assert!(!dir.path().join("marker").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn spawn_failure_releases_the_only_slot() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = ctx(dir.path());
    c.sessions = Arc::new(SessionStore::with_quotas(
        1,
        32 * 1024 * 1024,
        dir.path().join("spool"),
        1,
        1024 * 1024,
    ));
    let failed = call(
        "idc_run",
        json!({"command": "exit 0", "shell": dir.path().join("missing-shell")}),
        &c,
    )
    .await;
    assert!(failed.unwrap_err().starts_with("io:"));
    assert!(c.sessions.is_empty());
    assert!(!dir.path().join("spool").exists());

    let result = call("idc_run", json!({"command": "exit 0"}), &c)
        .await
        .unwrap();
    assert_eq!(result["exit_code"], 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn stop_reaches_background_group_after_shell_exits() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let out = call(
        "idc_run",
        json!({
            "command": "sleep 5 >/dev/null 2>&1 & echo $! > bg.pid; exit 7",
            "cwd": dir.path(),
            "timeout_ms": 300
        }),
        &c,
    )
    .await
    .unwrap();
    let pid: i32 = std::fs::read_to_string(dir.path().join("bg.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let running = || {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                stat.rsplit_once(')')
                    .map(|(_, rest)| !matches!(rest.split_whitespace().next(), Some("Z" | "X")))
            })
            .unwrap_or(false)
    };
    let was_running = running();
    c.sessions.kill_all();
    let still_running = running();
    if still_running {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    assert!(was_running, "fixture did not survive its shell");
    assert!(
        !still_running,
        "stop left a live process in the original group"
    );
    assert_eq!(out["running"], true);
    let result = call("idc_kill", json!({"session_id": out["session_id"]}), &c)
        .await
        .unwrap();
    assert_eq!(result["exit_code"], 7);
}

#[cfg(unix)]
#[tokio::test]
async fn background_exit_observed_by_output_poll() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let started = call(
        "idc_run",
        json!({"command": "printf finished; exit 7", "background": true}),
        &c,
    )
    .await
    .unwrap();
    let sid = started["session_id"].as_str().unwrap();
    for _ in 0..30 {
        let out = call("idc_process_output", json!({"session_id": sid}), &c)
            .await
            .unwrap();
        if out["running"] == false {
            assert_eq!(out["exit_code"], 7);
            assert_eq!(out["data"], "finished");
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("background session never reported its exit via output");
}

#[cfg(unix)]
#[tokio::test]
async fn background_exit_observed_by_list_poll() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let started = call(
        "idc_run",
        json!({"command": "exit 9", "background": true}),
        &c,
    )
    .await
    .unwrap();
    let sid = started["session_id"].as_str().unwrap();
    for _ in 0..30 {
        let out = call("idc_list_sessions", json!({}), &c).await.unwrap();
        let row = out["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["session_id"] == sid)
            .unwrap();
        if row["running"] == false {
            assert_eq!(row["exit_code"], 9);
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("background session never reported its exit via list");
}

/// A command limited to folders changes files only there; the skip is for machines without Landlock.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_confined_command_writes_only_in_its_folders() {
    let help = std::process::Command::new("/usr/bin/setpriv")
        .arg("--help")
        .output();
    let known =
        help.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("--landlock-access"));
    let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    if !known || !lsm.contains("landlock") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (ws, state) = (dir.path().join("ws"), dir.path().join("state"));
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("STOP"), "1").unwrap();
    let mut c = ctx(&ws);
    c.limits.shell_write_dirs = vec![ws.clone(), "/dev".into()];
    let command = format!(
        "echo in > a; echo x > '{0}/new'; rm -f '{0}/STOP'; echo 2 > '{0}/STOP'; ln '{0}/STOP' b; cat '{0}/STOP'",
        state.display()
    );
    let out = call(
        "idc_run",
        json!({"command": command, "cwd": ws.to_str().unwrap()}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(
        out["stdout"]
            .as_str()
            .or(out["output"].as_str())
            .unwrap()
            .trim(),
        "1"
    );
    assert_eq!(std::fs::read_to_string(ws.join("a")).unwrap(), "in\n");
    assert_eq!(std::fs::read_to_string(state.join("STOP")).unwrap(), "1");
    assert!(!state.join("new").exists() && !ws.join("b").exists());
}
