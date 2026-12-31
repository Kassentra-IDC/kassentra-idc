//! Интеграционные тесты MCP-сервера: агент запускается как дочерний процесс
//! (`idc-agent mcp`) и подключается клиентом rmcp.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use rmcp::model::{
    CallToolRequest, CallToolRequestParams, CallToolResult, ClientRequest, ServerResult,
};
use rmcp::service::PeerRequestOptions;
use rmcp::transport::TokioChildProcess;
use rmcp::{ClientHandler, ServiceExt};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

#[derive(Default, Clone)]
struct TestClient;

impl ClientHandler for TestClient {}

/// A command that runs for half a minute.
const SLEEP: &str = if cfg!(windows) {
    "ping -n 31 127.0.0.1 >nul"
} else {
    "sleep 30"
};

fn exe() -> &'static str {
    env!("CARGO_BIN_EXE_idc-agent")
}

/// Конфигурация только для чтения (ограниченный профиль).
fn readonly_config(root: &Path) -> PathBuf {
    let text = format!(
        r#"profile = "restricted"
roots = ['{root}']
policy_default = "deny"

[policy.tools]
idc_list_dir = "allow"
idc_read_file = "allow"
idc_file_info = "allow"
idc_list_sessions = "allow"
"#,
        root = root.display()
    );
    let path = root.join("config.toml");
    std::fs::write(&path, text).unwrap();
    path
}

/// Конфигурация с shell (доверенный профиль) для проверки отмены и остановки.
fn shell_config(root: &Path) -> PathBuf {
    let text = format!(
        r#"profile = "trusted"
roots = ['{root}']
policy_default = "deny"
shell_enabled = true

[policy.tools]
idc_list_dir = "allow"
idc_read_file = "allow"
idc_run = "allow"
idc_kill = "allow"
idc_list_sessions = "allow"
"#,
        root = root.display()
    );
    let path = root.join("config.toml");
    std::fs::write(&path, text).unwrap();
    path
}

fn server_cmd(config: &Path, data: &Path) -> Command {
    let mut cmd = Command::new(exe());
    cmd.arg("mcp")
        .arg("--config")
        .arg(config)
        .env("IDC_DATA_DIR", data)
        .env("IDC_STATE_DIR", data.join("state"));
    cmd
}

fn text_of(result: &CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Процесс жив, если существует и не находится в состоянии зомби.
#[cfg(unix)]
fn alive(pid: i32) -> bool {
    if unsafe { libc::kill(pid, 0) } != 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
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
        !matches!(state.as_deref(), Some("Z") | Some("X"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

#[tokio::test]
async fn lists_tools_and_calls_read_only_tools() {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("hello.txt"), "hi").unwrap();
    let config = readonly_config(root.path());

    let transport = TokioChildProcess::new(server_cmd(&config, data.path())).expect("spawn");
    let client = TestClient.serve(transport).await.expect("connect");

    let tools = client
        .list_tools(Default::default())
        .await
        .expect("tools/list");
    let names: Vec<String> = tools.tools.iter().map(|t| t.name.to_string()).collect();
    for expected in [
        "idc_read_file",
        "idc_run",
        "idc_list_dir",
        "idc_system_info",
    ] {
        assert!(
            names.iter().any(|n| n == expected),
            "нет {expected}: {names:?}"
        );
    }

    let listed = client
        .call_tool(
            CallToolRequestParams::new("idc_list_dir")
                .with_arguments(rmcp::object!({ "path": root.path().to_str().unwrap() })),
        )
        .await
        .expect("tools/call");
    assert!(!listed.is_error.unwrap_or(false), "{}", text_of(&listed));
    assert!(
        text_of(&listed).contains("hello.txt"),
        "{}",
        text_of(&listed)
    );

    // Неизвестный инструмент.
    let unknown = client
        .call_tool(CallToolRequestParams::new("idc_nope"))
        .await
        .expect("tools/call");
    assert!(unknown.is_error.unwrap_or(false));
    assert!(
        text_of(&unknown).starts_with("invalid_args:"),
        "{}",
        text_of(&unknown)
    );

    // Запись запрещена политикой ограниченного профиля.
    let denied = client
        .call_tool(
            CallToolRequestParams::new("idc_write_file").with_arguments(rmcp::object!({
                "path": root.path().join("x.txt").to_str().unwrap(),
                "content": "x"
            })),
        )
        .await
        .expect("tools/call");
    assert!(
        text_of(&denied).starts_with("policy_denied:"),
        "{}",
        text_of(&denied)
    );
    assert!(!root.path().join("x.txt").exists());

    client.cancel().await.expect("shutdown");
}

#[tokio::test]
async fn cancellation_stops_a_long_call() {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let config = shell_config(root.path());

    let transport = TokioChildProcess::new(server_cmd(&config, data.path())).expect("spawn");
    let client = TestClient.serve(transport).await.expect("connect");

    let params = CallToolRequestParams::new("idc_run")
        .with_arguments(rmcp::object!({ "command": SLEEP, "timeout_ms": 60000 }));
    let handle = client
        .peer()
        .send_cancellable_request(
            ClientRequest::CallToolRequest(CallToolRequest::new(params)),
            PeerRequestOptions::with_timeout(Duration::from_secs(2)),
        )
        .await
        .expect("send tools/call");
    assert!(
        handle.await_response().await.is_err(),
        "ожидалась отмена по таймауту"
    );

    // Сервер остаётся работоспособным, а сессия остановлена. Отмена доходит до
    // сервера асинхронно, поэтому состояние опрашивается несколько секунд.
    let mut text = String::new();
    let mut stopped = false;
    for _ in 0..50 {
        let sessions = client
            .call_tool(CallToolRequestParams::new("idc_list_sessions"))
            .await
            .expect("tools/call");
        text = text_of(&sessions);
        if !text.contains("\"running\":true") {
            stopped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(stopped, "сессия осталась живой после отмены: {text}");

    client.cancel().await.expect("shutdown");
}
/// Межпроцессная аварийная остановка: `idc-agent stop` отменяет выполняемый запрос.
#[tokio::test]
async fn stop_command_cancels_inflight_request() {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let config = shell_config(root.path());

    let transport = TokioChildProcess::new(server_cmd(&config, data.path())).expect("spawn");
    let client = TestClient.serve(transport).await.expect("connect");

    let params = CallToolRequestParams::new("idc_run")
        .with_arguments(rmcp::object!({ "command": SLEEP, "timeout_ms": 60000 }));
    let handle = client
        .peer()
        .send_cancellable_request(
            ClientRequest::CallToolRequest(CallToolRequest::new(params)),
            PeerRequestOptions::with_timeout(Duration::from_secs(30)),
        )
        .await
        .expect("send tools/call");
    tokio::time::sleep(Duration::from_millis(700)).await;

    let status = Command::new(exe())
        .arg("stop")
        .arg("--config")
        .arg(&config)
        .env("IDC_DATA_DIR", data.path())
        .env("IDC_STATE_DIR", data.path().join("state"))
        .status()
        .await
        .expect("idc-agent stop");
    assert!(status.success());

    let response = handle.await_response().await.expect("ответ на вызов");
    let ServerResult::CallToolResult(result) = response else {
        panic!("неожиданный ответ: {response:?}");
    };
    let text = text_of(&result);
    assert!(
        text.starts_with("cancelled:") || text.starts_with("stopped:"),
        "ожидались cancelled или stopped, получено: {text}"
    );

    // Пока флаг выставлен, новые вызовы отклоняются.
    let blocked = client
        .call_tool(
            CallToolRequestParams::new("idc_list_dir")
                .with_arguments(rmcp::object!({ "path": root.path().to_str().unwrap() })),
        )
        .await
        .expect("tools/call");
    assert!(
        text_of(&blocked).starts_with("stopped:"),
        "{}",
        text_of(&blocked)
    );

    // Снятие флага возвращает работу.
    let status = Command::new(exe())
        .arg("resume")
        .arg("--config")
        .arg(&config)
        .env("IDC_DATA_DIR", data.path())
        .env("IDC_STATE_DIR", data.path().join("state"))
        .status()
        .await
        .expect("idc-agent resume");
    assert!(status.success());
    let ok = client
        .call_tool(
            CallToolRequestParams::new("idc_list_dir")
                .with_arguments(rmcp::object!({ "path": root.path().to_str().unwrap() })),
        )
        .await
        .expect("tools/call");
    assert!(!ok.is_error.unwrap_or(false), "{}", text_of(&ok));

    client.cancel().await.expect("shutdown");
}

/// В stdout — только сообщения протокола, даже при подробном журналировании.
#[tokio::test]
async fn stdout_carries_only_protocol_messages() {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let config = readonly_config(root.path());

    let mut child = server_cmd(&config, data.path())
        .env("RUST_LOG", "debug")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let init = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "raw-test", "version": "0.1.0" }
        }
    });
    stdin
        .write_all(format!("{init}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();

    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(10), stdout.read_line(&mut line))
        .await
        .expect("таймаут чтения")
        .expect("чтение строки");
    let value: serde_json::Value =
        serde_json::from_str(&line).expect("stdout должен содержать только JSON-RPC");
    assert_eq!(value["id"], 1);
    assert_eq!(value["result"]["protocolVersion"], "2025-11-25");

    let initialized =
        serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    stdin
        .write_all(format!("{initialized}\n").as_bytes())
        .await
        .unwrap();
    let list =
        serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} });
    stdin
        .write_all(format!("{list}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();

    let mut line2 = String::new();
    tokio::time::timeout(Duration::from_secs(10), stdout.read_line(&mut line2))
        .await
        .expect("таймаут чтения")
        .expect("чтение строки");
    let value2: serde_json::Value = serde_json::from_str(&line2).expect("вторая строка — JSON-RPC");
    assert_eq!(value2["id"], 2);
    assert!(value2["result"]["tools"].as_array().unwrap().len() >= 10);

    let _ = child.kill().await;
}

/// Обрыв соединения: фоновые процессы агента останавливаются.
#[cfg(unix)]
#[tokio::test]
async fn closing_the_connection_stops_background_sessions() {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let config = shell_config(root.path());

    let transport = TokioChildProcess::new(server_cmd(&config, data.path())).expect("spawn");
    let client = TestClient.serve(transport).await.expect("connect");

    let started = client
        .call_tool(
            CallToolRequestParams::new("idc_run").with_arguments(rmcp::object!({
                "command": "echo $$ > pid.txt; sleep 30",
                "cwd": root.path().to_str().unwrap(),
                "background": true
            })),
        )
        .await
        .expect("tools/call");
    assert!(!started.is_error.unwrap_or(false), "{}", text_of(&started));

    let pid_path = root.path().join("pid.txt");
    let mut pid = None;
    for _ in 0..50 {
        if let Ok(text) = std::fs::read_to_string(&pid_path) {
            if let Ok(p) = text.trim().parse::<i32>() {
                pid = Some(p);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let pid = pid.expect("фоновый процесс не записал pid");
    assert!(alive(pid), "фоновый процесс должен быть запущен");

    client.cancel().await.expect("shutdown");

    let mut stopped = false;
    for _ in 0..80 {
        if !alive(pid) {
            stopped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        stopped,
        "фоновый процесс остался жив после закрытия соединения"
    );
}

#[cfg(unix)]
async fn stop_resume_background_session(corrupt_state: bool) {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let config = shell_config(root.path());
    let transport = TokioChildProcess::new(server_cmd(&config, data.path())).unwrap();
    let agent_pid = transport.id().unwrap() as i32;
    let client = TestClient.serve(transport).await.unwrap();

    let started = client
        .call_tool(
            CallToolRequestParams::new("idc_run").with_arguments(rmcp::object!({
                "command": "echo $$ > pid.txt; exec sleep 30",
                "cwd": root.path().to_str().unwrap(),
                "background": true
            })),
        )
        .await
        .unwrap();
    assert!(!started.is_error.unwrap_or(false), "{}", text_of(&started));

    let pid = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(text) = std::fs::read_to_string(root.path().join("pid.txt")) {
                if let Ok(pid) = text.trim().parse::<i32>() {
                    break pid;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("fixture не записал pid");
    assert!(alive(pid));

    // Оба вызова CLI завершаются, пока агент не может опросить STOP.
    struct ContinueOnDrop(i32);
    impl Drop for ContinueOnDrop {
        fn drop(&mut self) {
            unsafe { libc::kill(self.0, libc::SIGCONT) };
        }
    }
    use std::os::fd::AsRawFd;
    let state = data.path().join("state");
    let lock = std::fs::File::open(state.join("STOP.lock")).unwrap();
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    assert_eq!(unsafe { libc::kill(agent_pid, libc::SIGSTOP) }, 0);
    let paused = ContinueOnDrop(agent_pid);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(agent_pid, &mut status, libc::WUNTRACED) },
        agent_pid
    );
    assert!(libc::WIFSTOPPED(status));
    drop(lock);
    for command in ["stop", "resume"] {
        let status = Command::new(exe())
            .arg(command)
            .arg("--config")
            .arg(&config)
            .arg("--state-dir")
            .arg(&state)
            .status()
            .await
            .unwrap();
        assert!(status.success());
    }
    assert!(alive(pid));
    assert!(!state.join("STOP").exists());
    if corrupt_state {
        std::fs::write(state.join("STOP_GEN"), "broken").unwrap();
    }
    drop(paused);

    let stopped = tokio::time::timeout(Duration::from_secs(5), async {
        while alive(pid) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let result = client
                .call_tool(
                    CallToolRequestParams::new("idc_list_dir")
                        .with_arguments(rmcp::object!({ "path": root.path().to_str().unwrap() })),
                )
                .await
                .unwrap();
            // A call that is under way when STOP arrives is cancelled, the next one goes through.
            let text = text_of(&result);
            if corrupt_state && text.starts_with("stopped:")
                || !corrupt_state
                    && !["stopped:", "cancelled:"]
                        .iter()
                        .any(|s| text.starts_with(s))
            {
                break result;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("агент не возобновил приём вызовов после доставки STOP");
    client.cancel().await.unwrap();
    assert!(stopped.is_ok(), "fixture остался активен после stop/resume");
    if corrupt_state {
        assert!(text_of(&result).starts_with("stopped:"));
    } else {
        assert!(!result.is_error.unwrap_or(false), "{}", text_of(&result));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn fast_stop_resume_reaches_a_live_mcp_session() {
    stop_resume_background_session(false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn corrupt_stop_state_stops_a_live_mcp_session() {
    stop_resume_background_session(true).await;
}
