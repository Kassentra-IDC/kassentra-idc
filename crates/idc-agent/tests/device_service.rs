use std::process::Command;

#[test]
fn missing_identity_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_idc-agent"))
        .args(["service", "--state"])
        .arg(tmp.path().join("missing"))
        .output()
        .unwrap();
    // A folder that other users of Windows may change is refused before the file is looked for.
    if cfg!(windows) && out.stderr.starts_with(b"IDC_DEVICE_FATAL ACL") {
        assert_eq!(out.status.code(), Some(2));
        return;
    }
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stderr.starts_with(b"IDC_DEVICE_FAILED "));
}

#[cfg(target_os = "linux")]
mod lifecycle {
    use serde_json::{json, Value};
    use std::{
        fs,
        os::{fd::OwnedFd, unix::fs::PermissionsExt},
        process::Stdio,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };
    use tokio::{
        fs::File,
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        process::Command,
    };

    const ID: &str = "11111111-1111-4111-8111-111111111111";
    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    async fn request(socket: &mut BufReader<File>, route: &str) -> Value {
        let mut line = String::new();
        socket.read_line(&mut line).await.unwrap();
        assert_eq!(line, format!("POST /device-agent/{route} HTTP/1.1\r\n"));
        let mut length = None;
        loop {
            line.clear();
            assert!(socket.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some(n) = line.strip_prefix("Content-Length: ") {
                length = Some(n.trim().parse::<usize>().unwrap())
            }
        }
        let mut body = vec![0; length.unwrap()];
        socket.read_exact(&mut body).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert!(v["device_id"] == ID && v["token"] == "0".repeat(64));
        v
    }
    async fn reply(socket: &mut BufReader<File>, status: &str, body: Value) {
        let data = body.to_string();
        let msg=format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{data}",data.len());
        socket.write_all(msg.as_bytes()).await.unwrap();
        socket.flush().await.unwrap();
    }

    #[tokio::test]
    async fn owner_grant_job_extension_and_revoke() {
        tokio::time::timeout(Duration::from_secs(20), scenario())
            .await
            .unwrap();
    }

    async fn scenario() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        fs::set_permissions(home, fs::Permissions::from_mode(0o700)).unwrap();
        let state = home.join("identity.json");
        fs::write(
            &state,
            json!({"device_id":ID,"credential":"0".repeat(64),"code":"0".repeat(32)}).to_string(),
        )
        .unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
        let exe = env!("CARGO_BIN_EXE_idc-agent");
        let agent = home.join("agent");
        fs::write(
            &agent,
            format!(
                "#!/bin/sh\necho $$ >> \"$HOME/pids\"\nexec '{}' \"$@\"\n",
                exe.replace('\'', "'\"'\"'")
            ),
        )
        .unwrap();
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o700)).unwrap();
        let (server, client) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut http = BufReader::new(File::from_std(fs::File::from(OwnedFd::from(server))));
        let mut child = Command::new(exe)
            .env("HOME", home)
            .args(["service", "--state"])
            .arg(&state)
            .arg("--agent")
            .arg(agent)
            .args(["--server", "https://socketpair.invalid", "--workspace"])
            .arg(home.join("workspace"))
            .stdin(Stdio::from(OwnedFd::from(client)))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        assert_eq!(request(&mut http, "owner-key").await["pinned"], json!([]));
        reply(&mut http, "404 Not Found", json!({})).await;
        request(&mut http, "grant").await;
        reply(&mut http, "200 OK", json!({"grant_until":null})).await;
        assert_eq!(
            lines.next_line().await.unwrap().unwrap(),
            "WAIT_OWNER_GRANT"
        );
        request(&mut http, "grant").await;
        let epoch = now();
        let end = epoch + 3000;
        reply(
            &mut http,
            "200 OK",
            json!({"shift_id":epoch,"grant_until":end}),
        )
        .await;
        assert_eq!(
            lines.next_line().await.unwrap().unwrap(),
            format!("SHIFT_ACTIVE {end}")
        );
        assert_eq!(request(&mut http, "poll").await["grant_until"], epoch);
        let hash = idc_device::terminal::command_hash("echo hi").unwrap();
        reply(&mut http,"200 OK",json!({"job":{"id":ID,"lease":ID,"op":"idc_run","args":{"command":"echo hi"},"expires":epoch+30000},"command_hash":hash})).await;
        assert_eq!(request(&mut http, "result").await["start"], true);
        reply(&mut http, "200 OK", json!({"execute":true})).await;
        let result = request(&mut http, "result").await;
        assert_eq!(result["outcome"]["exit_code"], 0);
        assert_eq!(result["outcome"]["output"].as_str().unwrap().trim(), "hi");
        reply(&mut http, "200 OK", json!({"accepted":true})).await;
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "TASK accepted");
        request(&mut http, "poll").await;
        tokio::time::sleep(Duration::from_millis((end - 500).saturating_sub(now()))).await;
        reply(&mut http, "200 OK", json!({"job":null})).await;
        request(&mut http, "grant").await;
        reply(
            &mut http,
            "200 OK",
            json!({"shift_id":epoch,"grant_until":epoch+60000}),
        )
        .await;
        assert_eq!(request(&mut http, "poll").await["grant_until"], epoch);
        assert_eq!(
            fs::read_to_string(home.join("pids"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        reply(&mut http, "403 Forbidden", json!({})).await;
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "SHIFT_CLOSED");
        request(&mut http, "grant").await;
        reply(&mut http, "401 Unauthorized", json!({})).await;
        let out = child.wait_with_output().await.unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stderr.starts_with(b"IDC_DEVICE_FATAL HTTP 401"));
    }
}

#[test]
fn pairing_cli_and_private_token_storage() {
    use std::{io::Write, process::Stdio};
    let tmp = tempfile::tempdir().unwrap();
    let exe = env!("CARGO_BIN_EXE_idc-agent");
    let state = tmp.path().join("identity.json");
    let prepare = || {
        Command::new(exe)
            .args(["pair", "prepare"])
            .arg(&state)
            .output()
            .unwrap()
    };
    let prepared = prepare();
    assert!(prepared.status.success() && prepared.stdout.starts_with(b"DEVICE_ID "));
    assert_eq!(prepare().status.code(), Some(1));
    let show = Command::new(exe)
        .args(["pair", "show-code"])
        .arg(&state)
        .output()
        .unwrap();
    let identity = idc_device::pairing::load(&state).unwrap();
    assert!(
        show.status.success()
            && show.stdout == idc_device::pairing::show_code(&identity).as_bytes()
    );
    assert!(show.stderr.is_empty());
    let request = Command::new(exe)
        .env("HOME", tmp.path())
        .env("LOCALAPPDATA", tmp.path())
        .args(["pair", "request"])
        .arg(&state)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(request.status.code(), Some(1));
    assert!(
        request.stdout == b"SERVICE_INPUT_READY\n"
            && request.stderr.starts_with(b"PAIRING_FAILED ")
    );
    let token = tmp.path().join("private/token");
    let store = |n| {
        let mut child = Command::new(exe)
            .args(["service", "--store-token", "--token-file"])
            .arg(&token)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&vec![b'x'; n])
            .unwrap();
        child.wait_with_output().unwrap()
    };
    for size in [24, 32] {
        let out = store(size);
        assert!(out.status.success() && out.stdout == b"TOKEN_STORED\n" && out.stderr.is_empty());
        assert!(idc_device::platform::is_private(
            &token.symlink_metadata().unwrap(),
            false
        ));
    }
    assert_eq!(store(19).status.code(), Some(1));
    assert_eq!(token.metadata().unwrap().len(), 33);
}
