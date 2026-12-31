use idc_device::{
    shift::server_origins,
    terminal::{bounded, command_hash, session_args},
    transport::HttpsQueue,
};
use serde_json::json;
#[test]
fn origins() {
    assert_eq!(
        server_origins("https://a.example https://a.example https://b.example:443")
            .unwrap()
            .len(),
        2
    );
    for bad in [
        "",
        "http://a",
        "https://a/x",
        "https://a#b",
        "https://a https://b https://c https://d https://e",
    ] {
        assert!(server_origins(bad).is_err());
    }
    for bad in ["http://a", "https://user@a", "https://a/b", "https://a?x"] {
        assert!(HttpsQueue::new(bad, "", "", None).is_err());
    }
}
#[test]
fn validation() {
    assert_eq!(
        command_hash("abc").unwrap(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    for bad in [" ", "a\u{202e}", "a\r"] {
        assert!(command_hash(bad).is_err());
    }
    for (op, a) in [
        ("idc_run", json!({"command":"x","background":false})),
        ("idc_file_read", json!({"path":"../a","offset_bytes":0})),
        (
            "idc_screen_batch",
            json!({"actions":[{"action":"wait","ms":2001}],"screenshot":true}),
        ),
        ("idc_adb_connect", json!({"address":"8.8.8.8:1"})),
        ("idc_screen_input", json!({"action":"move","x":true,"y":1})),
    ] {
        assert!(session_args(op, &a).is_err());
    }
    assert!(session_args(
        "idc_screen_input",
        &json!({"action":"keys","keys":"ctrl+shift+f12"})
    )
    .is_ok());
    let v = bounded(json!({"data":"Я".repeat(32000)}), &["data"]).unwrap();
    assert_eq!(v["data"], "Я".repeat(8000));
    // C324 tools.
    assert!(session_args("idc_run", &json!({"command":"ls","wait_seconds":30})).is_ok());
    assert!(session_args(
        "idc_run",
        &json!({"command":"ls","wait_seconds":30,"background":true})
    )
    .is_err());
    assert!(session_args("idc_run", &json!({"command":"ls","wait_seconds":51})).is_err());
    assert!(session_args(
        "idc_read_lines",
        &json!({"path":"a.txt","tail":10,"grep":"x"})
    )
    .is_ok());
    assert!(session_args(
        "idc_read_lines",
        &json!({"path":"a.txt","tail":10,"start_line":1})
    )
    .is_err());
    assert!(session_args(
        "idc_edit_lines",
        &json!({"path":"a.txt","start_line":2,"end_line":1,"new_text":"x"})
    )
    .is_ok());
    assert!(session_args(
        "idc_edit_lines",
        &json!({"path":"a.txt","start_line":3,"end_line":1,"new_text":"x"})
    )
    .is_err());
    assert!(session_args(
        "idc_batch",
        &json!({"commands":["ls","pwd"],"stop_on_error":true})
    )
    .is_ok());
    assert!(session_args("idc_batch", &json!({"commands":[],"stop_on_error":true})).is_err());
    assert!(session_args(
        "idc_restore",
        &json!({"backup_id":"b-1797000000000-0a1b2c3d"})
    )
    .is_ok());
    assert!(session_args("idc_image_read", &json!({"path":"x.exe"})).is_err());
    assert_eq!(v["truncated"], true);
}

#[cfg(unix)]
mod local {
    use super::*;
    use idc_device::{bridge::Outbox, shift::Config, terminal::TerminalAgent};

    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};
    struct Temp(PathBuf);
    impl Temp {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("idc-core-test-{}-{name}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn outbox_restart_and_scope() {
        let tmp = Temp::new("outbox");
        let path = &tmp.0;
        let open = |c: &str| Outbox::open(path, c.repeat(64));
        let b = open("a").unwrap();
        assert!(open("a").is_err());
        let id = "11111111-1111-4111-8111-111111111111";
        let p = json!({"id":id,"lease":id,"outcome":{"exit_code":0}});
        assert!(b
            .save(&json!({"id":id,"lease":id,"outcome":{},"extra":1}), 123)
            .is_err());
        b.save(&p, 123).unwrap();
        drop(b);
        assert!(open("b").unwrap().load().is_err());
        let b = open("a").unwrap();
        assert_eq!(b.load().unwrap(), Some((p, 123)));
        b.clear().unwrap();
        assert!(b.load().unwrap().is_none());
        std::os::unix::fs::symlink("lock", path.join("pending.json")).unwrap();
        assert!(b.load().is_err());
    }
    /// A real agent of a workspace-only shift: what its commands may change, and that nothing they
    /// started is left when the shift ends.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires IDC_TEST_AGENT pointing to a local idc-agent binary"]
    async fn a_closed_shift_leaves_no_programs() -> anyhow::Result<()> {
        let tmp = Temp::new("shift");
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap();
        let workspace = home.join(format!(".cache/idc-live-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&workspace)?;
        // Not under /tmp: a command may write there.
        let state = home.join(format!(".cache/idc-live-state-{}", std::process::id()));
        let data = state.join(format!(
            "terminal-{}",
            4_102_444_800_000u64 + u64::from(std::process::id())
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&data)?;
        let cfg = Config {
            agent: std::env::var_os("IDC_TEST_AGENT").unwrap().into(),
            workspace: workspace.clone(),
            state_dir: state.clone(),
            scripts: tmp.0.clone(),
            adb: None,
            gradle: None,
            java_home: None,
            limits: Default::default(),
        };
        let mut agent = TerminalAgent::open_with(&cfg, &data, true, false).await?;
        let mut q = HttpsQueue::new("https://invalid.example", "", "", None)?;
        let command = format!(
            "echo ok > in.txt; echo no > '{0}/state/STOP' ; echo no > '{0}/new'; echo no > ~/.cache/idc-live-out; \
             setsid sleep 987 & nohup sleep 986 >/dev/null 2>&1 & sleep 0.3; echo done",
            data.display()
        );
        let result = agent
            .execute(
                "idc_run",
                &json!({"command":command,"background":true}),
                Some(&command_hash(&command)?),
                &mut q,
            )
            .await?;
        assert!(result["session_id"].is_string());
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let running = || {
            let out = std::process::Command::new("pgrep")
                .args(["-fc", "^sleep 98[67]$"])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        assert_eq!(running(), "2");
        assert_eq!(fs::read_to_string(workspace.join("in.txt"))?, "ok\n");
        assert!(!data.join("new").exists() && !data.join("state/STOP").exists());
        assert!(!home.join(".cache/idc-live-out").exists());
        let edit = json!({"path":"in.txt","start_line":1,"end_line":1,"new_text":"edited"});
        agent.execute("idc_edit_lines", &edit, None, &mut q).await?;
        agent.close().await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(running(), "0");
        fs::remove_dir_all(workspace)?;
        fs::remove_dir_all(state)?;
        Ok(())
    }
    #[tokio::test]
    #[ignore = "requires IDC_TEST_AGENT pointing to a local idc-agent binary"]
    async fn persistent_mcp() -> anyhow::Result<()> {
        let tmp = Temp::new("mcp");
        let workspace = Temp::new("work");
        let root = workspace.0.clone();
        let cfg = Config {
            agent: std::env::var_os("IDC_TEST_AGENT").unwrap().into(),
            workspace: root,
            state_dir: tmp.0.clone(),
            scripts: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts"),
            adb: None,
            gradle: None,
            java_home: None,
            limits: Default::default(),
        };
        let mut agent = TerminalAgent::open(&cfg, &tmp.0).await?;
        let mut q = HttpsQueue::new("https://invalid.example", "", "", None)?;
        let cmd = "printf local-test";
        let args = json!({"command":cmd});
        assert!(agent.execute("idc_run", &args, None, &mut q).await.is_err());
        let result = agent
            .execute("idc_run", &args, Some(&command_hash(cmd)?), &mut q)
            .await?;
        assert_eq!(result["output"], "local-test");
        let write = agent
            .execute(
                "idc_write_file",
                &json!({"path":"test.txt","content":"abc","create_dirs":false}),
                None,
                &mut q,
            )
            .await?;
        assert_eq!(write["bytes_written"], 3);
        let read = agent
            .execute(
                "idc_file_read",
                &json!({"path":"test.txt","offset_bytes":0}),
                None,
                &mut q,
            )
            .await?;
        assert_eq!(read["data"], "YWJj");
        let edited=agent.execute("idc_edit_file",&json!({"path":"test.txt","old_string":"abc","new_string":"xyz123","expected_replacements":1}),None,&mut q).await?;
        assert_eq!(edited["replacements"], 1);
        let moved = agent
            .execute(
                "idc_move",
                &json!({"from":"test.txt","to":"moved.txt","overwrite":false}),
                None,
                &mut q,
            )
            .await?;
        assert_eq!(moved["moved"], true);
        let info = agent
            .execute("idc_file_info", &json!({"path":"moved.txt"}), None, &mut q)
            .await?;
        assert_eq!(info["size"], 6);
        // A queue with no identity refuses grant locally before any GUI action.
        let refused = agent
            .execute(
                "idc_screen_batch",
                &json!({"actions":[{"action":"wait","ms":1}],"screenshot":false}),
                None,
                &mut q,
            )
            .await?;
        assert_eq!(refused, json!({"index":0,"error":"IDC_STOPPED"}));
        let command = "cat";
        let bg = agent
            .execute(
                "idc_run",
                &json!({"command":command,"background":true}),
                Some(&command_hash(command)?),
                &mut q,
            )
            .await?;
        let sid = &bg["session_id"];
        let sent = agent
            .execute(
                "idc_process_input",
                &json!({"session_id":sid,"data":"hello","add_newline":true}),
                None,
                &mut q,
            )
            .await?;
        assert_eq!(sent["bytes_written"], 6);
        let mut received = false;
        for _ in 0..20 {
            let page = agent
                .execute(
                    "idc_process_output",
                    &json!({"session_id":sid,"stream":"stdout","offset_bytes":0}),
                    None,
                    &mut q,
                )
                .await?;
            if page["data"] == "hello\n" {
                received = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(received);
        let killed = agent
            .execute("idc_kill", &json!({"session_id":sid}), None, &mut q)
            .await?;
        assert_eq!(killed["stopped"], true);
        let disabled = agent
            .execute(
                "idc_android_build",
                &json!({"project":"missing","task":"clean"}),
                None,
                &mut q,
            )
            .await;
        assert!(disabled.is_err());
        fs::write(tmp.0.join("state/STOP"), "1")?;
        assert!(agent
            .execute("idc_run", &args, Some(&command_hash(cmd)?), &mut q)
            .await
            .is_err());
        agent.close().await;
        Ok(())
    }
}
