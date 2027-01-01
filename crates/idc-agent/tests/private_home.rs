#![cfg(target_os = "linux")]

use anyhow::{ensure, Result};
use idc_device::{
    extra, platform, shift::Config, terminal::TerminalAgent, transport::HttpsQueue, wsdir,
};
use serde_json::json;
use std::fs;

#[tokio::test]
async fn private_home() -> Result<()> {
    let home = platform::home_dir();
    if std::env::var_os("IDC_TEST_HOME").as_deref() != Some(home.as_os_str()) {
        let dir = tempfile::tempdir()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .env("HOME", dir.path())
            .env("IDC_TEST_HOME", dir.path())
            .args(["--exact", "private_home"])
            .status()?;
        ensure!(status.success());
        return Ok(());
    }
    ensure!(home.parent() == Some(std::env::temp_dir().as_path()));
    for dir in platform::protected_dirs() {
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("test"), "private")?;
        let path = dir.join("test");
        let rel = path.strip_prefix(&home)?.to_str().unwrap();
        assert!(extra::read_lines(&home, &json!({"path":rel})).is_err());
        assert!(wsdir::target(&home, rel).is_err());
        assert!(wsdir::append(&home, rel, b"text", 100).is_err());
    }
    let state = platform::app_dirs().1;
    let data = state.join("device/terminal");
    platform::private_dir_checked(&data)?;
    std::os::unix::fs::symlink(".local/state/kassentra-idc", home.join("alias"))?;
    assert!(wsdir::open(&home, "alias/test").is_err());
    assert!(wsdir::target(&home, "alias/new").is_err());
    fs::write(home.join("work"), "ok")?;
    let id = extra::backup(&home, &data, "work")?.unwrap();
    fs::write(home.join("work"), "modified")?;
    extra::restore(&home, &data, &json!({"backup_id":id}))?;
    assert_eq!(fs::read_to_string(home.join("work"))?, "ok");
    fs::write(
        state.join(format!("device/backups/{id}.json")),
        r#"{"path":"alias/test"}"#,
    )?;
    assert!(extra::restore(&home, &data, &json!({"backup_id":id})).is_err());
    let backups = extra::backup_list(&home, &data, &json!({}))?;
    assert!(!backups.to_string().contains("alias/test"));
    let cfg = Config {
        agent: env!("CARGO_BIN_EXE_idc-agent").into(),
        workspace: home.clone(),
        state_dir: state.clone(),
        scripts: home.clone(),
        adb: Some("/bin/false".into()),
        gradle: Some("/bin/false".into()),
        java_home: Some(home.clone()),
        limits: Default::default(),
    };
    let mut q = HttpsQueue::new("https://invalid.example", "", "", None)?;
    let mut terminal = TerminalAgent::open_with(&cfg, &data, false, true).await?;
    for (op, args) in [
        (
            "idc_file_read",
            json!({"path":"alias/test","offset_bytes":0}),
        ),
        (
            "idc_doc_read",
            json!({"path":"alias/x.pdf","offset_chars":0}),
        ),
        ("idc_image_read", json!({"path":"alias/x.png"})),
        (
            "idc_edit_lines",
            json!({"path":"alias/test","start_line":1,"end_line":1,"new_text":"x"}),
        ),
        (
            "idc_adb_install",
            json!({"serial":"fake","apk":"alias/x.apk"}),
        ),
        (
            "idc_adb_push",
            json!({"serial":"fake","local":"alias/test","remote":"/file"}),
        ),
        (
            "idc_adb_pull",
            json!({"serial":"fake","local":"alias/new","remote":"/file"}),
        ),
        (
            "idc_adb_record",
            json!({"serial":"fake","local":"alias/x.mp4","seconds":1}),
        ),
        (
            "idc_android_build",
            json!({"project":"alias","task":"clean"}),
        ),
    ] {
        let err = terminal.execute(op, &args, None, &mut q).await.unwrap_err();
        assert!(err.to_string().contains("Kassentra IDC"), "{op}: {err}");
    }
    terminal
        .execute("idc_file_info", &json!({"path":"work"}), None, &mut q)
        .await?;
    terminal.close().await;
    Ok(())
}
