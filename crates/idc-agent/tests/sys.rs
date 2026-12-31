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

#[tokio::test]
async fn system_info_reports_platform_and_roots() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let reg = default_registry();
    let out = reg
        .get("idc_system_info")
        .unwrap()
        .call(&json!({}), &c, CancellationToken::new())
        .await
        .unwrap();
    assert!(out["os"].is_string());
    assert!(out["arch"].is_string());
    assert!(out["cpu_count"].as_u64().unwrap() >= 1);
    assert_eq!(out["roots"][0], dir.path().to_string_lossy().to_string());
    assert!(out["agent_version"].is_string());
    assert_eq!(out["profile"], "restricted");
    assert_eq!(out["device_id"], "dev");
}

#[tokio::test]
async fn list_processes_includes_self() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let reg = default_registry();
    let out = reg
        .get("idc_list_processes")
        .unwrap()
        .call(&json!({"limit": 500}), &c, CancellationToken::new())
        .await
        .unwrap();
    let me = std::process::id();
    let found = out["processes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["pid"].as_u64() == Some(me as u64));
    assert!(found, "собственный процесс не найден");
}

#[tokio::test]
async fn list_processes_respects_limit_and_keeps_self() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let reg = default_registry();
    let out = reg
        .get("idc_list_processes")
        .unwrap()
        .call(&json!({"limit": 1}), &c, CancellationToken::new())
        .await
        .unwrap();
    let procs = out["processes"].as_array().unwrap();
    assert_eq!(procs.len(), 1);
    assert_eq!(procs[0]["pid"].as_u64(), Some(std::process::id() as u64));
}

#[tokio::test]
async fn list_devices_returns_single_local_device() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let reg = default_registry();
    let out = reg
        .get("idc_list_devices")
        .unwrap()
        .call(&json!({}), &c, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(out["devices"].as_array().unwrap().len(), 1);
    assert_eq!(out["devices"][0]["device_id"], "dev");
    assert_eq!(out["devices"][0]["online"], true);
    assert!(out["devices"][0]["platform"].is_string());
}

#[tokio::test]
async fn unknown_argument_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let reg = default_registry();
    let err = reg
        .get("idc_system_info")
        .unwrap()
        .call(&json!({"bogus": 1}), &c, CancellationToken::new())
        .await
        .unwrap_err();
    assert!(err.to_string().starts_with("invalid_args:"), "{err}");
}

#[test]
fn device_id_is_stable() {
    let dir = tempfile::tempdir().unwrap();
    let a = idc_agent::device::device_id(dir.path()).unwrap();
    let b = idc_agent::device::device_id(dir.path()).unwrap();
    assert_eq!(a, b);
    assert!(a.starts_with("dev-"));
}

#[cfg(unix)]
#[test]
fn device_id_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    idc_agent::device::device_id(dir.path()).unwrap();
    let mode = std::fs::metadata(dir.path().join("device-id"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}
