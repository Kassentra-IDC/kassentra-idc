use idc_core::audit::{sanitize, AuditEvent, AuditWriter, Phase};
use std::collections::BTreeMap;

fn ev(phase: Phase, full: Option<String>) -> AuditEvent {
    AuditEvent {
        ts: "2026-12-12T00:00:00Z".into(),
        phase,
        request_id: "req-1".into(),
        device_id: "dev".into(),
        client_id: "cli".into(),
        tool: "idc_run".into(),
        risk: "shell".into(),
        decision: "allow".into(),
        profile: "trusted".into(),
        meta: idc_core::audit::AuditMeta {
            path_rel: None,
            bytes: Some(12),
            session_id: None,
            extra: BTreeMap::new(),
        },
        status: "pending".into(),
        duration_ms: 0,
        error_code: None,
        error_message: None,
        full_text: full,
    }
}

#[test]
fn writes_one_json_line_per_event_with_0600() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let w = AuditWriter::new(path.clone(), vec![], 10 * 1024 * 1024);
    w.append(&ev(Phase::Intent, None)).unwrap();
    w.append(&ev(Phase::Result, None)).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn full_text_is_dropped_unless_tool_is_opted_in() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let w = AuditWriter::new(
        path.clone(),
        vec!["idc_write_file".into()],
        10 * 1024 * 1024,
    );
    w.append(&ev(Phase::Result, Some("rm -rf /".into())))
        .unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("rm -rf"));

    let w2 = AuditWriter::new(path.clone(), vec!["idc_run".into()], 10 * 1024 * 1024);
    w2.append(&ev(Phase::Result, Some("ls -la".into())))
        .unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("ls -la"));
}

#[test]
fn sanitize_masks_secrets_and_truncates() {
    let s = sanitize("curl -H 'Authorization: Bearer abc123' https://x");
    assert!(!s.contains("abc123"), "{s}");
    let long = "a".repeat(500);
    assert!(sanitize(&long).chars().count() <= 201);
    let s2 = sanitize("token=xyz987");
    assert!(!s2.contains("xyz987"), "{s2}");
    // Схема авторизации не должна «съедать» ключевое слово, оставляя сам секрет.
    for text in [
        "Authorization: Basic dXNlcjpwYXNz",
        "--password hunter2 make install",
        "api_key: sk-1234567890",
        "x-api-key=abcdef",
    ] {
        let masked = sanitize(text);
        for secret in ["dXNlcjpwYXNz", "hunter2", "sk-1234567890", "abcdef"] {
            assert!(!masked.contains(secret), "{text} -> {masked}");
        }
    }
}

#[test]
fn append_error_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing").join("audit.jsonl");
    let w = AuditWriter::new(path, vec![], 1024);
    assert!(w.append(&ev(Phase::Intent, None)).is_err());
}

#[test]
fn rotation_keeps_one_archive() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let w = AuditWriter::new(path.clone(), vec![], 1024);
    for _ in 0..40 {
        w.append(&ev(Phase::Intent, None)).unwrap();
    }
    let rotated = dir.path().join("audit.jsonl.1");
    assert!(rotated.exists(), "архивная копия не создана");
    assert!(std::fs::metadata(&path).unwrap().len() < 4096);
}

#[cfg(unix)]
#[test]
fn append_fails_closed_on_partial_record() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let partial = b"{\"request_id\":";
    std::fs::write(&path, partial).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let writer = AuditWriter::new(path.clone(), vec![], 1024);
    assert!(writer.append(&ev(Phase::Intent, None)).is_err());
    assert_eq!(std::fs::read(path).unwrap(), partial);
}
