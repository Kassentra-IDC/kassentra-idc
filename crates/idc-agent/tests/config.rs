use idc_agent::config::Config;
use idc_agent::ctx::Limits;
use idc_core::policy::{Decision, Profile};

#[test]
fn parses_full_config() {
    let cfg: Config = toml::from_str(
        r#"
profile = "trusted"
roots = ["/tmp/a"]
policy_default = "deny"
shell_enabled = true

[policy.tools]
idc_read_file = "allow"

[audit]
full_text_tools = ["idc_run"]
max_bytes = 10485760

[sessions]
ttl_secs = 1800
max_sessions = 64
"#,
    )
    .unwrap();
    assert_eq!(cfg.policy.profile, Profile::Trusted);
    assert_eq!(cfg.policy.default, Decision::Deny);
    assert_eq!(
        cfg.policy.tools.get("idc_read_file"),
        Some(&Decision::Allow)
    );
    assert!(cfg.policy.shell_enabled);
    assert_eq!(cfg.audit.full_text_tools, vec!["idc_run".to_string()]);
    assert_eq!(cfg.sessions.ttl_secs, 1800);
}

#[test]
fn defaults_are_restricted_and_safe() {
    let cfg = Config::default();
    assert_eq!(cfg.policy.profile, Profile::Restricted);
    assert!(!cfg.policy.shell_enabled);
    assert!(cfg.audit.full_text_tools.is_empty());
    assert!(cfg.roots.is_empty());
    assert_eq!(cfg.policy.default, Decision::Ask);
}

#[test]
fn example_test_config_is_read_only() {
    let cfg: Config = toml::from_str(include_str!("../../../examples/test-readonly.toml")).unwrap();
    assert_eq!(cfg.policy.profile, Profile::Restricted);
    assert!(!cfg.policy.shell_enabled);
    for (tool, decision) in &cfg.policy.tools {
        assert_eq!(
            *decision,
            Decision::Allow,
            "в тестовом конфиге разрешён {tool}"
        );
        assert!(tool.starts_with("idc_list") || tool == "idc_read_file" || tool == "idc_file_info");
    }
}

/// Корень не должен пересекаться с каталогом состояния агента.
#[test]
fn validate_rejects_root_overlapping_state_dir() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let cfg = Config {
        roots: vec![dir.path().to_path_buf()],
        ..Config::default()
    };
    let err = cfg.validate(&state, dir.path()).unwrap_err();
    assert!(err.contains("overlaps"), "{err}");

    // Корень внутри каталога состояния тоже запрещён.
    let cfg = Config {
        roots: vec![state.clone()],
        ..Config::default()
    };
    let err = cfg.validate(&state, dir.path()).unwrap_err();
    assert!(err.contains("overlaps"), "{err}");
}

#[test]
fn validate_accepts_separate_root() {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let state = data.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let cfg = Config {
        roots: vec![root.path().to_path_buf()],
        ..Config::default()
    };
    assert!(cfg.validate(&state, data.path()).is_ok());
}

/// Невозможный предел ответа отвергается на старте агента: иначе отказ
/// пришлось бы выдавать уже после выполненного действия.
#[test]
fn validate_rejects_impossible_response_limit() {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let state = data.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let cfg = Config {
        roots: vec![root.path().to_path_buf()],
        limits: Limits {
            response_bytes: 16,
            ..Limits::default()
        },
        ..Config::default()
    };
    let err = cfg.validate(&state, data.path()).unwrap_err();
    assert!(err.contains("response_bytes"), "{err}");
}

#[test]
fn session_config_maps_to_limits() {
    let cfg = Config::default();
    let limits = cfg.sessions.to_limits();
    assert_eq!(limits.max_running, cfg.sessions.max_running);
    assert_eq!(limits.spool_total_bytes, cfg.sessions.spool_total_bytes);
    assert_eq!(limits.ring_bytes, cfg.sessions.ring_bytes);
    assert_eq!(limits.ttl.as_secs(), cfg.sessions.ttl_secs);
}

#[cfg(unix)]
#[test]
fn audit_path_rejects_dangling_symlink_and_parent_components() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    std::os::unix::fs::symlink(dir.path().join("missing"), data.join("link")).unwrap();
    for path in [
        "link",
        "link/audit.jsonl",
        "../missing/audit.jsonl",
        "absent/../../escape",
    ] {
        let mut cfg = Config::default();
        cfg.audit.path = Some(path.into());
        assert!(cfg.audit_path(&data).is_err(), "audit.path принят: {path}");
    }
}

#[test]
fn bounded_roots_allow_private_subdirectories() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let child = state.join("child");
    std::fs::create_dir_all(&child).unwrap();
    let mut cfg = Config {
        roots: vec![dir.path().into()],
        ..Default::default()
    };
    cfg.validate(&state, &state).unwrap();
    cfg.roots = vec![child];
    assert!(cfg.validate(&state, &state).is_err());
}
