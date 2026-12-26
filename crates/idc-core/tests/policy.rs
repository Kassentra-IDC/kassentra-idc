use idc_core::policy::{decide, risk_of, Decision, PolicyConfig, PolicyRequest, Profile, Risk};

fn req(tool: &str, remote: bool) -> PolicyRequest {
    PolicyRequest {
        tool: tool.to_string(),
        risk: risk_of(tool),
        remote,
        device_id: "dev".into(),
        client_id: "cli".into(),
    }
}

#[test]
fn restricted_denies_shell_input_and_write() {
    let cfg = PolicyConfig {
        profile: Profile::Restricted,
        ..PolicyConfig::default()
    };
    assert_eq!(decide(&cfg, &req("idc_run", false)), Decision::Deny);
    assert_eq!(decide(&cfg, &req("idc_click", false)), Decision::Deny);
    assert_eq!(decide(&cfg, &req("idc_write_file", false)), Decision::Deny);
    // Незаданный инструмент чтения подчиняется явному policy_default
    // (по умолчанию — ask), а не молчаливому allow.
    assert_eq!(decide(&cfg, &req("idc_read_file", false)), Decision::Ask);
}

#[test]
fn trusted_requires_shell_flag() {
    let mut cfg = PolicyConfig {
        profile: Profile::Trusted,
        ..PolicyConfig::default()
    };
    cfg.tools.insert("idc_run".into(), Decision::Allow);
    assert_eq!(decide(&cfg, &req("idc_run", false)), Decision::Deny);
    cfg.shell_enabled = true;
    assert_eq!(decide(&cfg, &req("idc_run", false)), Decision::Allow);
}

#[test]
fn remote_shell_is_denied_until_owner_enables() {
    let mut cfg = PolicyConfig {
        profile: Profile::Trusted,
        shell_enabled: true,
        ..PolicyConfig::default()
    };
    cfg.tools.insert("idc_run".into(), Decision::Allow);
    assert_eq!(decide(&cfg, &req("idc_run", true)), Decision::Deny);
    cfg.remote_shell_enabled = true;
    assert_eq!(decide(&cfg, &req("idc_run", true)), Decision::Allow);
}

#[test]
fn risk_classes_are_stable() {
    assert_eq!(risk_of("idc_read_file"), Risk::Read);
    assert_eq!(risk_of("idc_list_dir"), Risk::Read);
    assert_eq!(risk_of("idc_search"), Risk::Read);
    assert_eq!(risk_of("idc_file_info"), Risk::Read);
    assert_eq!(risk_of("idc_process_output"), Risk::Read);
    assert_eq!(risk_of("idc_write_file"), Risk::Write);
    assert_eq!(risk_of("idc_edit_file"), Risk::Write);
    assert_eq!(risk_of("idc_move"), Risk::Write);
    assert_eq!(risk_of("idc_run"), Risk::Shell);
    assert_eq!(risk_of("idc_process_input"), Risk::Shell);
    assert_eq!(risk_of("idc_kill"), Risk::Shell);
    assert_eq!(risk_of("idc_click"), Risk::Input);
    assert_eq!(risk_of("idc_system_info"), Risk::System);
    assert_eq!(risk_of("idc_list_processes"), Risk::System);
    assert_eq!(risk_of("idc_list_devices"), Risk::System);
    assert_eq!(risk_of("idc_list_sessions"), Risk::System);
}

/// R4: ограниченный профиль соблюдает явный policy_default для незаданных
/// инструментов чтения и системных. Молчаливого allow больше нет.
#[test]
fn restricted_honours_explicit_default_for_unlisted_read_and_system() {
    let mut cfg = PolicyConfig {
        profile: Profile::Restricted,
        default: Decision::Deny,
        ..PolicyConfig::default()
    };
    assert_eq!(decide(&cfg, &req("idc_read_file", false)), Decision::Deny);
    assert_eq!(decide(&cfg, &req("idc_system_info", false)), Decision::Deny);

    cfg.default = Decision::Ask;
    assert_eq!(decide(&cfg, &req("idc_read_file", false)), Decision::Ask);
    assert_eq!(decide(&cfg, &req("idc_system_info", false)), Decision::Ask);

    cfg.default = Decision::Allow;
    assert_eq!(decide(&cfg, &req("idc_read_file", false)), Decision::Allow);
    assert_eq!(
        decide(&cfg, &req("idc_system_info", false)),
        Decision::Allow
    );

    // Явное разрешение в policy.tools работает и при запретительном default.
    cfg.default = Decision::Deny;
    cfg.tools.insert("idc_read_file".into(), Decision::Allow);
    assert_eq!(decide(&cfg, &req("idc_read_file", false)), Decision::Allow);
}

/// R4: запись, shell и ввод в ограниченном профиле запрещены независимо ни от
/// явного разрешения, ни от policy_default.
#[test]
fn restricted_denies_side_effects_regardless_of_override() {
    let mut cfg = PolicyConfig {
        profile: Profile::Restricted,
        default: Decision::Allow,
        ..PolicyConfig::default()
    };
    for tool in [
        "idc_write_file",
        "idc_edit_file",
        "idc_move",
        "idc_run",
        "idc_process_input",
        "idc_kill",
        "idc_click",
        "idc_type",
    ] {
        cfg.tools.insert(tool.to_string(), Decision::Allow);
        assert_eq!(decide(&cfg, &req(tool, false)), Decision::Deny, "{tool}");
        assert_eq!(
            decide(&cfg, &req(tool, true)),
            Decision::Deny,
            "{tool} (remote)"
        );
    }
}

/// R4: инструмент без объявленного класса риска не получает молча права чтения.
#[test]
fn unknown_tool_class_is_not_silently_read() {
    assert_eq!(risk_of("idc_brand_new_tool"), Risk::Unknown);
    assert_ne!(risk_of("idc_brand_new_tool"), Risk::Read);

    // Ограниченный профиль: неизвестный класс запрещён при любом default.
    let restricted = PolicyConfig {
        profile: Profile::Restricted,
        default: Decision::Allow,
        ..PolicyConfig::default()
    };
    assert_eq!(
        decide(&restricted, &req("idc_brand_new_tool", false)),
        Decision::Deny
    );

    // Доверенный профиль: default=allow не даёт молчаливого доступа —
    // требуется явное решение в policy.tools.
    let mut trusted = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Allow,
        ..PolicyConfig::default()
    };
    assert_eq!(
        decide(&trusted, &req("idc_brand_new_tool", false)),
        Decision::Deny
    );
    trusted
        .tools
        .insert("idc_brand_new_tool".into(), Decision::Allow);
    assert_eq!(
        decide(&trusted, &req("idc_brand_new_tool", false)),
        Decision::Allow
    );
}

#[test]
fn restricted_profile_ignores_allow_override_for_write() {
    let mut cfg = PolicyConfig {
        profile: Profile::Restricted,
        ..PolicyConfig::default()
    };
    cfg.tools.insert("idc_write_file".into(), Decision::Allow);
    assert_eq!(decide(&cfg, &req("idc_write_file", false)), Decision::Deny);
}

#[test]
fn unknown_tool_uses_default_decision_in_trusted_profile() {
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        ..PolicyConfig::default()
    };
    assert_eq!(decide(&cfg, &req("idc_read_file", false)), Decision::Ask);
    let mut cfg2 = cfg.clone();
    cfg2.default = Decision::Allow;
    assert_eq!(decide(&cfg2, &req("idc_read_file", false)), Decision::Allow);
}
