use std::collections::BTreeMap;
use std::sync::Arc;

use futures::future::BoxFuture;
use idc_agent::ctx::{Limits, ToolCtx};
use idc_agent::dispatch::{Dispatcher, RequestMeta};
use idc_agent::proc::SessionStore;
use idc_agent::stop::StopFlag;
use idc_agent::tools::{default_registry, Registry, Tool};
use idc_core::audit::AuditWriter;
use idc_core::error::Result as IdcResult;
use idc_core::pathguard::Guard;
use idc_core::policy::{Decision, PolicyConfig, Profile};
use idc_core::tool::ToolSpec;
use serde_json::json;
use tokio_util::sync::CancellationToken;

fn dispatcher(
    dir: &std::path::Path,
    cfg: PolicyConfig,
) -> (Dispatcher, std::path::PathBuf, Arc<StopFlag>) {
    let audit_path = dir.join("audit.jsonl");
    let stop = Arc::new(StopFlag::new(dir));
    let ctx = Arc::new(ToolCtx {
        guard: Arc::new(Guard::open(&[dir.to_path_buf()], false).unwrap()),
        sessions: Arc::new(SessionStore::with_spool_dir(
            64,
            32 * 1024 * 1024,
            std::env::temp_dir().join("idc-test-spool"),
        )),
        limits: Limits::default(),
        device_id: "dev".into(),
        client_id: "cli".into(),
        profile: "trusted".into(),
    });
    let d = Dispatcher::new(
        default_registry(),
        ctx,
        cfg,
        Arc::new(AuditWriter::new(
            audit_path.clone(),
            vec![],
            10 * 1024 * 1024,
        )),
        stop.clone(),
    );
    (d, audit_path, stop)
}

/// Диспетчер с заданными пределами ответа.
fn dispatcher_with_limits(
    dir: &std::path::Path,
    cfg: PolicyConfig,
    limits: Limits,
) -> (Dispatcher, std::path::PathBuf, Arc<StopFlag>) {
    let audit_path = dir.join("audit.jsonl");
    let stop = Arc::new(StopFlag::new(dir));
    let ctx = Arc::new(ToolCtx {
        guard: Arc::new(Guard::open(&[dir.to_path_buf()], false).unwrap()),
        sessions: Arc::new(SessionStore::with_spool_dir(
            64,
            32 * 1024 * 1024,
            std::env::temp_dir().join("idc-test-spool"),
        )),
        limits,
        device_id: "dev".into(),
        client_id: "cli".into(),
        profile: "trusted".into(),
    });
    let d = Dispatcher::new(
        default_registry(),
        ctx,
        cfg,
        Arc::new(AuditWriter::new(
            audit_path.clone(),
            vec![],
            10 * 1024 * 1024,
        )),
        stop.clone(),
    );
    (d, audit_path, stop)
}

fn meta() -> RequestMeta {
    RequestMeta {
        request_id: "req-1".into(),
        device_id: "dev".into(),
        client_id: "cli".into(),
        remote: false,
    }
}

fn events(path: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[tokio::test]
async fn writes_intent_before_result() {
    let dir = tempfile::tempdir().unwrap();
    let mut tools = BTreeMap::new();
    tools.insert("idc_write_file".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: false,
        remote_shell_enabled: false,
    };
    let (d, audit, _stop) = dispatcher(dir.path(), cfg);
    let p = dir.path().join("f.txt");
    d.call(
        &meta(),
        "idc_write_file",
        &json!({"path": p.to_str().unwrap(), "content": "hi"}),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let ev = events(&audit);
    assert_eq!(ev.len(), 2);
    assert_eq!(ev[0]["phase"], "intent");
    assert_eq!(ev[0]["status"], "pending");
    assert_eq!(ev[1]["phase"], "result");
    assert_eq!(ev[1]["status"], "ok");
    assert_eq!(ev[0]["request_id"], "req-1");
}

#[tokio::test]
async fn deny_is_audited_and_nothing_happens() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = PolicyConfig {
        profile: Profile::Restricted,
        ..PolicyConfig::default()
    };
    let (d, audit, _stop) = dispatcher(dir.path(), cfg);
    let p = dir.path().join("f.txt");
    let err = d
        .call(
            &meta(),
            "idc_write_file",
            &json!({"path": p.to_str().unwrap(), "content": "hi"}),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "policy_denied");
    assert!(!p.exists());
    let ev = events(&audit);
    assert_eq!(ev[0]["decision"], "deny");
    assert_eq!(ev[1]["status"], "error");
}

#[tokio::test]
async fn ask_returns_approval_required() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Ask,
        ..PolicyConfig::default()
    };
    let (d, _audit, _stop) = dispatcher(dir.path(), cfg);
    let err = d
        .call(
            &meta(),
            "idc_list_dir",
            &json!({"path": dir.path().to_str().unwrap()}),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "approval_required");
}

#[tokio::test]
async fn audit_failure_blocks_write_but_allows_read() {
    let dir = tempfile::tempdir().unwrap();
    let mut tools = BTreeMap::new();
    tools.insert("idc_write_file".into(), Decision::Allow);
    tools.insert("idc_list_dir".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: false,
        remote_shell_enabled: false,
    };

    let bad_audit = dir.path().join("no-such-dir").join("audit.jsonl");
    let ctx = Arc::new(ToolCtx {
        guard: Arc::new(Guard::open(&[dir.path().to_path_buf()], false).unwrap()),
        sessions: Arc::new(SessionStore::with_spool_dir(
            64,
            32 * 1024 * 1024,
            std::env::temp_dir().join("idc-test-spool"),
        )),
        limits: Limits::default(),
        device_id: "dev".into(),
        client_id: "cli".into(),
        profile: "trusted".into(),
    });
    let d = Dispatcher::new(
        default_registry(),
        ctx,
        cfg,
        Arc::new(AuditWriter::new(bad_audit, vec![], 1024)),
        Arc::new(StopFlag::new(dir.path())),
    );

    let p = dir.path().join("g.txt");
    let err = d
        .call(
            &meta(),
            "idc_write_file",
            &json!({"path": p.to_str().unwrap(), "content": "x"}),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "audit_failed");
    assert!(!p.exists());

    let ok = d
        .call(
            &meta(),
            "idc_list_dir",
            &json!({"path": dir.path().to_str().unwrap()}),
            CancellationToken::new(),
        )
        .await;
    assert!(
        ok.is_ok(),
        "чтение должно работать в деградированном режиме"
    );
}

#[tokio::test]
async fn audit_does_not_store_command_text_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let mut tools = BTreeMap::new();
    tools.insert("idc_run".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: true,
        remote_shell_enabled: false,
    };
    let (d, audit, _stop) = dispatcher(dir.path(), cfg);
    d.call(
        &meta(),
        "idc_run",
        &json!({"command": "echo supersecretvalue"}),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let text = std::fs::read_to_string(&audit).unwrap();
    assert!(!text.contains("supersecretvalue"), "{text}");
}

#[tokio::test]
async fn audit_metadata_holds_path_but_not_content() {
    let dir = tempfile::tempdir().unwrap();
    let mut tools = BTreeMap::new();
    tools.insert("idc_write_file".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: false,
        remote_shell_enabled: false,
    };
    let (d, audit, _stop) = dispatcher(dir.path(), cfg);
    let p = dir.path().join("secret-name.txt");
    d.call(
        &meta(),
        "idc_write_file",
        &json!({"path": p.to_str().unwrap(), "content": "topsecretcontent"}),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let text = std::fs::read_to_string(&audit).unwrap();
    assert!(text.contains("secret-name.txt"), "{text}");
    assert!(!text.contains("topsecretcontent"), "{text}");
}

#[tokio::test]
async fn stop_flag_blocks_new_calls() {
    let dir = tempfile::tempdir().unwrap();
    let mut tools = BTreeMap::new();
    tools.insert("idc_list_dir".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: false,
        remote_shell_enabled: false,
    };
    let (d, _audit, stop) = dispatcher(dir.path(), cfg);
    stop.set().unwrap();
    let err = d
        .call(
            &meta(),
            "idc_list_dir",
            &json!({"path": dir.path().to_str().unwrap()}),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "stopped");
    stop.clear().unwrap();
    assert!(d
        .call(
            &meta(),
            "idc_list_dir",
            &json!({"path": dir.path().to_str().unwrap()}),
            CancellationToken::new()
        )
        .await
        .is_ok());
}

#[tokio::test]
async fn stop_cancels_inflight_request() {
    let dir = tempfile::tempdir().unwrap();
    let mut tools = BTreeMap::new();
    tools.insert("idc_run".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: true,
        remote_shell_enabled: false,
    };
    let (d, _audit, stop) = dispatcher(dir.path(), cfg);
    let cancel = CancellationToken::new();
    stop.register("req-2", cancel.clone());

    let d2 = std::sync::Arc::new(d);
    let stop2 = stop.clone();
    let c2 = cancel.clone();
    let handle = tokio::spawn(async move {
        let meta = RequestMeta {
            request_id: "req-2".into(),
            device_id: "dev".into(),
            client_id: "cli".into(),
            remote: false,
        };
        d2.call(
            &meta,
            "idc_run",
            &json!({"command": "sleep 60", "timeout_ms": 60000}),
            c2,
        )
        .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    stop2.set().unwrap();

    let res = handle.await.unwrap();
    assert!(res.is_err());
    assert_eq!(res.unwrap_err().code(), "cancelled");
}

#[tokio::test]
async fn cancelled_request_returns_cancelled() {
    let dir = tempfile::tempdir().unwrap();
    let mut tools = BTreeMap::new();
    tools.insert("idc_run".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: true,
        remote_shell_enabled: false,
    };
    let (d, _audit, _stop) = dispatcher(dir.path(), cfg);
    let cancel = CancellationToken::new();
    cancel.cancel();
    let err = d
        .call(
            &meta(),
            "idc_run",
            &json!({"command": "sleep 5", "timeout_ms": 60000}),
            cancel,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "cancelled");
}

#[tokio::test]
async fn unknown_tool_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Allow,
        ..PolicyConfig::default()
    };
    let (d, _audit, _stop) = dispatcher(dir.path(), cfg);
    let err = d
        .call(&meta(), "idc_nope", &json!({}), CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_args");
}

#[tokio::test]
async fn remote_shell_is_denied_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let mut tools = BTreeMap::new();
    tools.insert("idc_run".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: true,
        remote_shell_enabled: false,
    };
    let (d, _audit, _stop) = dispatcher(dir.path(), cfg);
    let remote = RequestMeta {
        request_id: "req-3".into(),
        device_id: "dev".into(),
        client_id: "cli".into(),
        remote: true,
    };
    let err = d
        .call(
            &remote,
            "idc_run",
            &json!({"command": "true"}),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "policy_denied");
}

/// Операция выполнена, но запись результата в журнал не удалась: ответ обязан
/// прямо говорить об этом, а не выглядеть как «ничего не произошло».
#[tokio::test]
async fn result_audit_failure_reports_that_action_was_performed() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let audit = state.join("audit.jsonl");
    let mut tools = BTreeMap::new();
    tools.insert("idc_run".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: true,
        remote_shell_enabled: false,
    };
    let stop = Arc::new(StopFlag::new(&state));
    let ctx = Arc::new(ToolCtx {
        guard: Arc::new(Guard::open(&[dir.path().to_path_buf()], false).unwrap()),
        sessions: Arc::new(SessionStore::with_spool_dir(
            64,
            32 * 1024 * 1024,
            std::env::temp_dir().join("idc-test-spool"),
        )),
        limits: Limits::default(),
        device_id: "dev".into(),
        client_id: "cli".into(),
        profile: "trusted".into(),
    });
    let d = Dispatcher::new(
        default_registry(),
        ctx,
        cfg,
        Arc::new(AuditWriter::new(audit.clone(), vec![], 10 * 1024 * 1024)),
        stop,
    );

    // Команда удаляет каталог состояния вместе с журналом: намерение записано,
    // а результат записать уже некуда.
    let err = d
        .call(
            &meta(),
            "idc_run",
            &json!({"command": format!("rm -rf {}", state.display()), "timeout_ms": 10000}),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "audit_failed");
    let text = err.to_string();
    assert!(text.contains("was performed"), "{text}");
    assert!(!state.exists(), "команда должна была выполниться");
}

/// Тестовый инструмент чтения, удаляющий файл журнала во время выполнения.
struct RemoveAuditTool {
    path: std::path::PathBuf,
}

impl Tool for RemoveAuditTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_test_remove_audit",
            description: "тест: удаляет файл журнала аудита",
            input_schema: json!({"type": "object", "properties": {}, "required": [], "additionalProperties": false}),
        }
    }

    fn call<'a>(
        &'a self,
        _args: &'a serde_json::Value,
        _ctx: &'a ToolCtx,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, IdcResult<serde_json::Value>> {
        Box::pin(async move {
            let _ = std::fs::remove_file(&self.path);
            Ok(json!({"removed": true}))
        })
    }
}

/// Для чтения сбой записи результата не блокирует ответ: деградированный режим.
#[tokio::test]
async fn result_audit_failure_for_read_is_degraded() {
    let dir = tempfile::tempdir().unwrap();
    let audit = dir.path().join("audit.jsonl");
    let mut registry = Registry::new();
    registry.register(Box::new(RemoveAuditTool {
        path: audit.clone(),
    }));
    // У тестового инструмента нет объявленного класса риска: он не читается
    // молча, решение принимает политика (доверенный профиль, явное разрешение).
    let mut tools = BTreeMap::new();
    tools.insert("idc_test_remove_audit".to_string(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: false,
        remote_shell_enabled: false,
    };
    let ctx = Arc::new(ToolCtx {
        guard: Arc::new(Guard::open(&[dir.path().to_path_buf()], false).unwrap()),
        sessions: Arc::new(SessionStore::with_spool_dir(
            64,
            32 * 1024 * 1024,
            std::env::temp_dir().join("idc-test-spool"),
        )),
        limits: Limits::default(),
        device_id: "dev".into(),
        client_id: "cli".into(),
        profile: "trusted".into(),
    });
    let d = Dispatcher::new(
        registry,
        ctx,
        cfg,
        Arc::new(AuditWriter::new(audit, vec![], 1024)),
        Arc::new(StopFlag::new(dir.path())),
    );
    let out = d
        .call(
            &meta(),
            "idc_test_remove_audit",
            &json!({}),
            CancellationToken::new(),
        )
        .await
        .expect("чтение не должно падать из-за сбоя записи результата");
    assert_eq!(out["removed"], true);
}

/// Запрос, зарегистрированный после установки флага, не выполняется.
#[tokio::test]
async fn registration_after_stop_returns_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let mut tools = BTreeMap::new();
    tools.insert("idc_run".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: true,
        remote_shell_enabled: false,
    };
    let (d, _audit, stop) = dispatcher(dir.path(), cfg);
    // Флаг выставляется между проверкой состояния и регистрацией.
    let stop2 = stop.clone();
    let trigger = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(1));
        stop2.set().unwrap();
    });
    let err = d
        .call(
            &meta(),
            "idc_run",
            &json!({"command": "sleep 5", "timeout_ms": 5000}),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    trigger.join().unwrap();
    assert!(
        err.code() == "stopped" || err.code() == "cancelled",
        "ожидались stopped или cancelled, получено: {err}"
    );
    stop.clear().unwrap();
}

/// Предел размера ответа: ответ сверх лимита не отдаётся клиенту.
/// Чтение побочных эффектов не имеет, поэтому отказ остаётся отказом.
#[tokio::test]
async fn response_larger_than_limit_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    for i in 0..20 {
        std::fs::write(dir.path().join(format!("file-with-long-name-{i}.txt")), "x").unwrap();
    }
    let mut tools = BTreeMap::new();
    tools.insert("idc_list_dir".to_string(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Restricted,
        tools,
        ..PolicyConfig::default()
    };
    let ctx = Arc::new(ToolCtx {
        guard: Arc::new(Guard::open(&[dir.path().to_path_buf()], false).unwrap()),
        sessions: Arc::new(SessionStore::with_spool_dir(
            64,
            32 * 1024 * 1024,
            std::env::temp_dir().join("idc-test-spool"),
        )),
        limits: Limits {
            response_bytes: 512,
            ..Limits::default()
        },
        device_id: "dev".into(),
        client_id: "cli".into(),
        profile: "restricted".into(),
    });
    let d = Dispatcher::new(
        default_registry(),
        ctx,
        cfg,
        Arc::new(AuditWriter::new(
            dir.path().join("audit.jsonl"),
            vec![],
            1024,
        )),
        Arc::new(StopFlag::new(dir.path())),
    );
    let err = d
        .call(
            &meta(),
            "idc_list_dir",
            &json!({"path": dir.path().to_str().unwrap()}),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "too_large");
}

/// R3: невозможный предел ответа отвергается ДО записи файла.
/// Отказ не может скрыть выполненную мутацию: мутации не было.
#[tokio::test]
async fn impossible_response_limit_rejects_write_before_action() {
    let dir = tempfile::tempdir().unwrap();
    let mut tools = BTreeMap::new();
    tools.insert("idc_write_file".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: false,
        remote_shell_enabled: false,
    };
    let (d, _audit, _stop) = dispatcher_with_limits(
        dir.path(),
        cfg,
        Limits {
            response_bytes: 16,
            ..Limits::default()
        },
    );
    let p = dir.path().join("f.txt");
    let err = d
        .call(
            &meta(),
            "idc_write_file",
            &json!({"path": p.to_str().unwrap(), "content": "hi"}),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "too_large");
    let text = err.to_string();
    assert!(text.contains("not executed"), "{text}");
    assert!(text.contains("outcome=not_performed"), "{text}");
    assert!(!p.exists(), "файл не должен быть создан");
}

/// R3: невозможный предел ответа отвергается ДО запуска команды.
#[tokio::test]
async fn impossible_response_limit_rejects_command_before_action() {
    let dir = tempfile::tempdir().unwrap();
    let mut tools = BTreeMap::new();
    tools.insert("idc_run".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: true,
        remote_shell_enabled: false,
    };
    let (d, _audit, _stop) = dispatcher_with_limits(
        dir.path(),
        cfg,
        Limits {
            response_bytes: 16,
            ..Limits::default()
        },
    );
    let marker = dir.path().join("marker");
    let err = d
        .call(
            &meta(),
            "idc_run",
            &json!({
                "command": format!("sleep 1; printf x > '{}'", marker.display()),
                "timeout_ms": 10000
            }),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "too_large");
    let text = err.to_string();
    assert!(text.contains("outcome=not_performed"), "{text}");
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert!(!marker.exists(), "команда не должна была выполниться");
}

/// Тестовый инструмент класса «запись» (имя idc_write_file → Risk::Write),
/// возвращающий ответ больше предела ответа.
struct BigWriteTool {
    calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl Tool for BigWriteTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_write_file",
            description: "тест: возвращает ответ больше предела",
            input_schema: json!({"type": "object", "properties": {}, "required": [], "additionalProperties": false}),
        }
    }

    fn call<'a>(
        &'a self,
        _args: &'a serde_json::Value,
        _ctx: &'a ToolCtx,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, IdcResult<serde_json::Value>> {
        Box::pin(async move {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(json!({"payload": "x".repeat(4096)}))
        })
    }
}

/// R3: действие выполнено, но ответ не помещается в предел.
/// Ответ обязан прямо сообщать исход (performed), а действие не повторяется.
#[tokio::test]
async fn performed_action_with_oversized_response_reports_outcome_performed() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut registry = Registry::new();
    registry.register(Box::new(BigWriteTool {
        calls: calls.clone(),
    }));
    let mut tools = BTreeMap::new();
    tools.insert("idc_write_file".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: false,
        remote_shell_enabled: false,
    };
    let ctx = Arc::new(ToolCtx {
        guard: Arc::new(Guard::open(&[dir.path().to_path_buf()], false).unwrap()),
        sessions: Arc::new(SessionStore::with_spool_dir(
            64,
            32 * 1024 * 1024,
            std::env::temp_dir().join("idc-test-spool"),
        )),
        limits: Limits {
            response_bytes: 512,
            ..Limits::default()
        },
        device_id: "dev".into(),
        client_id: "cli".into(),
        profile: "trusted".into(),
    });
    let audit_path = dir.path().join("audit.jsonl");
    let d = Dispatcher::new(
        registry,
        ctx,
        cfg,
        Arc::new(AuditWriter::new(
            audit_path.clone(),
            vec![],
            10 * 1024 * 1024,
        )),
        Arc::new(StopFlag::new(dir.path())),
    );
    let out = d
        .call(
            &meta(),
            "idc_write_file",
            &json!({}),
            CancellationToken::new(),
        )
        .await
        .expect("ответ-подтверждение вместо отказа");
    assert_eq!(out["outcome"], "performed");
    assert_eq!(out["response_omitted"], true);
    assert_eq!(out["tool"], "idc_write_file");
    assert!(
        serde_json::to_string(&out).unwrap().len() as u64 <= 512,
        "подтверждение должно укладываться в предел ответа"
    );
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "действие не должно повторяться автоматически"
    );
    // Журнал содержит тот же явный исход.
    let ev = events(&audit_path);
    assert_eq!(ev[1]["meta"]["extra"]["outcome"], "performed");
}

/// Отказ политики для инструмента с побочными эффектами сообщает, что
/// действие не выполнялось.
#[tokio::test]
async fn denied_side_effect_reports_not_performed_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let mut tools = BTreeMap::new();
    tools.insert("idc_write_file".into(), Decision::Allow);
    let cfg = PolicyConfig {
        profile: Profile::Restricted,
        default: Decision::Deny,
        tools,
        shell_enabled: false,
        remote_shell_enabled: false,
    };
    let (d, audit, _stop) = dispatcher(dir.path(), cfg);
    let p = dir.path().join("f.txt");
    let err = d
        .call(
            &meta(),
            "idc_write_file",
            &json!({"path": p.to_str().unwrap(), "content": "hi"}),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "policy_denied");
    assert!(err.to_string().contains("outcome=not_performed"), "{err}");
    assert!(!p.exists());
    let ev = events(&audit);
    assert_eq!(ev[1]["meta"]["extra"]["outcome"], "not_performed");
}
