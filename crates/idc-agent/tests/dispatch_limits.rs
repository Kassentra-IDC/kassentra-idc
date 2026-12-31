//! R3 (дополнение) и fail-closed аудит для необъявленного класса риска.
//!
//! Проверяются два инварианта диспетчера:
//! 1. Ограниченное подтверждение не зависит от клиентского идентификатора:
//!    идентификатор задаёт клиент и не ограничен по длине, поэтому его
//!    копирование в подтверждение раздувало ответ за пределом ответа.
//! 2. Инструмент с необъявленным классом риска (Risk::Unknown) не выполняется,
//!    если намерение не записано в журнал: неизвестный класс не считается
//!    чтением.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use futures::future::BoxFuture;
use idc_agent::ctx::{Limits, ToolCtx};
use idc_agent::dispatch::{Dispatcher, RequestMeta};
use idc_agent::proc::SessionStore;
use idc_agent::stop::StopFlag;
use idc_agent::tools::{Registry, Tool};
use idc_core::audit::AuditWriter;
use idc_core::error::Result as IdcResult;
use idc_core::pathguard::Guard;
use idc_core::policy::{Decision, PolicyConfig, Profile};
use idc_core::tool::ToolSpec;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

/// Инструмент класса «запись» (idc_write_file → Risk::Write), возвращающий
/// ответ больше предела ответа.
struct BigWriteTool {
    calls: Arc<AtomicUsize>,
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
        _args: &'a Value,
        _ctx: &'a ToolCtx,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, IdcResult<Value>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(json!({"payload": "x".repeat(4096)}))
        })
    }
}

/// Инструмент с необъявленным классом риска: его имени нет в таблице
/// `risk_of`, поэтому класс определяется как Risk::Unknown.
struct FutureTool {
    calls: Arc<AtomicUsize>,
}

impl Tool for FutureTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_future_write",
            description: "тест: класс риска не объявлен",
            input_schema: json!({"type": "object", "properties": {}, "required": [], "additionalProperties": false}),
        }
    }

    fn call<'a>(
        &'a self,
        _args: &'a Value,
        _ctx: &'a ToolCtx,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, IdcResult<Value>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(json!({"ok": true}))
        })
    }
}

fn trusted_with(tools: BTreeMap<String, Decision>) -> PolicyConfig {
    PolicyConfig {
        profile: Profile::Trusted,
        default: Decision::Deny,
        tools,
        shell_enabled: false,
        remote_shell_enabled: false,
    }
}

fn ctx_with(dir: &std::path::Path, response_bytes: u64) -> Arc<ToolCtx> {
    Arc::new(ToolCtx {
        guard: Arc::new(Guard::open(&[dir.to_path_buf()], false).unwrap()),
        sessions: Arc::new(SessionStore::with_spool_dir(
            64,
            32 * 1024 * 1024,
            std::env::temp_dir().join("idc-test-spool"),
        )),
        limits: Limits {
            response_bytes,
            ..Limits::default()
        },
        device_id: "dev".into(),
        client_id: "cli".into(),
        profile: "trusted".into(),
    })
}

/// R3 (дополнение): подтверждение выполненного действия не зависит от
/// клиентского идентификатора и укладывается в предел ответа.
/// До исправления клиентский идентификатор копировался в подтверждение:
/// при `response_bytes = 512` и идентификаторе в 1024 символа ответ
/// занимал 1272 байта, то есть превышал предел.
#[tokio::test]
async fn confirmation_does_not_depend_on_client_request_id() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut registry = Registry::new();
    registry.register(Box::new(BigWriteTool {
        calls: calls.clone(),
    }));
    let mut tools = BTreeMap::new();
    tools.insert("idc_write_file".into(), Decision::Allow);
    let audit_path = dir.path().join("audit.jsonl");
    let d = Dispatcher::new(
        registry,
        ctx_with(dir.path(), 512),
        trusted_with(tools),
        Arc::new(AuditWriter::new(
            audit_path.clone(),
            vec![],
            10 * 1024 * 1024,
        )),
        Arc::new(StopFlag::new(dir.path())),
    );
    let long_id = "x".repeat(1024);
    let meta = RequestMeta {
        request_id: long_id.clone(),
        device_id: "dev".into(),
        client_id: "cli".into(),
        remote: false,
    };
    let out = d
        .call(
            &meta,
            "idc_write_file",
            &json!({}),
            CancellationToken::new(),
        )
        .await
        .expect("подтверждение вместо отказа");
    let text = serde_json::to_string(&out).unwrap();
    assert!(
        text.len() <= 512,
        "подтверждение должно укладываться в предел ответа: {} байт",
        text.len()
    );
    assert_eq!(out["outcome"], "performed", "исход действия не скрывается");
    assert_eq!(out["response_omitted"], true);
    assert_eq!(out["tool"], "idc_write_file");
    assert!(
        !text.contains(&long_id),
        "подтверждение не должно содержать клиентский идентификатор"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1, "действие не повторяется");
    // В журнал попадает ограниченная запись идентификатора: клиент не должен
    // раздувать журнал произвольно длинным идентификатором.
    let journal = std::fs::read_to_string(&audit_path).unwrap();
    let first: Value = serde_json::from_str(journal.lines().next().unwrap()).unwrap();
    let logged = first["request_id"].as_str().unwrap();
    assert!(
        logged.chars().count() <= 128,
        "идентификатор в журнале должен быть ограничен: {}",
        logged.chars().count()
    );
}

/// Необъявленный класс риска: явное разрешение в доверенном профиле не
/// отменяет fail-closed аудит. Без записи намерения действие не выполняется.
#[tokio::test]
async fn unknown_risk_tool_is_not_executed_without_audit_record() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut registry = Registry::new();
    registry.register(Box::new(FutureTool {
        calls: calls.clone(),
    }));
    let mut tools = BTreeMap::new();
    // Явное разрешение в доверенном профиле: политика разрешает вызов.
    tools.insert("idc_future_write".into(), Decision::Allow);
    // Каталог журнала не существует: запись намерения невозможна.
    let audit_path = dir.path().join("missing-dir").join("audit.jsonl");
    let d = Dispatcher::new(
        registry,
        ctx_with(dir.path(), 4096),
        trusted_with(tools),
        Arc::new(AuditWriter::new(audit_path, vec![], 10 * 1024 * 1024)),
        Arc::new(StopFlag::new(dir.path())),
    );
    let err = d
        .call(
            &RequestMeta {
                request_id: "req-unknown".into(),
                device_id: "dev".into(),
                client_id: "cli".into(),
                remote: false,
            },
            "idc_future_write",
            &json!({}),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "audit_failed", "{err}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "инструмент с необъявленным классом риска не должен выполняться без журнала"
    );
}
