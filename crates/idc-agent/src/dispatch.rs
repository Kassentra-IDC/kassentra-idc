//! Диспетчер вызовов: проверка схемы, политика, журнал «намерение + результат», остановка.
//!
//! Порядок: схема аргументов → решение политики → событие намерения → флаг остановки →
//! выполнение → событие результата. Для классов записи, shell и ввода журнал обязателен:
//! если событие намерения не записалось, действие не выполняется (`audit_failed`).
//!
//! Неизвестный результат не означает отсутствия побочного эффекта. Для инструментов
//! с побочными эффектами диспетчер сообщает явный исход — `performed`,
//! `not_performed` или `unknown` — и никогда не повторяет действие автоматически.

use std::sync::Arc;
use std::time::Instant;

use chrono::{SecondsFormat, Utc};
use idc_core::audit::{AuditEvent, AuditMeta, AuditWriter, Phase};
use idc_core::error::{IdcError, Result};
use idc_core::policy::{decide, risk_of, Decision, PolicyConfig, PolicyRequest, Risk};
use idc_core::tool::{validate_args, ToolSpec};
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use crate::ctx::ToolCtx;
use crate::stop::StopFlag;
use crate::tools::{Registry, Tool};

pub struct RequestMeta {
    pub request_id: String,
    pub device_id: String,
    pub client_id: String,
    pub remote: bool,
}

pub struct Dispatcher {
    registry: Registry,
    ctx: Arc<ToolCtx>,
    policy: PolicyConfig,
    audit: Arc<AuditWriter>,
    stop: Arc<StopFlag>,
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn risk_str(risk: Risk) -> &'static str {
    match risk {
        Risk::Read => "read",
        Risk::Write => "write",
        Risk::Input => "input",
        Risk::Shell => "shell",
        Risk::System => "system",
        Risk::Unknown => "unknown",
    }
}

fn decision_str(decision: Decision) -> &'static str {
    match decision {
        Decision::Allow => "allow",
        Decision::Ask => "ask",
        Decision::Deny => "deny",
    }
}

/// Классы, для которых журнал обязателен и ответ обязан сообщать явный исход.
/// Запись, shell и ввод очевидно имеют побочные эффекты. Неизвестный класс
/// (`Risk::Unknown`) тоже считается потенциально мутирующим: новый инструмент
/// без объявленного класса риска не выполняется без записи намерения
/// (fail-closed) и не получает молчаливых прав чтения.
fn requires_fail_closed_audit(risk: Risk) -> bool {
    matches!(
        risk,
        Risk::Write | Risk::Shell | Risk::Input | Risk::Unknown
    )
}

/// Явный исход действия. Клиент обязан различать «действие выполнено»,
/// «действие не выполнялось» и «исход неизвестен»: неизвестный исход не
/// равен отсутствию побочного эффекта.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Performed,
    NotPerformed,
    Unknown,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Outcome::Performed => "performed",
            Outcome::NotPerformed => "not_performed",
            Outcome::Unknown => "unknown",
        }
    }
}

/// Добавляет маркер исхода к тексту ошибки. Код ошибки остаётся первым:
/// текст начинается с кода (`policy_denied:`, `too_large:` …).
fn with_outcome(err: IdcError, outcome: Outcome) -> IdcError {
    let text = err.to_string();
    let message = match text.split_once(": ") {
        Some((_, rest)) => rest.to_string(),
        None => text,
    };
    IdcError::new(
        err.code(),
        format!("{message}; outcome={}", outcome.as_str()),
    )
}

/// Размер сериализованного значения в байтах.
fn json_len(value: &Value) -> u64 {
    serde_json::to_string(value).map(|s| s.len()).unwrap_or(0) as u64
}

/// Ограниченное машинно-читаемое подтверждение результата.
/// Используется, когда действие выполнено, но его результат не помещается
/// в предел ответа: молчаливый отказ скрыл бы уже совершённую мутацию.
///
/// Подтверждение НЕ содержит клиентский идентификатор запроса: он неограничен
/// и полностью контролируется клиентом, поэтому его копирование раздувало бы
/// ответ за пределом ответа. Связь с запросом остаётся в журнале аудита.
fn confirmation(tool: &str, outcome: Outcome, response_bytes: u64, response_limit: u64) -> Value {
    let full = json!({
        "outcome": outcome.as_str(),
        "tool": tool,
        "response_omitted": true,
        "response_bytes": response_bytes,
        "response_limit": response_limit,
        "detail": "the action was performed; the result exceeded the response limit and was omitted; do not repeat the request",
    });
    if json_len(&full) <= response_limit {
        return full;
    }
    // Даже полное подтверждение не помещается: остаются только обязательные
    // поля. Исход действия не скрывается ни в одном варианте.
    json!({
        "outcome": outcome.as_str(),
        "tool": tool,
        "response_omitted": true,
    })
}

/// Идентификатор запроса для журнала: клиент контролирует его длину, поэтому
/// в журнал попадает ограниченная запись (полный идентификатор не нужен для
/// прослеживания намерения и результата).
fn audit_request_id(id: &str) -> String {
    const MAX: usize = 128;
    let chars: Vec<char> = id.chars().collect();
    if chars.len() <= MAX {
        return id.to_string();
    }
    let head: String = chars[..64].iter().collect();
    let tail: String = chars[chars.len() - 32..].iter().collect();
    format!("{head}\u{2026}{tail}")
}

/// Метаданные по allowlist: относительный путь, размер, идентификатор сессии, длина команды.
/// Текст команды, содержимое файлов и прочие аргументы сюда не попадают.
fn build_meta(ctx: &ToolCtx, name: &str, args: &Value) -> AuditMeta {
    let mut meta = AuditMeta::default();
    for key in ["path", "from", "to"] {
        if let Some(Value::String(p)) = args.get(key) {
            if let Ok((_, rel)) = ctx.guard.locate(p) {
                meta.path_rel = Some(rel.display().to_string());
                break;
            }
        }
    }
    if let Some(Value::String(content)) = args.get("content") {
        meta.bytes = Some(content.len() as u64);
    }
    if let Some(Value::String(session)) = args.get("session_id") {
        meta.session_id = Some(session.clone());
    }
    if name == "idc_run" {
        if let Some(Value::String(command)) = args.get("command") {
            meta.extra
                .insert("command_len".into(), command.len().to_string());
        }
    }
    meta
}

impl Dispatcher {
    pub fn new(
        registry: Registry,
        ctx: Arc<ToolCtx>,
        policy: PolicyConfig,
        audit: Arc<AuditWriter>,
        stop: Arc<StopFlag>,
    ) -> Self {
        Self {
            registry,
            ctx,
            policy,
            audit,
            stop,
        }
    }

    pub fn specs(&self) -> Vec<ToolSpec> {
        self.registry.specs()
    }

    /// Идентификатор устройства агента — для метаданных запроса.
    pub fn device_id(&self) -> &str {
        &self.ctx.device_id
    }

    /// Флаг аварийной остановки — MCP-слой регистрирует через него токены запросов.
    pub fn stop(&self) -> &Arc<StopFlag> {
        &self.stop
    }

    pub async fn call(
        &self,
        meta: &RequestMeta,
        name: &str,
        args: &Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let tool = self
            .registry
            .get(name)
            .ok_or_else(|| IdcError::InvalidArgs(format!("unknown tool {name}")))?;
        validate_args(&tool.spec(), args)?;

        let risk = risk_of(name);
        let decision = decide(
            &self.policy,
            &PolicyRequest {
                tool: name.to_string(),
                risk,
                remote: meta.remote,
                device_id: meta.device_id.clone(),
                client_id: meta.client_id.clone(),
            },
        );
        let audit_meta = build_meta(&self.ctx, name, args);
        let full_text = self.audit.allows_full_text(name).then(|| args.to_string());

        let intent = AuditEvent {
            ts: now(),
            phase: Phase::Intent,
            request_id: audit_request_id(&meta.request_id),
            device_id: meta.device_id.clone(),
            client_id: meta.client_id.clone(),
            tool: name.to_string(),
            risk: risk_str(risk).to_string(),
            decision: decision_str(decision).to_string(),
            profile: self.ctx.profile.clone(),
            meta: audit_meta.clone(),
            status: "pending".to_string(),
            duration_ms: 0,
            error_code: None,
            error_message: None,
            full_text,
        };
        if let Err(e) = self.audit.append(&intent) {
            if requires_fail_closed_audit(risk) {
                // Fail-closed: без записи намерения действие не выполняется.
                return Err(with_outcome(
                    IdcError::AuditFailed(format!("intent not recorded: {e}")),
                    Outcome::NotPerformed,
                ));
            }
            // Чтение и системные сведения продолжают работать в деградированном режиме.
            tracing::warn!(tool = name, error = %e, "intent not recorded (degraded)");
        }

        let started = Instant::now();
        let (result, outcome) = self.execute(meta, tool, name, args, decision, cancel).await;
        // Предел размера ответа. К этому моменту действие уже могло произойти:
        // отказ `too_large` не имеет права выглядеть как «ничего не выполнено».
        let mut response_omitted = false;
        let result = match result {
            Ok(value) => {
                let size = serde_json::to_string(&value).map(|s| s.len()).unwrap_or(0) as u64;
                if size > self.ctx.limits.response_bytes {
                    if requires_fail_closed_audit(risk) {
                        // Действие выполнено: подтверждаем это ограниченным ответом.
                        response_omitted = true;
                        let limit = self.ctx.limits.response_bytes;
                        let conf = confirmation(name, Outcome::Performed, size, limit);
                        if json_len(&conf) <= limit {
                            Ok(conf)
                        } else {
                            // Даже минимальное подтверждение не помещается в предел.
                            // Исход действия всё равно сообщается явно: молчаливое
                            // усечение скрыло бы уже совершённую мутацию.
                            Err(IdcError::TooLarge(format!(
                                "response is {size} bytes, limit is {limit}"
                            )))
                        }
                    } else {
                        Err(IdcError::TooLarge(format!(
                            "response is {size} bytes, limit is {}",
                            self.ctx.limits.response_bytes
                        )))
                    }
                } else {
                    Ok(value)
                }
            }
            Err(e) => Err(e),
        };
        // Для инструментов с побочными эффектами исход входит в текст ошибки:
        // клиент не должен считать отказ доказательством того, что мутация
        // не была выполнена.
        let result = match result {
            Ok(value) => Ok(value),
            Err(e) => {
                if requires_fail_closed_audit(risk) {
                    Err(with_outcome(e, outcome))
                } else {
                    Err(e)
                }
            }
        };
        let duration_ms = started.elapsed().as_millis() as u64;

        let (status, error_code, error_message) = match &result {
            Ok(_) => ("ok", None, None),
            Err(e) => ("error", Some(e.code().to_string()), Some(e.to_string())),
        };
        let mut result_meta = audit_meta;
        result_meta
            .extra
            .insert("outcome".into(), outcome.as_str().to_string());
        if response_omitted {
            result_meta
                .extra
                .insert("response_omitted".into(), "true".to_string());
        }
        let event = AuditEvent {
            ts: now(),
            phase: Phase::Result,
            request_id: audit_request_id(&meta.request_id),
            device_id: meta.device_id.clone(),
            client_id: meta.client_id.clone(),
            tool: name.to_string(),
            risk: risk_str(risk).to_string(),
            decision: decision_str(decision).to_string(),
            profile: self.ctx.profile.clone(),
            meta: result_meta,
            status: status.to_string(),
            duration_ms,
            error_code,
            error_message,
            full_text: None,
        };
        // Запись результата. Действие к этому моменту уже выполнено (или завершилось
        // ошибкой), поэтому отменить его нельзя — важно не выдать сбой журнала за
        // «ничего не произошло».
        if let Err(e) = self.audit.append(&event) {
            match &result {
                Ok(_) if requires_fail_closed_audit(risk) => {
                    return Err(with_outcome(
                        IdcError::AuditFailed(format!(
                            "the action was performed, but its result was not recorded: {e}"
                        )),
                        Outcome::Performed,
                    ));
                }
                Ok(_) => {
                    tracing::warn!(tool = name, error = %e, "result not recorded (degraded)");
                }
                Err(original) if requires_fail_closed_audit(risk) => {
                    return Err(with_outcome(
                        IdcError::AuditFailed(format!(
                            "the action failed ({}), and its result was not recorded: {e}",
                            original.code()
                        )),
                        outcome,
                    ));
                }
                Err(_) => {
                    tracing::warn!(tool = name, error = %e, "result not recorded (degraded)");
                }
            }
        }
        result
    }

    /// Выполнение инструмента и явный исход действия.
    /// Исход `NotPerformed` означает, что действие не запускалось (отказ политики,
    /// остановка, отмена, невозможный предел ответа). Исход `Unknown` — действие
    /// запускалось и завершилось ошибкой: возможен частичный побочный эффект.
    async fn execute(
        &self,
        meta: &RequestMeta,
        tool: &dyn Tool,
        name: &str,
        args: &Value,
        decision: Decision,
        cancel: CancellationToken,
    ) -> (Result<Value>, Outcome) {
        if self.stop.is_stopped() {
            return (
                Err(IdcError::Stopped("agent is stopped".into())),
                Outcome::NotPerformed,
            );
        }
        match decision {
            Decision::Deny => {
                return (
                    Err(IdcError::PolicyDenied(format!(
                        "{name} is not allowed by policy"
                    ))),
                    Outcome::NotPerformed,
                )
            }
            Decision::Ask => {
                return (
                    Err(IdcError::ApprovalRequired(format!(
                        "{name} requires approval"
                    ))),
                    Outcome::NotPerformed,
                )
            }
            Decision::Allow => {}
        }
        if cancel.is_cancelled() {
            return (
                Err(IdcError::Cancelled("cancelled by client".into())),
                Outcome::NotPerformed,
            );
        }
        // Невозможный предел ответа отвергается ДО действия: ни команда, ни запись
        // не запускаются, поэтому отказ не может скрыть выполненную мутацию.
        if let Some(reason) = self.ctx.limits.response_limit_error() {
            return (
                Err(IdcError::TooLarge(format!(
                    "{reason}; the request was not executed"
                ))),
                Outcome::NotPerformed,
            );
        }
        // Регистрация атомарна относительно установки флага: если флаг выставлен
        // после проверки выше, токен уже отменён и запрос не выполняется.
        if !self.stop.register(meta.request_id.clone(), cancel.clone()) {
            return (
                Err(IdcError::Stopped("agent is stopped".into())),
                Outcome::NotPerformed,
            );
        }
        let out = tool.call(args, &self.ctx, cancel).await;
        self.stop.unregister(&meta.request_id);
        let outcome = match &out {
            Ok(_) => Outcome::Performed,
            Err(_) => Outcome::Unknown,
        };
        (out, outcome)
    }
}
