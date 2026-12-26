//! MCP-сервер агента поверх официального SDK rmcp.
//!
//! Никакого собственного разбора JSON-RPC и рукопожатия `initialize`: версию
//! протокола и транспорт обеспечивает rmcp. Отмена приходит через `ctx.ct` —
//! rmcp отменяет токен при `notifications/cancelled`, поэтому собственная карта
//! токенов не нужна.
//!
//! Согласование версии протокола: rmcp отвечает той версией, которую запросил
//! клиент, если она известна SDK; иначе — версией сервера. Сервер объявляет
//! `ProtocolVersion::LATEST` (2025-11-25): именно эту версию rmcp 2.2.0 реализует
//! полностью. Версия 2026-07-28 в SDK известна, но её режим без состояния
//! реализован только для HTTP-транспорта, поэтому как версия по умолчанию не
//! объявляется.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData,
    ListToolsResult, PaginatedRequestParams, ProgressNotificationParam, ProtocolVersion,
    ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{Peer, RequestContext};
use rmcp::transport::stdio;
use rmcp::{RoleServer, ServerHandler, ServiceExt};
use tokio_util::sync::CancellationToken;

use crate::dispatch::{Dispatcher, RequestMeta};

#[derive(Clone)]
pub struct IdcServer {
    dispatcher: Arc<Dispatcher>,
}

impl IdcServer {
    pub fn new(dispatcher: Arc<Dispatcher>) -> Self {
        Self { dispatcher }
    }
}

/// Раз в секунду отправляет уведомление о прогрессе, пока запрос выполняется.
fn spawn_progress(
    peer: Peer<RoleServer>,
    token: rmcp::model::ProgressToken,
    tool: String,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let started = Instant::now();
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = ticker.tick() => {
                    let param = ProgressNotificationParam::new(
                        token.clone(),
                        started.elapsed().as_secs() as f64,
                    )
                    .with_message(format!("{tool} is running"));
                    if let Err(error) = peer.notify_progress(param).await {
                        tracing::debug!(%error, tool = %tool, "progress notification failed");
                        break;
                    }
                }
            }
        }
    })
}

impl ServerHandler for IdcServer {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        info.protocol_version = ProtocolVersion::LATEST;
        info.server_info.name = "idc-agent".to_string();
        info.server_info.version = env!("CARGO_PKG_VERSION").to_string();
        let instructions = "Kassentra IDC local agent: file, process and system tools limited to the configured roots. The agent runs as the local user; every call is audited. If the agent is stopped, all calls return the stopped error until it is resumed.";
        info.instructions = Some(instructions.to_string());
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let tools = self
            .dispatcher
            .specs()
            .into_iter()
            .map(|s| {
                let schema = s.input_schema.as_object().cloned().unwrap_or_default();
                Tool::new(s.name, s.description, Arc::new(schema))
            })
            .collect();
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        // rmcp 3: a tool call answers with CallToolResponse; ours always completes at once.
        let done: Result<CallToolResult, ErrorData> =
            async move {
                let request_id = ctx.id.to_string();
                let name = request.name.to_string();
                let meta = RequestMeta {
                    request_id: request_id.clone(),
                    device_id: self.dispatcher.device_id().to_string(),
                    client_id: "local-stdio".to_string(),
                    remote: false,
                };
                // rmcp отменяет ctx.ct при notifications/cancelled.
                let cancel = ctx.ct.clone();
                // Аварийная остановка: токен регистрируется до вызова диспетчера.
                // Если флаг уже выставлен, register отменяет токен и возвращает false —
                // диспетчер в этом случае вернёт ошибку stopped с записью в журнал.
                let _registered = self
                    .dispatcher
                    .stop()
                    .register(request_id.clone(), cancel.clone());

                let progress =
                    match (ctx.meta.get_progress_token(), name.as_str()) {
                        (Some(token), "idc_run") | (Some(token), "idc_search") => Some(
                            spawn_progress(ctx.peer.clone(), token, name.clone(), cancel.clone()),
                        ),
                        _ => None,
                    };

                let args = serde_json::Value::Object(request.arguments.unwrap_or_default());
                let result = self.dispatcher.call(&meta, &name, &args, cancel).await;
                self.dispatcher.stop().unregister(&request_id);
                if let Some(handle) = progress {
                    handle.abort();
                }

                match result {
                    Ok(value) => Ok(CallToolResult::success(vec![ContentBlock::text(
                        value.to_string(),
                    )])),
                    // Текст ошибки начинается с кода (`path_denied:`, `policy_denied:` …).
                    Err(e) => Ok(CallToolResult::error(vec![ContentBlock::text(
                        e.to_string(),
                    )])),
                }
            }
            .await;
        done.map(Into::into)
    }
}

/// Запускает сервер по stdio до закрытия соединения клиентом.
pub async fn serve_stdio(dispatcher: Arc<Dispatcher>) -> anyhow::Result<()> {
    let service = IdcServer::new(dispatcher).serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}
