//! Stage 1b laboratory gateway. MCP remains loopback; an optional dedicated
//! private-LAN TLS listener accepts authenticated device bridges only.
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{ensure, Result};
mod oauth;
mod registry;
use axum::{
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use clap::Parser;
use http_body_util::BodyExt;
use idc_gateway::wire::{digest, token_file, valid_path};
use registry::Registry;
use rmcp::{
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData,
        ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
        ToolAnnotations,
    },
    service::{Peer, RequestContext},
    transport::{
        streamable_http_server::{
            session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
        },
        TokioChildProcess,
    },
    ClientHandler, RoleClient, RoleServer, ServerHandler, ServiceExt,
};
use serde_json::{json, Map, Value};
use tokio::{process::Command, sync::Semaphore};
use tokio_util::sync::CancellationToken;

const DEVICE: &str = "local-lab";
const MAX_BODY: usize = 64 * 1024;

#[derive(Parser)]
struct Args {
    #[arg(long)]
    agent: Option<PathBuf>,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    data: Option<PathBuf>,
    #[arg(long)]
    registry: Option<PathBuf>,
    #[arg(long)]
    registry_db: Option<PathBuf>,
    #[arg(long)]
    token_file: PathBuf,
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    #[arg(long)]
    oauth_config: Option<PathBuf>,
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// Optional dedicated private-LAN agent-only TLS listener.
    #[arg(long, requires_all = ["lan_agent_peer", "tls_cert", "tls_key", "registry_db", "oauth_config"])]
    lan_agent_listen: Option<SocketAddrV4>,
    /// Exact allowed source IPv4 address for the agent listener.
    #[arg(long, requires = "lan_agent_listen")]
    lan_agent_peer: Option<Ipv4Addr>,
    /// Separate loopback-only MCP + discovery listener for a trusted external transport.
    #[arg(long, requires_all = ["tls_cert", "tls_key", "registry_db", "oauth_config"])]
    external_mcp_port: Option<u16>,
}

#[derive(Clone)]
struct AgentClient;
impl ClientHandler for AgentClient {}

#[derive(Clone)]
struct Gateway {
    backend: Backend,
    slots: Arc<Semaphore>,
    oauth_required: bool,
}

#[derive(Clone)]
enum Backend {
    Local(Peer<RoleClient>),
    Remote(Registry),
}

fn error(message: &str) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(message)])
}

fn tool(name: &str, description: &str, schema: Value) -> Tool {
    Tool::new(
        name.to_owned(),
        description.to_owned(),
        Arc::new(schema.as_object().expect("static object schema").clone()),
    )
    .with_annotations(
        ToolAnnotations::new()
            .read_only(true)
            .destructive(false)
            .open_world(false),
    )
}

impl ServerHandler for Gateway {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        info.server_info.name = "kassentra-gateway-lab".into();
        info.instructions =
            Some("Local laboratory read-only gateway. No shell or mutations.".into());
        info
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(vec![
            tool(
                "idc_list_devices",
                "List configured laboratory device",
                json!({
                    "type":"object","properties":{},"additionalProperties":false
                }),
            ),
            tool(
                "idc_read_file",
                "Read a file from configured restricted agent",
                json!({
                    "type":"object","properties":{"device_id":{"type":"string"},"path":{"type":"string","maxLength":4096}},
                    "required":["device_id","path"],"additionalProperties":false
                }),
            ),
        ]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        self.dispatch_tool(request, ctx).await.map(Into::into)
    }
}

impl Gateway {
    async fn dispatch_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let principal = if self.oauth_required {
            match oauth::principal(&ctx) {
                Ok(p) => Some(p),
                Err(_) => return Ok(error("identity_missing")),
            }
        } else {
            None
        };
        let args = request.arguments.unwrap_or_default();
        match request.name.as_ref() {
            "idc_list_devices" if args.is_empty() => {
                if let Backend::Remote(registry) = &self.backend {
                    return Ok(CallToolResult::success(vec![ContentBlock::text(
                        match registry.list() {
                            Ok(mut value) => {
                                if let Some(p) = &principal {
                                    if let Some(devices) = value["devices"].as_array_mut() {
                                        devices.retain(|d| {
                                            d["device_id"]
                                                .as_str()
                                                .is_some_and(|id| p.devices.contains(id))
                                        });
                                    }
                                }
                                value.to_string()
                            }
                            Err(e) => return Ok(error(e)),
                        },
                    )]));
                }
                let Backend::Local(peer) = &self.backend else {
                    unreachable!()
                };
                // Discover against the live agent; a broken transport is not online.
                let Ok(_slot) = self.slots.clone().try_acquire_owned() else {
                    return Ok(error("busy"));
                };
                let online = matches!(
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        peer.list_tools(Default::default())
                    )
                    .await,
                    Ok(Ok(_))
                );
                Ok(CallToolResult::success(vec![ContentBlock::text(json!({
                    "devices":[{"device_id":DEVICE,"name":"Local laboratory agent","online":online}]
                }).to_string())]))
            }
            "idc_read_file" => {
                let Some(id) = args
                    .get("device_id")
                    .and_then(Value::as_str)
                    .filter(|_| args.len() == 2)
                else {
                    return Ok(error("device_or_arguments_denied"));
                };
                if principal.as_ref().is_some_and(|p| !p.devices.contains(id)) {
                    return Ok(error("device_denied"));
                }
                let actor = principal
                    .as_ref()
                    .map_or("lab-client", |p| p.actor.as_str());
                let Some(path) = args
                    .get("path")
                    .and_then(Value::as_str)
                    .filter(|p| valid_path(p))
                else {
                    return Ok(error("invalid_path"));
                };
                let Ok(_slot) = self.slots.clone().try_acquire_owned() else {
                    return Ok(error("busy"));
                };
                if let Backend::Remote(registry) = &self.backend {
                    return tokio::select! {
                        _=ctx.ct.cancelled()=>Ok(error("cancelled")),
                        result=registry.read(id,path.to_owned(),actor)=>Ok(result.unwrap_or_else(error)),
                    };
                }
                if id != DEVICE {
                    return Ok(error("device_or_arguments_denied"));
                }
                let Backend::Local(peer) = &self.backend else {
                    unreachable!()
                };
                // Explicit reconstruction: no arbitrary client-supplied arguments forwarded.
                let forwarded =
                    Map::from_iter([("path".to_owned(), Value::String(path.to_owned()))]);
                let call = peer.call_tool(
                    CallToolRequestParams::new("idc_read_file").with_arguments(forwarded),
                );
                tokio::select! {
                    _ = ctx.ct.cancelled() => Ok(error("cancelled")),
                    result = tokio::time::timeout(Duration::from_secs(10), call) => match result {
                        Ok(Ok(value)) => Ok(value),
                        _ => Ok(error("agent_unavailable_or_timeout")),
                    },
                }
            }
            _ => Ok(error("tool_denied")),
        }
    }
}

async fn gate(State(expected): State<[u8; 32]>, req: Request, next: Next) -> Response {
    // This transient random bearer is a local test fixture, never OAuth.
    let mut auth = req.headers().get_all(header::AUTHORIZATION).iter();
    let valid = auth
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(digest)
        .is_some_and(|v| v == expected);
    if !valid || auth.next().is_some() {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response();
    }
    // Browser origins are deliberately not supported on this test endpoint.
    if req.headers().contains_key(header::ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    bounded(req, next).await
}

async fn bounded(req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = match tokio::time::timeout(
        Duration::from_secs(5),
        http_body_util::Limited::new(body, MAX_BODY).collect(),
    )
    .await
    {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(_)) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

async fn lan_peer_gate(
    State(peer): State<Ipv4Addr>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    if remote.ip() != std::net::IpAddr::V4(peer) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if let Some(port) = args.external_mcp_port {
        ensure!(
            port != 0 && args.port != 0 && port != args.port,
            "external MCP listener requires distinct explicit loopback ports"
        );
    }
    if let (Some(listen), Some(peer)) = (args.lan_agent_listen, args.lan_agent_peer) {
        ensure!(listen.ip().is_private() && peer.is_private() && *listen.ip() != peer && listen.port() != 0,
            "LAN bridge requires a specific private IPv4 address, distinct private peer and explicit port");
    }
    if args.tls_cert.is_some() {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .install_default()
            .map_err(|_| anyhow::anyhow!("TLS crypto provider already configured"))?;
    }
    let credential = token_file(&args.token_file)?;
    let digest = digest(&credential).expect("validated token");
    let ct = CancellationToken::new();
    let oauth = if let Some(path) = &args.oauth_config {
        ensure!(
            args.tls_cert.is_some() && args.tls_key.is_some() && args.registry_db.is_some(),
            "OAuth requires TLS and persistent registry"
        );
        Some(oauth::OAuth::load(
            path,
            args.external_mcp_port.unwrap_or(args.port),
            args.external_mcp_port.is_some(),
        )?)
    } else {
        None
    };
    let (backend, child, registry) = if let Some(path) = args.registry_db {
        ensure!(
            args.registry.is_none()
                && args.agent.is_none()
                && args.config.is_none()
                && args.data.is_none(),
            "registry modes are exclusive"
        );
        let registry = Registry::persistent(&path, digest, ct.child_token())?;
        (Backend::Remote(registry.clone()), None, Some(registry))
    } else if let Some(path) = args.registry {
        ensure!(
            args.agent.is_none() && args.config.is_none() && args.data.is_none(),
            "registry and local agent modes are exclusive"
        );
        let registry = Registry::load(&path, digest, ct.child_token())?;
        (Backend::Remote(registry.clone()), None, Some(registry))
    } else {
        let mut command = Command::new(
            args.agent
                .ok_or_else(|| anyhow::anyhow!("missing --agent"))?,
        );
        let config = args
            .config
            .ok_or_else(|| anyhow::anyhow!("missing --config"))?;
        let data = args.data.ok_or_else(|| anyhow::anyhow!("missing --data"))?;
        command
            .arg("mcp")
            .arg("--config")
            .arg(config)
            .arg("--profile")
            .arg("restricted")
            .env("IDC_DATA_DIR", &data)
            .env("IDC_STATE_DIR", data.join("state"));
        let client = AgentClient.serve(TokioChildProcess::new(command)?).await?;
        (Backend::Local(client.peer().clone()), Some(client), None)
    };
    let gateway = Gateway {
        backend,
        slots: Arc::new(Semaphore::new(4)),
        oauth_required: oauth.is_some(),
    };
    let mut config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(["127.0.0.1"])
        .with_cancellation_token(ct.child_token());
    if let Some(o) = &oauth {
        config = config
            .with_allowed_hosts(o.allowed_hosts())
            .with_legacy_session_mode(false)
            .with_json_response(true);
    }
    let service = StreamableHttpService::new(
        move || Ok(gateway.clone()),
        LocalSessionManager::default().into(),
        config,
    );
    let mcp_router = if let Some(o) = oauth {
        let mut metadata_router = axum::Router::new()
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                axum::routing::get(oauth::metadata),
            )
            .route(
                "/.well-known/oauth-protected-resource",
                axum::routing::get(oauth::metadata),
            );
        if o.metadata_path() != "/.well-known/oauth-protected-resource/mcp" {
            metadata_router =
                metadata_router.route(o.metadata_path(), axum::routing::get(oauth::metadata));
        }
        axum::Router::new()
            .route_service("/mcp", service)
            .layer(middleware::from_fn_with_state(o.clone(), oauth::gate))
            .merge(metadata_router.with_state(o))
    } else {
        axum::Router::new()
            .route_service("/mcp", service)
            .layer(middleware::from_fn_with_state(digest, gate))
    };
    let (mut router, external_router) = if args.external_mcp_port.is_some() {
        (axum::Router::new(), Some(mcp_router))
    } else {
        (mcp_router, None)
    };
    let lan_registry = registry.clone();
    if let Some(registry) = registry {
        router = router.merge(
            axum::Router::new()
                .route("/agent/{id}", axum::routing::get(registry::connect))
                .layer(axum::Extension(registry::AgentHost("127.0.0.1".into())))
                .route("/pair/{id}", axum::routing::post(registry::pair))
                .with_state(registry),
        );
    }
    if let (Some(cert), Some(key)) = (args.tls_cert, args.tls_key) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::symlink_metadata(&key)?;
            ensure!(
                meta.is_file() && meta.permissions().mode() & 0o077 == 0,
                "TLS key must be private regular file"
            );
        }

        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?;
        let listener = std::net::TcpListener::bind(("127.0.0.1", args.port))?;
        listener.set_nonblocking(true)?;
        println!("LAB_LISTEN={}", listener.local_addr()?);
        let handle = axum_server::Handle::new();
        let shutdown = handle.clone();
        let lan_handle = axum_server::Handle::new();
        let lan_shutdown = lan_handle.clone();
        let external_handle = axum_server::Handle::new();
        let external_shutdown = external_handle.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            ct.cancel();
            shutdown.graceful_shutdown(Some(Duration::from_secs(5)));
            lan_shutdown.graceful_shutdown(Some(Duration::from_secs(5)));
            external_shutdown.graceful_shutdown(Some(Duration::from_secs(5)));
        });
        let local = axum_server::from_tcp_rustls(listener, tls.clone())?
            .handle(handle)
            .serve(router.into_make_service());
        let lan_tls = tls.clone();
        let lan = async {
            if let (Some(addr), Some(peer), Some(registry)) =
                (args.lan_agent_listen, args.lan_agent_peer, lan_registry)
            {
                let listener = std::net::TcpListener::bind(addr)?;
                listener.set_nonblocking(true)?;
                let lan = axum::Router::new()
                    .route("/agent/{id}", axum::routing::get(registry::connect))
                    .layer(axum::Extension(registry::AgentHost(addr.ip().to_string())))
                    .layer(middleware::from_fn_with_state(peer, lan_peer_gate))
                    .with_state(registry);
                println!("LAN_AGENT_LISTEN={addr}");
                axum_server::from_tcp_rustls(listener, lan_tls)?
                    .handle(lan_handle)
                    .serve(lan.into_make_service_with_connect_info::<SocketAddr>())
                    .await?;
            }
            Ok::<(), std::io::Error>(())
        };
        let external = async {
            if let (Some(port), Some(router)) = (args.external_mcp_port, external_router) {
                let listener = std::net::TcpListener::bind(("127.0.0.1", port))?;
                listener.set_nonblocking(true)?;
                println!("EXTERNAL_MCP_LISTEN={}", listener.local_addr()?);
                axum_server::from_tcp_rustls(listener, tls)?
                    .handle(external_handle)
                    .serve(router.into_make_service())
                    .await?;
            }
            Ok::<(), std::io::Error>(())
        };
        tokio::try_join!(local, lan, external)?;
    } else {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", args.port)).await?;
        println!("LAB_LISTEN={}", listener.local_addr()?);
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = tokio::signal::ctrl_c().await;
                ct.cancel();
            })
            .await?;
    }
    if let Some(client) = child {
        client.cancel().await?;
    }
    Ok(())
}
