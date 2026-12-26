//! Outbound read-only lab bridge. Never accepts commands or arbitrary MCP tool names.
use anyhow::{ensure, Result};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use idc_gateway::wire::{
    token_file, valid_id, valid_path, ReadRequest, ReadResponse, MAX_REQUEST, MAX_RESPONSE,
};
use rmcp::{
    model::{CallToolRequestParams, CallToolResult, ContentBlock},
    transport::TokioChildProcess,
    ClientHandler, ServiceExt,
};
use serde_json::{Map, Value};
use std::{net::Ipv4Addr, path::PathBuf, time::Duration};
use tokio::process::Command;
use tokio_tungstenite::{
    connect_async_tls_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::HeaderValue,
        protocol::{Message, WebSocketConfig},
    },
    Connector,
};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    port: u16,
    #[arg(long, default_value = "127.0.0.1")]
    gateway_host: Ipv4Addr,
    #[arg(long)]
    device_id: String,
    #[arg(long)]
    token_file: PathBuf,
    #[arg(long)]
    tls_ca: Option<PathBuf>,
    #[arg(long)]
    agent: PathBuf,
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    data: PathBuf,
}
#[derive(Clone)]
struct Agent;
impl ClientHandler for Agent {}
fn error(s: &str) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(s)])
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(valid_id(&args.device_id), "invalid device ID");
    ensure!(
        args.gateway_host == Ipv4Addr::LOCALHOST
            || (args.gateway_host.is_private() && args.tls_ca.is_some()),
        "non-loopback bridge requires private IPv4 and explicit TLS CA"
    );
    let token = token_file(&args.token_file)?;
    let connector = if let Some(ca) = &args.tls_ca {
        // Explicit classical TLS provider for the laboratory.
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .install_default()
            .map_err(|_| anyhow::anyhow!("TLS crypto provider already configured"))?;
        let mut roots = rustls::RootCertStore::empty();
        let mut reader = std::io::BufReader::new(std::fs::File::open(ca)?);
        for cert in rustls_pemfile::certs(&mut reader) {
            roots.add(cert?)?;
        }
        ensure!(!roots.is_empty(), "TLS CA file contains no certificates");
        #[allow(deprecated)]
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Some(Connector::Rustls(std::sync::Arc::new(config)))
    } else {
        None
    };
    let scheme = if connector.is_some() { "wss" } else { "ws" };
    let mut command = Command::new(&args.agent);
    command
        .arg("mcp")
        .arg("--config")
        .arg(&args.config)
        .arg("--profile")
        .arg("restricted")
        .env("IDC_DATA_DIR", &args.data)
        .env("IDC_STATE_DIR", args.data.join("state"));
    let client = Agent.serve(TokioChildProcess::new(command)?).await?;
    let run = async {
        let mut delay = Duration::from_millis(250);
        loop {
            let mut req = format!(
                "{scheme}://{}:{}/agent/{}",
                args.gateway_host, args.port, args.device_id
            )
            .into_client_request()?;
            req.headers_mut().insert(
                "Authorization",
                HeaderValue::from_str(&format!("Bearer {token}"))?,
            );
            let config = WebSocketConfig::default()
                .max_message_size(Some(MAX_REQUEST))
                .max_frame_size(Some(MAX_REQUEST))
                .max_write_buffer_size(MAX_RESPONSE + MAX_REQUEST);
            let connect = tokio::time::timeout(
                Duration::from_secs(5),
                connect_async_tls_with_config(req, Some(config), false, connector.clone()),
            )
            .await;
            match connect {
                Ok(Ok((mut ws, _))) => {
                    delay = Duration::from_millis(250);
                    while let Ok(Some(Ok(message))) =
                        tokio::time::timeout(Duration::from_secs(20), ws.next()).await
                    {
                        match message {
                            Message::Text(text) => {
                                let request = match serde_json::from_str::<ReadRequest>(&text) {
                                    Ok(r) => r,
                                    Err(_) => break,
                                };
                                let result = if valid_path(&request.path) {
                                    let args = Map::from_iter([(
                                        "path".to_owned(),
                                        Value::String(request.path),
                                    )]);
                                    match tokio::time::timeout(
                                        Duration::from_secs(5),
                                        client.call_tool(
                                            CallToolRequestParams::new("idc_read_file")
                                                .with_arguments(args),
                                        ),
                                    )
                                    .await
                                    {
                                        Ok(Ok(result)) => result,
                                        _ => error("local_agent_unavailable_or_timeout"),
                                    }
                                } else {
                                    error("invalid_path")
                                };
                                let response = serde_json::to_string(&ReadResponse {
                                    id: request.id,
                                    result,
                                })?;
                                if response.len() > MAX_RESPONSE
                                    || !matches!(
                                        tokio::time::timeout(
                                            Duration::from_secs(2),
                                            ws.send(Message::Text(response.into()))
                                        )
                                        .await,
                                        Ok(Ok(()))
                                    )
                                {
                                    break;
                                }
                            }
                            Message::Ping(_) => {
                                if !matches!(
                                    tokio::time::timeout(Duration::from_secs(2), ws.flush()).await,
                                    Ok(Ok(()))
                                ) {
                                    break;
                                }
                            }
                            Message::Pong(_) => {}
                            _ => break,
                        }
                    }
                }
                Ok(Err(tokio_tungstenite::tungstenite::Error::Http(res)))
                    if matches!(res.status().as_u16(), 401 | 403) =>
                {
                    return Err(anyhow::anyhow!("bridge credential rejected"))
                }
                _ => {}
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(4));
        }
    };
    // A live WebSocket is not evidence that the local MCP child is alive.
    let local_lost = async {
        loop {
            if client.is_closed() || client.peer().is_transport_closed() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    };
    let result = tokio::select! {
        value=run=>value,
        _=tokio::signal::ctrl_c()=>Ok(()),
        _=local_lost=>Err(anyhow::anyhow!("local MCP transport closed")),
    };
    client.cancel().await?;
    result
}
