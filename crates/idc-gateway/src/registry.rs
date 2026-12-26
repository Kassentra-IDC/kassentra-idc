//! Loopback registry, preprovisioned JSON or owner-managed SQLite. Not production OAuth.
use std::{
    collections::{BTreeMap, HashSet},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{ensure, Context, Result};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path as AxumPath, Request, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use http_body_util::BodyExt;
use idc_gateway::store::{parse_digest, Redeem, Store};
use idc_gateway::wire::{digest, valid_id, ReadRequest, ReadResponse, MAX_REQUEST, MAX_RESPONSE};
use rmcp::model::CallToolResult;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::{
    sync::{mpsc, oneshot},
    time::{interval, timeout, Instant},
};
use tokio_util::sync::CancellationToken;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    devices: Vec<DeviceConfig>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceConfig {
    id: String,
    name: String,
    credential_sha256: String,
}

#[derive(Clone)]
pub struct Registry {
    devices: Arc<Mutex<BTreeMap<String, Arc<Device>>>>,
    store: Option<Store>,
    client_digest: [u8; 32],
    shutdown: CancellationToken,
}
struct Device {
    name: String,
    credential: [u8; 32],
    active: Mutex<Option<Arc<Lease>>>,
}
struct Lease {
    tx: mpsc::Sender<Job>,
    cancel: CancellationToken,
}
struct Job {
    path: String,
    reply: oneshot::Sender<CallToolResult>,
}
struct Guard {
    device: Arc<Device>,
    lease: Arc<Lease>,
    store: Option<Store>,
    id: String,
    established: bool,
}
impl Drop for Guard {
    fn drop(&mut self) {
        self.lease.cancel.cancel();
        let mut active = self.device.active.lock().expect("registry mutex");
        if active.as_ref().is_some_and(|v| Arc::ptr_eq(v, &self.lease)) {
            *active = None;
        }
        drop(active);
        if self.established {
            if let Some(store) = &self.store {
                let _ = store.audit("disconnect", &self.id, "device-credential", "closed");
            }
        }
    }
}
impl Registry {
    pub fn load(path: &Path, client_digest: [u8; 32], shutdown: CancellationToken) -> Result<Self> {
        let bytes = std::fs::read(path).context("read provisioned lab registry")?;
        ensure!(bytes.len() <= 64 * 1024, "registry too large");
        let config: Config = serde_json::from_slice(&bytes)?;
        ensure!(
            !config.devices.is_empty() && config.devices.len() <= 16,
            "registry needs 1-16 devices"
        );
        let mut devices = BTreeMap::new();
        let mut credentials = HashSet::new();
        credentials.insert(client_digest);
        for entry in config.devices {
            ensure!(
                valid_id(&entry.id) && !entry.name.is_empty() && entry.name.len() <= 128,
                "invalid device id/name"
            );
            let hex = entry.credential_sha256.as_bytes();
            ensure!(
                hex.len() == 64 && hex.iter().all(|b| b.is_ascii_hexdigit()),
                "invalid credential digest"
            );
            let mut credential = [0u8; 32];
            for (i, v) in credential.iter_mut().enumerate() {
                *v = u8::from_str_radix(&entry.credential_sha256[i * 2..i * 2 + 2], 16)?;
            }
            ensure!(
                credentials.insert(credential),
                "duplicate or client credential digest"
            );
            let device = Arc::new(Device {
                name: entry.name,
                credential,
                active: Mutex::new(None),
            });
            ensure!(
                devices.insert(entry.id, device).is_none(),
                "duplicate device ID"
            );
        }
        Ok(Self {
            devices: Arc::new(Mutex::new(devices)),
            store: None,
            client_digest,
            shutdown,
        })
    }
    pub fn persistent(
        path: &Path,
        client_digest: [u8; 32],
        shutdown: CancellationToken,
    ) -> Result<Self> {
        let r = Self {
            devices: Arc::new(Mutex::new(BTreeMap::new())),
            store: Some(Store::existing(path)?),
            client_digest,
            shutdown,
        };
        r.refresh()?;
        let watcher = r.clone();
        tokio::spawn(async move {
            let mut tick = interval(Duration::from_millis(250));
            loop {
                tokio::select! {_=watcher.shutdown.cancelled()=>break,_=tick.tick()=>{let _=watcher.refresh();}}
            }
        });
        Ok(r)
    }
    fn refresh(&self) -> Result<()> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let mut devices = self.devices.lock().expect("registry mutex");
        let records = store.snapshot().and_then(|rows| {
            ensure!(
                rows.iter().all(|r| r.credential != self.client_digest),
                "client/device credential collision"
            );
            Ok(rows)
        });
        let mut next = BTreeMap::new();
        if let Ok(rows) = &records {
            for row in rows {
                if let Some(old) = devices.remove(&row.id) {
                    if old.credential == row.credential && old.name == row.name {
                        next.insert(row.id.clone(), old);
                        continue;
                    }
                    cancel_device(&old);
                }
                next.insert(
                    row.id.clone(),
                    Arc::new(Device {
                        name: row.name.clone(),
                        credential: row.credential,
                        active: Mutex::new(None),
                    }),
                );
            }
        }
        // On database failure cancel everything rather than retain stale permissions.
        for d in devices.values() {
            cancel_device(d);
        }
        *devices = next;
        records.map(|_| ())
    }
    fn audit(
        &self,
        action: &str,
        id: &str,
        actor: &str,
        outcome: &str,
    ) -> Result<(), &'static str> {
        if let Some(store) = &self.store {
            store
                .audit(action, id, actor, outcome)
                .map_err(|_| "audit_unavailable")?;
        }
        Ok(())
    }
    pub fn list(&self) -> Result<Value, &'static str> {
        self.refresh().map_err(|_| "registry_unavailable")?;
        let devices = self.devices.lock().expect("registry mutex");
        Ok(json!({"devices":devices.iter().map(|(id,d)| {
            let online=d.active.lock().expect("registry mutex").as_ref().is_some_and(|l| !l.tx.is_closed()&&!l.cancel.is_cancelled());
            json!({"device_id":id,"name":d.name,"online":online})
        }).collect::<Vec<_>>() }))
    }
    pub async fn read(
        &self,
        id: &str,
        path: String,
        actor: &str,
    ) -> Result<CallToolResult, &'static str> {
        if !valid_id(id) {
            return Err("device_denied");
        }
        self.audit("read_intent", id, actor, "pending")?;
        let result = self.read_inner(id, path).await;
        let outcome = match &result {
            Ok(r) if !r.is_error.unwrap_or(false) => "ok",
            _ => "denied_or_failed",
        };
        self.audit("read", id, actor, outcome)?;
        result
    }
    async fn read_inner(&self, id: &str, path: String) -> Result<CallToolResult, &'static str> {
        self.refresh().map_err(|_| "registry_unavailable")?;
        let lease = {
            let devices = self.devices.lock().expect("registry mutex");
            let d = devices.get(id).ok_or("device_denied")?;
            let lease = d
                .active
                .lock()
                .expect("registry mutex")
                .clone()
                .ok_or("device_offline")?;
            lease
        };
        let (reply, rx) = oneshot::channel();
        lease
            .tx
            .try_send(Job { path, reply })
            .map_err(|_| "device_busy_or_offline")?;
        let result = tokio::select! {
            _=lease.cancel.cancelled()=>return Err("device_revoked"),
            r=timeout(Duration::from_secs(10),rx)=>r.map_err(|_|"agent_timeout")?.map_err(|_|"agent_disconnected")?,
        };
        self.refresh().map_err(|_| "registry_unavailable")?;
        let still_current = {
            let devices = self.devices.lock().expect("registry mutex");
            devices.get(id).is_some_and(|d| {
                d.active
                    .lock()
                    .expect("registry mutex")
                    .as_ref()
                    .is_some_and(|a| Arc::ptr_eq(a, &lease))
            })
        };
        if lease.cancel.is_cancelled() || !still_current {
            return Err("device_revoked_or_disconnected");
        }
        Ok(result)
    }
}

fn cancel_device(d: &Device) {
    if let Some(lease) = d.active.lock().expect("registry mutex").take() {
        lease.cancel.cancel();
    }
}
#[derive(Clone)]
pub struct AgentHost(pub String);

fn valid_host(headers: &HeaderMap, expected: &str) -> bool {
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<axum::http::uri::Authority>().ok());
    !headers.contains_key(header::ORIGIN) && host.as_ref().map(|h| h.host()) == Some(expected)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairBody {
    credential_sha256: String,
}

pub async fn pair(
    State(registry): State<Registry>,
    AxumPath(id): AxumPath<String>,
    req: Request,
) -> Response {
    if !valid_host(req.headers(), "127.0.0.1") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(store) = &registry.store else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(code) = auth(req.headers()).filter(|_| valid_id(&id)) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let body = match timeout(
        Duration::from_secs(3),
        http_body_util::Limited::new(req.into_body(), 1024).collect(),
    )
    .await
    {
        Ok(Ok(b)) => b.to_bytes(),
        Ok(Err(_)) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    let Some(new) = serde_json::from_slice::<PairBody>(&body)
        .ok()
        .and_then(|b| parse_digest(&b.credential_sha256))
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let status = match store.redeem(&id, code, new, registry.client_digest) {
        Ok(Redeem::Ok) => {
            let _ = registry.refresh();
            StatusCode::NO_CONTENT
        }
        Ok(Redeem::Denied) => StatusCode::UNAUTHORIZED,
        Ok(Redeem::Conflict) => StatusCode::CONFLICT,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    };
    status.into_response()
}

fn auth(headers: &HeaderMap) -> Option<[u8; 32]> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?.strip_prefix("Bearer ")?;
    if values.next().is_some() {
        return None;
    }
    digest(value)
}

pub async fn connect(
    State(registry): State<Registry>,
    AxumPath(id): AxumPath<String>,
    axum::Extension(host): axum::Extension<AgentHost>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    if !valid_host(&headers, &host.0) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if registry.refresh().is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let (tx, rx) = mpsc::channel(1);
    let lease = Arc::new(Lease {
        tx,
        cancel: registry.shutdown.child_token(),
    });
    let device = {
        let devices = registry.devices.lock().expect("registry mutex");
        let Some(device) = devices
            .get(&id)
            .filter(|d| auth(&headers) == Some(d.credential))
            .cloned()
        else {
            return StatusCode::UNAUTHORIZED.into_response();
        };
        {
            let mut active = device.active.lock().expect("registry mutex");
            if active.is_some() {
                return StatusCode::CONFLICT.into_response();
            }
            *active = Some(lease.clone());
        }
        device
    };
    let cancel = lease.cancel.clone();
    let guard = Guard {
        device,
        lease,
        store: registry.store.clone(),
        id,
        established: false,
    };
    upgrade
        .max_message_size(MAX_RESPONSE)
        .max_frame_size(MAX_RESPONSE)
        .max_write_buffer_size(MAX_RESPONSE + MAX_REQUEST)
        .on_upgrade(move |socket| serve_socket(socket, rx, guard, cancel))
}

async fn serve_socket(
    mut ws: WebSocket,
    mut jobs: mpsc::Receiver<Job>,
    mut guard: Guard,
    shutdown: CancellationToken,
) {
    if let Some(store) = &guard.store {
        if store
            .audit("connect", &guard.id, "device-credential", "ok")
            .is_err()
        {
            return;
        }
    }
    guard.established = true;
    let mut heartbeat = interval(Duration::from_secs(5));
    let mut last = Instant::now();
    let mut request_id = 0u64;
    loop {
        tokio::select! {
            _=shutdown.cancelled()=>break,
            _=heartbeat.tick()=>{
                if last.elapsed()>Duration::from_secs(15) {break;}
                if !matches!(timeout(Duration::from_secs(2),ws.send(Message::Ping(vec![].into()))).await,Ok(Ok(()))) {break;}
            },
            incoming=ws.recv()=>match incoming {
                Some(Ok(Message::Pong(_)|Message::Ping(_)))=>last=Instant::now(),
                _=>break,
            },
            job=jobs.recv()=>{
                let Some(job)=job else {break};
                if job.reply.is_closed() {continue;}
                request_id=match request_id.checked_add(1) {Some(id)=>id,None=>break};
                let msg=match serde_json::to_string(&ReadRequest{id:request_id,path:job.path}) {Ok(msg)=>msg,Err(_)=>break};
                if !matches!(timeout(Duration::from_secs(2),ws.send(Message::Text(msg.into()))).await,Ok(Ok(()))) {break;}
                let receive=async {
                    loop {
                        match ws.recv().await {
                            Some(Ok(Message::Text(text)))=>return serde_json::from_str::<ReadResponse>(&text).ok().filter(|r|r.id==request_id),
                            Some(Ok(Message::Ping(_)|Message::Pong(_)))=>{},
                            _=>return None,
                        }
                    }
                };
                let response=tokio::select!{
                    _=shutdown.cancelled()=>None,
                    value=timeout(Duration::from_secs(7),receive)=>value.ok().flatten(),
                };
                let Some(response)=response else {break};
                last=Instant::now();
                let _=job.reply.send(response.result);
            }
        }
    }
    // Drop socket rather than wait indefinitely for an uncooperative peer.
}
