//! Системные инструменты: сведения о машине, список процессов, список устройств.
//!
//! Имена файлов и пути ОС не раскрываются сверх необходимого: в ответах только
//! агрегированные сведения.

use futures::future::BoxFuture;
use idc_core::args::arg_u64;
use idc_core::error::{IdcError, Result};
use idc_core::tool::{validate_args, ToolSpec};
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use crate::ctx::ToolCtx;
use crate::tools::{Registry, Tool};

const DEFAULT_PROC_LIMIT: u64 = 50;
const MAX_PROC_LIMIT: u64 = 500;

fn hostname() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(h) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
            let h = h.trim();
            if !h.is_empty() {
                return h.to_string();
            }
        }
    }
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(h) = std::env::var(key) {
            if !h.trim().is_empty() {
                return h;
            }
        }
    }
    "unknown".to_string()
}

fn cpu_count() -> u64 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(1)
}

#[cfg(target_os = "linux")]
fn meminfo() -> (Option<u64>, Option<u64>) {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return (None, None);
    };
    let mut total = None;
    let mut avail = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .map(|kb| kb * 1024);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .map(|kb| kb * 1024);
        }
    }
    (total, avail)
}

#[cfg(not(target_os = "linux"))]
fn meminfo() -> (Option<u64>, Option<u64>) {
    (None, None)
}

#[cfg(target_os = "linux")]
fn uptime_secs() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/uptime").ok()?;
    text.split_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .map(|v| v as u64)
}

#[cfg(not(target_os = "linux"))]
fn uptime_secs() -> Option<u64> {
    None
}

pub struct SystemInfoTool;

impl Tool for SystemInfoTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_system_info",
            description: "Describe the agent's machine: OS, architecture, host name, CPU cores, memory, uptime, agent version, access profile and allowed roots. Call it first to learn what this agent can reach. Read-only.",
            input_schema: object_schema(json!({}), &[]),
        }
    }

    fn call<'a>(
        &'a self,
        args: &'a Value,
        ctx: &'a ToolCtx,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async move {
            validate_args(&self.spec(), args)?;
            let (total, avail) = meminfo();
            Ok(json!({
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "hostname": hostname(),
                "cpu_count": cpu_count(),
                "memory_total_bytes": total,
                "memory_available_bytes": avail,
                "uptime_secs": uptime_secs(),
                "agent_version": env!("CARGO_PKG_VERSION"),
                "profile": ctx.profile,
                "roots": ctx.guard.root_paths(),
                "device_id": ctx.device_id
            }))
        })
    }
}

#[derive(Clone)]
struct ProcInfo {
    pid: u64,
    name: String,
    memory_bytes: u64,
}

#[cfg(target_os = "linux")]
fn collect_processes() -> Vec<ProcInfo> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name.parse::<u64>() else {
            continue;
        };
        let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let mut proc_name = String::new();
        let mut rss_kb = 0u64;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Name:") {
                proc_name = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
            }
        }
        out.push(ProcInfo {
            pid,
            name: proc_name,
            memory_bytes: rss_kb * 1024,
        });
    }
    out
}

#[cfg(windows)]
fn collect_processes() -> Vec<ProcInfo> {
    // tasklist /FO CSV /NH: "Image Name","PID","Session Name","Session#","Mem Usage"
    let mut out = Vec::new();
    let Ok(output) = std::process::Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .output()
    else {
        return out;
    };
    let text = crate::tools::proc::decode_output(&output.stdout);
    for line in text.lines() {
        let fields: Vec<&str> = line
            .split('"')
            .filter(|s| !s.is_empty() && *s != ",")
            .collect();
        if fields.len() < 5 {
            continue;
        }
        let Ok(pid) = fields[1].parse::<u64>() else {
            continue;
        };
        let mem: u64 = fields[4]
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .unwrap_or(0);
        out.push(ProcInfo {
            pid,
            name: fields[0].to_string(),
            memory_bytes: mem * 1024,
        });
    }
    out
}

#[cfg(not(any(target_os = "linux", windows)))]
fn collect_processes() -> Vec<ProcInfo> {
    Vec::new()
}

pub struct ListProcessesTool;

impl Tool for ListProcessesTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_list_processes",
            description: "List running processes on the agent's machine, biggest memory users first. The agent's own process is always included. Read-only.",
            input_schema: object_schema(json!({ "limit": {"type": "integer", "description": "Max processes to return. Default 50, max 500."} }), &[]),
        }
    }

    fn call<'a>(
        &'a self,
        args: &'a Value,
        _ctx: &'a ToolCtx,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async move {
            validate_args(&self.spec(), args)?;
            let limit = arg_u64(args, "limit")?
                .unwrap_or(DEFAULT_PROC_LIMIT)
                .clamp(1, MAX_PROC_LIMIT) as usize;
            let mut procs = tokio::task::spawn_blocking(collect_processes)
                .await
                .map_err(|e| IdcError::Internal(format!("proc task: {e}")))?;
            procs.sort_by(|a, b| b.memory_bytes.cmp(&a.memory_bytes).then(a.pid.cmp(&b.pid)));
            procs.truncate(limit);

            let me = std::process::id() as u64;
            if !procs.iter().any(|p| p.pid == me) {
                // Собственный процесс агента должен присутствовать всегда.
                let own = tokio::task::spawn_blocking(move || {
                    collect_processes().into_iter().find(|p| p.pid == me)
                })
                .await
                .map_err(|e| IdcError::Internal(format!("proc task: {e}")))?;
                if let Some(own) = own {
                    if procs.len() == limit {
                        procs.pop();
                    }
                    procs.push(own);
                }
            }

            let list: Vec<Value> = procs
                .into_iter()
                .map(|p| json!({ "pid": p.pid, "name": p.name, "memory_bytes": p.memory_bytes }))
                .collect();
            Ok(json!({ "processes": list }))
        })
    }
}

pub struct ListDevicesTool;

impl Tool for ListDevicesTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_list_devices",
            description: "List the devices this agent serves. A local agent reports one device: this machine. Read-only.",
            input_schema: object_schema(json!({}), &[]),
        }
    }

    fn call<'a>(
        &'a self,
        args: &'a Value,
        ctx: &'a ToolCtx,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async move {
            validate_args(&self.spec(), args)?;
            Ok(json!({
                "devices": [{
                    "device_id": ctx.device_id,
                    "name": hostname(),
                    "online": true,
                    "platform": format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
                    "profile": ctx.profile
                }]
            }))
        })
    }
}

fn object_schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false
    })
}

pub fn register(r: &mut Registry) {
    r.register(Box::new(SystemInfoTool));
    r.register(Box::new(ListProcessesTool));
    r.register(Box::new(ListDevicesTool));
}
