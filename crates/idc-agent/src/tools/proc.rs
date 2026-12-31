//! Сессии процессов и инструменты `idc_run`, `idc_process_output`, `idc_process_input`,
//! `idc_kill`, `idc_list_sessions`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use futures::future::BoxFuture;
use idc_core::args::{arg_bool, arg_str, arg_str_opt, arg_u64};
use idc_core::audit::sanitize;
use idc_core::error::{IdcError, Result};
use idc_core::ids::new_id;
use idc_core::tool::{validate_args, ToolSpec};
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use crate::ctx::ToolCtx;
use crate::proc::manager::ProcHandle;
use crate::proc::ring::Ring;
use crate::proc::spool::{Spool, SpoolQuota};
use crate::tools::{Registry, Tool};

/// Кольцевой буфер на каждый поток.
const RING_BYTES: usize = 256 * 1024;
/// Лимит spool-файла на поток.
const SPOOL_BYTES: u64 = 64 * 1024 * 1024;
/// Сколько живёт завершённая сессия.
const SESSION_TTL: Duration = Duration::from_secs(30 * 60);
/// Сколько ждём завершения потоков чтения после выхода процесса.
const READER_JOIN_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TIMEOUT_MS: u64 = 30_000;
const MAX_TIMEOUT_MS: u64 = 600_000;
const DEFAULT_OUTPUT_BYTES: u64 = 64 * 1024;
const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;
const DEFAULT_GRACE_MS: u64 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    Stdout,
    Stderr,
}

pub struct StreamSlice {
    pub data: Vec<u8>,
    pub next_offset: u64,
    pub dropped_from: Option<u64>,
    pub dropped_to: Option<u64>,
}

/// Поток вывода: кольцевой буфер последних байт и полный лог в spool-файле.
pub struct Stream {
    ring: Ring,
    spool: Option<Spool>,
    done: Arc<AtomicBool>,
}

impl Stream {
    fn new(spool: Option<Spool>, ring_bytes: usize) -> Self {
        Self {
            ring: Ring::new(ring_bytes),
            spool,
            done: Arc::new(AtomicBool::new(false)),
        }
    }

    fn push(&mut self, data: &[u8]) {
        self.ring.push(data);
        if let Some(s) = &mut self.spool {
            let _ = s.append(data);
        }
    }

    fn read(&self, offset: u64, max: usize) -> StreamSlice {
        let ring_start = self.ring.start();
        if offset >= ring_start {
            let s = self.ring.read_from(offset, max);
            return StreamSlice {
                data: s.data,
                next_offset: s.next_offset,
                dropped_from: s.dropped_from,
                dropped_to: s.dropped_to,
            };
        }
        if let Some(spool) = &self.spool {
            if offset < spool.written() {
                let data = spool.read_from(offset, max).unwrap_or_default();
                let next_offset = offset + data.len() as u64;
                return StreamSlice {
                    data,
                    next_offset,
                    dropped_from: None,
                    dropped_to: None,
                };
            }
        }
        let spool_written = self.spool.as_ref().map(|s| s.written()).unwrap_or(0);
        let avail = ring_start.max(spool_written);
        let s = self.ring.read_from(avail, max);
        StreamSlice {
            data: s.data,
            next_offset: s.next_offset,
            dropped_from: Some(offset),
            dropped_to: Some(avail),
        }
    }

    fn tail(&self, max: usize) -> (String, u64, bool) {
        let total = self.ring.written();
        let offset = total.saturating_sub(max as u64);
        let s = self.read(offset, max);
        (decode_output(&s.data), s.next_offset, offset > 0)
    }

    fn remove_spool(&mut self) {
        if let Some(s) = &mut self.spool {
            s.remove();
        }
        self.spool = None;
    }
}

fn pump<R: Read + Send + 'static>(
    reader: Option<R>,
    stream: &Arc<Mutex<Stream>>,
) -> std::io::Result<()> {
    let Some(mut reader) = reader else {
        mark_done(stream);
        return Ok(());
    };
    let done = stream.lock().unwrap().done.clone();
    let stream = stream.clone();
    std::thread::Builder::new().spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Ok(mut s) = stream.lock() {
                        s.push(&buf[..n]);
                    }
                }
                Err(_) => break,
            }
        }
        done.store(true, Ordering::SeqCst);
    })?;
    Ok(())
}

pub struct Session {
    pub id: String,
    pub device_id: String,
    pub client_id: String,
    /// Команда для списка сессий: только очищенный текст, без секретов.
    pub command_display: String,
    pub started: Instant,
    pub finished: Option<Instant>,
    pub exit_code: Option<i32>,
    handle: Option<ProcHandle>,
    stdin: Option<ChildStdin>,
    stdout: Arc<Mutex<Stream>>,
    stderr: Arc<Mutex<Stream>>,
}

impl Session {
    pub fn is_running(&self) -> bool {
        self.finished.is_none()
    }

    pub fn seconds(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    /// Проверяет завершение процесса; при завершении фиксирует код выхода.
    pub fn poll(&mut self) -> bool {
        if self.finished.is_some() {
            return true;
        }
        let exited = match self.handle.as_mut() {
            Some(h) => h.try_exit().ok().flatten(),
            None => Some(-1),
        };
        match exited {
            Some(code) => {
                self.finalize(Some(code));
                true
            }
            None => false,
        }
    }

    fn finalize(&mut self, code: Option<i32>) {
        let deadline = Instant::now() + READER_JOIN_TIMEOUT;
        for stream in [&self.stdout, &self.stderr] {
            let done = stream.lock().ok().map(|s| s.done.clone());
            if let Some(done) = done {
                while !done.load(Ordering::SeqCst) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
        self.exit_code = code;
        self.finished = Some(Instant::now());
        self.handle = None;
        self.stdin = None;
    }

    /// Останавливает всю группу процессов.
    pub fn terminate(&mut self, grace: Duration) -> Result<Option<i32>> {
        if self.finished.is_some() {
            return Ok(self.exit_code);
        }
        let code = match self.handle.as_mut() {
            Some(handle) => handle
                .terminate(grace)
                .map_err(|e| IdcError::Io(format!("stop process group: {e}")))?,
            None => None,
        };
        self.finalize(code);
        Ok(code)
    }

    pub fn write_stdin(&mut self, data: &[u8]) -> Result<()> {
        if self.finished.is_some() {
            return Err(IdcError::Conflict("process is not running".into()));
        }
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| IdcError::Conflict("stdin is closed".into()))?;
        stdin
            .write_all(data)
            .map_err(|e| IdcError::Io(e.to_string()))?;
        stdin.flush().map_err(|e| IdcError::Io(e.to_string()))?;
        Ok(())
    }

    pub fn read(&self, kind: StreamKind, offset: u64, max: usize) -> Result<StreamSlice> {
        let stream = match kind {
            StreamKind::Stdout => &self.stdout,
            StreamKind::Stderr => &self.stderr,
        };
        let guard = stream
            .lock()
            .map_err(|_| IdcError::Internal("stream lock poisoned".into()))?;
        Ok(guard.read(offset, max))
    }

    fn tail(&self, kind: StreamKind, max: usize) -> (String, u64, bool) {
        let stream = match kind {
            StreamKind::Stdout => &self.stdout,
            StreamKind::Stderr => &self.stderr,
        };
        match stream.lock() {
            Ok(s) => s.tail(max),
            Err(_) => (String::new(), 0, false),
        }
    }

    fn discard(&mut self) {
        if let Err(error) = self.terminate(Duration::ZERO) {
            tracing::warn!(%error, "failed to stop unregistered process group");
        }
        self.remove_spools();
    }

    fn remove_spools(&mut self) {
        if let Ok(mut s) = self.stdout.lock() {
            s.remove_spool();
        }
        if let Ok(mut s) = self.stderr.lock() {
            s.remove_spool();
        }
    }
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub session_id: String,
    pub command: String,
    pub running: bool,
    pub exit_code: Option<i32>,
    pub seconds: u64,
}

/// Пределы сессий: число сессий, память, выполняющиеся сессии и объём spool.
#[derive(Debug, Clone)]
pub struct SessionLimits {
    /// Максимальное число сессий в хранилище (выполняющихся и завершённых).
    pub max_sessions: usize,
    /// Суммарный объём кольцевых буферов, байт.
    pub max_buffer_bytes: u64,
    /// Предел одновременно выполняющихся сессий.
    pub max_running: usize,
    /// Суммарный лимит spool-файлов всех сессий, байт.
    pub spool_total_bytes: u64,
    /// Кольцевой буфер на поток, байт.
    pub ring_bytes: usize,
    /// Лимит spool-файла на поток, байт.
    pub spool_bytes: u64,
    /// Сколько живёт завершённая сессия.
    pub ttl: Duration,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            max_sessions: 64,
            max_buffer_bytes: 64 * 1024 * 1024,
            max_running: DEFAULT_MAX_RUNNING,
            spool_total_bytes: DEFAULT_SPOOL_TOTAL_BYTES,
            ring_bytes: RING_BYTES,
            spool_bytes: SPOOL_BYTES,
            ttl: SESSION_TTL,
        }
    }
}

/// Хранилище сессий: владелец — пара (device_id, client_id).
pub struct SessionStore {
    inner: Mutex<HashMap<String, Arc<Mutex<Session>>>>,
    limits: SessionLimits,
    spool_dir: PathBuf,
    /// Общий лимит spool-файлов всех сессий.
    spool_quota: SpoolQuota,
}

fn default_spool_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("IDC_SPOOL_DIR") {
        return PathBuf::from(dir);
    }
    match dirs::data_dir() {
        Some(d) => d.join("idc").join("spool"),
        None => std::env::temp_dir().join("idc-spool"),
    }
}

/// Предел одновременно выполняющихся сессий по умолчанию.
pub const DEFAULT_MAX_RUNNING: usize = 8;
/// Суммарный лимит spool-файлов по умолчанию.
pub const DEFAULT_SPOOL_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

impl SessionStore {
    pub fn new(max_sessions: usize, max_buffer_bytes: u64) -> Self {
        Self::with_spool_dir(max_sessions, max_buffer_bytes, default_spool_dir())
    }

    pub fn with_spool_dir(max_sessions: usize, max_buffer_bytes: u64, spool_dir: PathBuf) -> Self {
        let limits = SessionLimits {
            max_sessions,
            max_buffer_bytes,
            ..SessionLimits::default()
        };
        Self::with_limits(limits, spool_dir)
    }

    /// Конфигурация с квотами: предел выполняющихся сессий и суммарный объём spool.
    pub fn with_quotas(
        max_sessions: usize,
        max_buffer_bytes: u64,
        spool_dir: PathBuf,
        max_running: usize,
        spool_total_bytes: u64,
    ) -> Self {
        let limits = SessionLimits {
            max_sessions,
            max_buffer_bytes,
            max_running,
            spool_total_bytes,
            ..SessionLimits::default()
        };
        Self::with_limits(limits, spool_dir)
    }

    /// Полная конфигурация пределов.
    pub fn with_limits(limits: SessionLimits, spool_dir: PathBuf) -> Self {
        let mut limits = limits;
        limits.max_running = limits.max_running.max(1);
        limits.ring_bytes = limits.ring_bytes.max(1024);
        let spool_quota = SpoolQuota::new(limits.spool_total_bytes);
        Self {
            inner: Mutex::new(HashMap::new()),
            limits,
            spool_dir,
            spool_quota,
        }
    }

    pub fn limits(&self) -> &SessionLimits {
        &self.limits
    }

    pub fn max_running(&self) -> usize {
        self.limits.max_running
    }

    pub fn spool_quota(&self) -> SpoolQuota {
        self.spool_quota.clone()
    }

    pub fn spool_dir(&self) -> &Path {
        &self.spool_dir
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Arc<Mutex<Session>>>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Держит резерв под общей блокировкой до регистрации или отказа.
    /// STOP берёт ту же блокировку, поэтому видит зарегистрированный процесс.
    fn start(
        &self,
        id: String,
        cancel: &CancellationToken,
        launch: impl FnOnce() -> Result<Session>,
    ) -> Result<()> {
        let mut map = self.lock();
        let mut finished = Vec::new();
        for (id, session) in map.iter() {
            if let Ok(mut session) = session.lock() {
                session.poll();
                if let Some(time) = session.finished {
                    finished.push((time, id.clone()));
                }
            }
        }
        if map.len() - finished.len() >= self.limits.max_running {
            return Err(IdcError::TooLarge(format!(
                "too many running sessions (limit {})",
                self.limits.max_running
            )));
        }
        let per_session = (self.limits.ring_bytes as u64).saturating_mul(2);
        let capacity = (self.limits.max_sessions as u64)
            .min(self.limits.max_buffer_bytes / per_session) as usize;
        let Some(keep) = capacity.checked_sub(1) else {
            return Err(IdcError::TooLarge("no capacity for a session".into()));
        };
        let evict = map.len().saturating_sub(keep);
        if evict > finished.len() {
            return Err(IdcError::TooLarge("session storage is full".into()));
        }
        if map.contains_key(&id) {
            return Err(IdcError::Internal("duplicate session id".into()));
        }
        if cancel.is_cancelled() {
            return Err(IdcError::Cancelled("cancelled before spawn".into()));
        }

        let mut session = launch()?;
        if cancel.is_cancelled() {
            session.discard();
            return Err(IdcError::Cancelled("cancelled during spawn".into()));
        }

        finished.sort_unstable();
        let now = Instant::now();
        for (i, (time, victim)) in finished.into_iter().enumerate() {
            if i >= evict && now.saturating_duration_since(time) < self.limits.ttl {
                break;
            }
            if let Some(old) = map.remove(&victim) {
                if let Ok(mut old) = old.lock() {
                    old.remove_spools();
                }
            }
        }
        map.insert(id, Arc::new(Mutex::new(session)));
        Ok(())
    }

    /// Доступ к сессии владельца. Чужой идентификатор даёт `not_found`.
    pub fn with<R>(
        &self,
        id: &str,
        owner: (&str, &str),
        f: impl FnOnce(&mut Session) -> R,
    ) -> Result<R> {
        let arc = { self.lock().get(id).cloned() };
        let arc = arc.ok_or_else(|| IdcError::NotFound(format!("session {id}")))?;
        let mut guard = arc
            .lock()
            .map_err(|_| IdcError::Internal("session lock poisoned".into()))?;
        if guard.device_id != owner.0 || guard.client_id != owner.1 {
            return Err(IdcError::NotFound(format!("session {id}")));
        }
        Ok(f(&mut guard))
    }

    pub fn list(&self, owner: (&str, &str)) -> Vec<SessionInfo> {
        let sessions: Vec<Arc<Mutex<Session>>> = self.lock().values().cloned().collect();
        let mut out = Vec::new();
        for s in sessions {
            if let Ok(mut g) = s.lock() {
                if g.device_id == owner.0 && g.client_id == owner.1 {
                    g.poll();
                    out.push(SessionInfo {
                        session_id: g.id.clone(),
                        command: g.command_display.clone(),
                        running: g.is_running(),
                        exit_code: g.exit_code,
                        seconds: g.seconds(),
                    });
                }
            }
        }
        out.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        out
    }

    /// Удаляет завершённые сессии старше `ttl`. Возвращает число удалённых.
    pub fn evict_expired(&self, ttl: Duration) -> usize {
        let now = Instant::now();
        let mut map = self.lock();
        let ids: Vec<String> = map
            .iter()
            .filter_map(|(k, s)| {
                let guard = s.lock().ok()?;
                match guard.finished {
                    Some(t) if now.saturating_duration_since(t) >= ttl => Some(k.clone()),
                    _ => None,
                }
            })
            .collect();
        for id in &ids {
            if let Some(s) = map.remove(id) {
                if let Ok(mut g) = s.lock() {
                    g.remove_spools();
                }
            }
        }
        ids.len()
    }

    /// Останавливает все сессии: выход агента и аварийная остановка.
    pub fn kill_all(&self) -> bool {
        let sessions: Vec<Arc<Mutex<Session>>> = self.lock().values().cloned().collect();
        let mut stopped = true;
        for session in sessions {
            match session.lock() {
                Ok(mut session) => {
                    if let Err(error) = session.terminate(Duration::from_millis(DEFAULT_GRACE_MS)) {
                        tracing::warn!(%error, "failed to stop process group");
                        stopped = false;
                    }
                }
                Err(_) => {
                    tracing::warn!("failed to lock session for STOP");
                    stopped = false;
                }
            }
        }
        stopped
    }
}

/// Вывод программ. На Windows консольные программы пишут в OEM-кодировке
/// (например, cp866): если байты не UTF-8, они переводятся из CP_OEMCP.
/// Незавершённый символ UTF-8 в конце куска считается UTF-8.
pub(crate) fn decode_output(data: &[u8]) -> String {
    #[cfg(windows)]
    {
        if let Err(e) = std::str::from_utf8(data) {
            if e.error_len().is_some() {
                if let Some(s) = oem_to_string(data) {
                    return s;
                }
            }
        }
    }
    String::from_utf8_lossy(data).to_string()
}

#[cfg(windows)]
fn oem_to_string(data: &[u8]) -> Option<String> {
    use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_OEMCP};
    if data.is_empty() || data.len() > i32::MAX as usize {
        return None;
    }
    let n = unsafe {
        MultiByteToWideChar(
            CP_OEMCP,
            0,
            data.as_ptr(),
            data.len() as i32,
            std::ptr::null_mut(),
            0,
        )
    };
    if n <= 0 {
        return None;
    }
    let mut buf = vec![0u16; n as usize];
    let m = unsafe {
        MultiByteToWideChar(
            CP_OEMCP,
            0,
            data.as_ptr(),
            data.len() as i32,
            buf.as_mut_ptr(),
            n,
        )
    };
    if m <= 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..m as usize]))
}

/// Write rights handled in both Landlock modes.
#[cfg(target_os = "linux")]
const LANDLOCK_WRITE: &str = "write-file,remove-dir,remove-file,make-char,make-dir,make-reg,make-sock,make-fifo,make-block,make-sym,refer,truncate";

/// The shell, limited to changes inside `dirs` when the list is not empty.
fn confined(shell: &str, dirs: &[std::path::PathBuf], strict: bool) -> Result<Command> {
    #[cfg(not(target_os = "linux"))]
    let _ = strict;
    if dirs.is_empty() {
        return Ok(Command::new(shell));
    }
    #[cfg(target_os = "linux")]
    {
        let mut cmd = Command::new("/usr/bin/setpriv");
        cmd.args([
            "--no-new-privs",
            "--landlock-access",
            &format!(
                "fs:{LANDLOCK_WRITE}{}",
                if strict { ",read-file,read-dir" } else { "" }
            ),
        ]);
        for dir in dirs {
            cmd.arg("--landlock-rule")
                .arg(format!("path-beneath:{LANDLOCK_WRITE}:{}", dir.display()));
        }
        if strict {
            let system = [
                "/usr",
                "/bin",
                "/lib",
                "/lib32",
                "/lib64",
                "/libx32",
                "/etc",
                "/opt",
                "/proc",
                "/sys",
                "/dev",
                "/run/systemd/resolve",
                "/tmp",
            ]
            .into_iter()
            .map(std::path::Path::new)
            .filter(|p| p.is_dir());
            for dir in dirs.iter().map(|p| p.as_path()).chain(system) {
                cmd.arg("--landlock-rule")
                    .arg(format!("path-beneath:read-file,read-dir:{}", dir.display()));
            }
        }
        cmd.arg("--").arg(shell);
        Ok(cmd)
    }
    #[cfg(not(target_os = "linux"))]
    Err(IdcError::Unsupported(
        "limiting a command to folders is available on Linux only".into(),
    ))
}

fn default_shell() -> &'static str {
    #[cfg(unix)]
    {
        "sh"
    }
    #[cfg(windows)]
    {
        "cmd"
    }
}

fn owner_of(ctx: &ToolCtx) -> (String, String) {
    (ctx.device_id.clone(), ctx.client_id.clone())
}

fn object_schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false
    })
}

async fn poll_session(ctx: &ToolCtx, id: &str) -> Result<bool> {
    let sessions = ctx.sessions.clone();
    let (device, client) = owner_of(ctx);
    let id = id.to_string();
    tokio::task::spawn_blocking(move || sessions.with(&id, (&device, &client), |s| s.poll()))
        .await
        .map_err(|e| IdcError::Internal(format!("poll task: {e}")))?
}

async fn terminate_session(ctx: &ToolCtx, id: &str, grace: Duration) -> Result<Option<i32>> {
    let sessions = ctx.sessions.clone();
    let (device, client) = owner_of(ctx);
    let id = id.to_string();
    tokio::task::spawn_blocking(move || {
        sessions.with(&id, (&device, &client), |s| s.terminate(grace))
    })
    .await
    .map_err(|e| IdcError::Internal(format!("terminate task: {e}")))??
}

pub struct RunTool;

impl Tool for RunTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_run",
            description: "Run a shell command on the agent's machine as the agent's user. Waits up to timeout_ms (default 30 s, max 10 min) and returns the exit code, stdout and stderr. With background=true it returns a session_id right away; then use idc_process_output, idc_process_input and idc_kill. Every call is written to the audit log, and the agent's policy may deny it (denied in the restricted profile).",
            input_schema: object_schema(
                json!({
                    "command": {"type": "string", "description": "The command line to run."},
                    "cwd": {"type": "string", "description": "Working folder, must be inside an allowed root."},
                    "shell": {"type": "string", "description": "Shell program to use instead of the default (sh on Linux and macOS, cmd on Windows)."},
                    "timeout_ms": {"type": "integer", "description": "How long to wait, in milliseconds. Default 30000, max 600000."},
                    "background": {"type": "boolean", "description": "Start the command and return a session_id at once. Default false."}
                }),
                &["command"],
            ),
        }
    }

    fn call<'a>(
        &'a self,
        args: &'a Value,
        ctx: &'a ToolCtx,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async move {
            validate_args(&self.spec(), args)?;
            let command = arg_str(args, "command")?.to_string();
            if command.trim().is_empty() {
                return Err(IdcError::InvalidArgs("command must not be empty".into()));
            }
            let shell = arg_str_opt(args, "shell")?.map(str::to_string);
            if let Some(s) = &shell {
                if s.trim().is_empty() {
                    return Err(IdcError::InvalidArgs("shell must not be empty".into()));
                }
            }
            let timeout_ms = arg_u64(args, "timeout_ms")?
                .unwrap_or(DEFAULT_TIMEOUT_MS)
                .min(MAX_TIMEOUT_MS);
            let background = arg_bool(args, "background")?.unwrap_or(false);
            let cwd = match arg_str_opt(args, "cwd")? {
                Some(c) => {
                    let (idx, rel) = ctx.guard.locate(c)?;
                    let _dir = ctx.guard.open_dir(idx, &rel)?;
                    Some(ctx.guard.root_path(idx).join(rel))
                }
                None => None,
            };

            let session_id = new_id("s");
            let spool_dir = ctx.sessions.spool_dir().to_path_buf();
            let spool_quota = ctx.sessions.spool_quota();
            let ring_bytes = ctx.sessions.limits().ring_bytes;
            let spool_bytes = ctx.sessions.limits().spool_bytes;
            let device_id = ctx.device_id.clone();
            let client_id = ctx.client_id.clone();
            let command_display = sanitize(&command);
            let write_dirs = ctx.limits.shell_write_dirs.clone();
            let strict = ctx.limits.read_only_workspace_view;
            let sid = session_id.clone();

            let sessions = ctx.sessions.clone();
            let spawn_cancel = cancel.clone();
            let slot = session_id.clone();
            let launch = move || -> Result<Session> {
                let shell = shell.unwrap_or_else(|| default_shell().to_string());
                let mut cmd = confined(&shell, &write_dirs, strict)?;
                #[cfg(unix)]
                {
                    cmd.arg("-c").arg(&command);
                }
                #[cfg(windows)]
                {
                    // cmd разбирает строку сам: передаём её без экранирования Rust.
                    use std::os::windows::process::CommandExt;
                    let prog = cmd.get_program().to_string_lossy().to_lowercase();
                    if prog.contains("powershell") || prog.contains("pwsh") {
                        cmd.args(["-NoProfile", "-NonInteractive", "-Command"])
                            .arg(&command);
                    } else {
                        // /S: cmd снимает только внешнюю пару кавычек. Без неё команда,
                        // начинающаяся с "C:\\...", теряла бы свою первую кавычку.
                        cmd.args(["/S", "/C"]).raw_arg(format!("\"{command}\""));
                    }
                }
                cmd.stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                if let Some(c) = &cwd {
                    cmd.current_dir(c);
                }
                let mut handle = ProcHandle::spawn(&mut cmd)
                    .map_err(|e| IdcError::Io(format!("spawn failed: {e}")))?;
                let (stdin, out, err) = handle.take_stdio();
                let out_spool = Spool::create_with_quota(
                    &spool_dir,
                    &format!("{sid}.out"),
                    spool_bytes,
                    Some(spool_quota.clone()),
                )
                .ok();
                let err_spool = Spool::create_with_quota(
                    &spool_dir,
                    &format!("{sid}.err"),
                    spool_bytes,
                    Some(spool_quota),
                )
                .ok();
                let stdout = Arc::new(Mutex::new(Stream::new(out_spool, ring_bytes)));
                let stderr = Arc::new(Mutex::new(Stream::new(err_spool, ring_bytes)));
                let mut session = Session {
                    id: sid,
                    device_id,
                    client_id,
                    command_display,
                    started: Instant::now(),
                    finished: None,
                    exit_code: None,
                    handle: Some(handle),
                    stdin,
                    stdout,
                    stderr,
                };
                if let Err(e) = pump(out, &session.stdout) {
                    mark_done(&session.stdout);
                    mark_done(&session.stderr);
                    session.discard();
                    return Err(IdcError::Io(format!("stdout reader: {e}")));
                }
                if let Err(e) = pump(err, &session.stderr) {
                    mark_done(&session.stderr);
                    session.discard();
                    return Err(IdcError::Io(format!("stderr reader: {e}")));
                }
                Ok(session)
            };
            tokio::task::spawn_blocking(move || sessions.start(slot, &spawn_cancel, launch))
                .await
                .map_err(|e| IdcError::Internal(format!("spawn task: {e}")))??;

            if !background {
                let deadline = Instant::now() + Duration::from_millis(timeout_ms);
                loop {
                    if cancel.is_cancelled() {
                        terminate_session(
                            ctx,
                            &session_id,
                            Duration::from_millis(DEFAULT_GRACE_MS),
                        )
                        .await?;
                        return Err(IdcError::Cancelled("cancelled by client".into()));
                    }
                    if poll_session(ctx, &session_id).await? {
                        break;
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }

            let (device, client) = owner_of(ctx);
            let out = ctx.sessions.with(&session_id, (&device, &client), |s| {
                let (output, next_offset, truncated) =
                    s.tail(StreamKind::Stdout, DEFAULT_OUTPUT_BYTES as usize);
                let (errors, _, _) = s.tail(StreamKind::Stderr, DEFAULT_OUTPUT_BYTES as usize);
                json!({
                    "session_id": s.id,
                    "exit_code": s.exit_code,
                    "running": s.is_running(),
                    "output": output,
                    "stderr": errors,
                    "next_offset": next_offset,
                    "truncated": truncated
                })
            })?;
            Ok(out)
        })
    }
}

fn mark_done(stream: &Arc<Mutex<Stream>>) {
    if let Ok(s) = stream.lock() {
        s.done.store(true, Ordering::SeqCst);
    }
}

pub struct OutputTool;

impl Tool for OutputTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_process_output",
            description: "Read the output of a command started with idc_run background=true. Read from a byte offset to get only new output; older output is kept in a spool file, so nothing is lost while the session lives. Read-only.",
            input_schema: object_schema(
                json!({
                    "session_id": {"type": "string", "description": "Session id returned by idc_run."},
                    "stream": {"type": "string", "description": "stdout (default) or stderr."},
                    "offset": {"type": "integer", "description": "Byte offset to read from. Default 0."},
                    "max_bytes": {"type": "integer", "description": "Max bytes to return. Default 65536, max 1048576."}
                }),
                &["session_id"],
            ),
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
            let session_id = arg_str(args, "session_id")?;
            let kind = match arg_str_opt(args, "stream")?.unwrap_or("stdout") {
                "stdout" => StreamKind::Stdout,
                "stderr" => StreamKind::Stderr,
                other => {
                    return Err(IdcError::InvalidArgs(format!(
                        "stream must be stdout or stderr, got {other}"
                    )))
                }
            };
            let offset = arg_u64(args, "offset")?.unwrap_or(0);
            let max_bytes = arg_u64(args, "max_bytes")?
                .unwrap_or(DEFAULT_OUTPUT_BYTES)
                .min(MAX_OUTPUT_BYTES) as usize;
            poll_session(ctx, session_id).await?;
            let (device, client) = owner_of(ctx);
            ctx.sessions.with(session_id, (&device, &client), |s| {
                let slice = s.read(kind, offset, max_bytes)?;
                Ok::<Value, IdcError>(json!({
                    "data": decode_output(&slice.data),
                    "next_offset": slice.next_offset,
                    "dropped_from": slice.dropped_from,
                    "dropped_to": slice.dropped_to,
                    "exit_code": s.exit_code,
                    "running": s.is_running(),
                    "seconds": s.seconds()
                }))
            })?
        })
    }
}

pub struct InputTool;

impl Tool for InputTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_process_input",
            description: "Send text to the standard input of a running background session, for example to answer a prompt. Adds a newline by default.",
            input_schema: object_schema(
                json!({
                    "session_id": {"type": "string", "description": "Session id returned by idc_run."},
                    "data": {"type": "string", "description": "Text to send to the process."},
                    "add_newline": {"type": "boolean", "description": "Add a newline after the text. Default true."}
                }),
                &["session_id", "data"],
            ),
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
            let session_id = arg_str(args, "session_id")?;
            let data = arg_str(args, "data")?;
            let add_newline = arg_bool(args, "add_newline")?.unwrap_or(true);
            let mut payload = data.as_bytes().to_vec();
            if add_newline {
                payload.push(b'\n');
            }
            let (device, client) = owner_of(ctx);
            let written = ctx.sessions.with(session_id, (&device, &client), |s| {
                s.write_stdin(&payload)?;
                Ok::<usize, IdcError>(payload.len())
            })??;
            Ok(json!({ "session_id": session_id, "bytes_written": written }))
        })
    }
}

pub struct KillTool;

impl Tool for KillTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_kill",
            description: "Stop a background session and its whole process group: first gently, then by force after grace_ms. Use it when a command hangs or is no longer needed.",
            input_schema: object_schema(
                json!({
                    "session_id": {"type": "string", "description": "Session id returned by idc_run."},
                    "grace_ms": {"type": "integer", "description": "How long to wait before the forced stop, in milliseconds. Default 5000."}
                }),
                &["session_id"],
            ),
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
            let session_id = arg_str(args, "session_id")?.to_string();
            let grace = Duration::from_millis(
                arg_u64(args, "grace_ms")?
                    .unwrap_or(DEFAULT_GRACE_MS)
                    .min(MAX_TIMEOUT_MS),
            );
            let code = terminate_session(ctx, &session_id, grace).await?;
            Ok(json!({ "session_id": session_id, "exit_code": code, "stopped": true }))
        })
    }
}

pub struct ListSessionsTool;

impl Tool for ListSessionsTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_list_sessions",
            description: "List your command sessions started with idc_run, with their state. Commands are shown cleaned up, without secrets. Use it to find a lost session_id. Read-only.",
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
            let (device, client) = owner_of(ctx);
            let store = ctx.sessions.clone();
            let snapshot = tokio::task::spawn_blocking(move || store.list((&device, &client)))
                .await
                .map_err(|e| IdcError::Internal(format!("list task: {e}")))?;
            let sessions: Vec<Value> = snapshot
                .into_iter()
                .map(|s| {
                    json!({
                        "session_id": s.session_id,
                        "command": s.command,
                        "running": s.running,
                        "exit_code": s.exit_code,
                        "seconds": s.seconds
                    })
                })
                .collect();
            Ok(json!({ "sessions": sessions }))
        })
    }
}

pub fn register(r: &mut Registry) {
    r.register(Box::new(RunTool));
    r.register(Box::new(OutputTool));
    r.register(Box::new(InputTool));
    r.register(Box::new(KillTool));
    r.register(Box::new(ListSessionsTool));
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn cancellation_between_spawn_and_registration_discards_process_and_spool() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = SessionStore::with_spool_dir(1, 2 * RING_BYTES as u64, dir.path().into());
        let cancel = CancellationToken::new();
        let mut pid = None;

        let result = sessions.start("pending".into(), &cancel, || {
            let mut cmd = Command::new(default_shell());
            cmd.args(["-c", "exec sleep 5"]);
            let handle = ProcHandle::spawn(&mut cmd).unwrap();
            pid = Some(handle.id() as libc::pid_t);
            let mut spool = Spool::create_with_quota(
                dir.path(),
                "pending.out",
                1024,
                Some(sessions.spool_quota()),
            )
            .unwrap();
            assert!(spool.append(b"output").unwrap());
            assert!(sessions.spool_quota().used() > 0);
            let stdout = Arc::new(Mutex::new(Stream::new(Some(spool), RING_BYTES)));
            let stderr = Arc::new(Mutex::new(Stream::new(None, RING_BYTES)));
            mark_done(&stdout);
            mark_done(&stderr);
            cancel.cancel();

            Ok(Session {
                id: "pending".into(),
                device_id: "dev".into(),
                client_id: "cli".into(),
                command_display: String::new(),
                started: Instant::now(),
                finished: None,
                exit_code: None,
                handle: Some(handle),
                stdin: None,
                stdout,
                stderr,
            })
        });

        assert!(matches!(result, Err(IdcError::Cancelled(_))));
        assert!(sessions.is_empty());
        assert_eq!(sessions.spool_quota().used(), 0);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        assert_eq!(unsafe { libc::kill(pid.unwrap(), 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn strict_view_limits_read_rules() {
    let c = confined("sh", &["/workspace".into(), "/scratch".into()], true).unwrap();
    let args = format!("{c:?}");
    assert!(args.contains("read-file,read-dir:/usr"));
    assert!(args.contains("read-file,read-dir:/workspace"));
    assert!(!args.contains(":/home"));
    assert!(!format!(
        "{:?}",
        confined("sh", &["/workspace".into()], false).unwrap()
    )
    .contains("read-file"));
}
