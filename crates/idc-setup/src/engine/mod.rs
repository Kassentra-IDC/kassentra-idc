//! Blocking platform operations run on a dedicated worker.
#![allow(dead_code)] // The separate UI worktree wires create() into main.
use crate::api::{ErrorKind::*, *};
use idc_device::{pairing, platform};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::Sender,
        Arc,
    },
    thread,
    time::Duration,
};
mod download;
pub(crate) use download::{ADB, SIZE};
#[cfg(windows)]
mod windows;
#[cfg(any(windows, test))]
mod windows_common;
#[cfg(windows)]
use windows as os;
#[cfg(unix)]
mod linux;
#[cfg(unix)]
use linux as os;
#[cfg(test)]
mod tests;

const PAYLOAD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/payload"));
fn hash(bytes: &[u8]) -> String {
    pairing::hex(&Sha256::digest(bytes))
}
fn version(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty() && s.len() <= 100 && !s.chars().any(char::is_control)).then(|| s.into())
}
fn normalize(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase();
    let s = s.strip_suffix('/').unwrap_or(&s);
    let host = s.strip_prefix("https://").unwrap_or(s);
    if host
        .split('.')
        .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        return None;
    }
    let origin = pairing::parse_origin(&format!("https://{host}"))?;
    (reqwest::Url::parse(&origin).ok()?.host_str() == Some(host)).then_some(origin)
}
fn valid(p: &Plan) -> bool {
    (1..=2).contains(&p.servers.len())
        && p.servers.iter().all(|s| normalize(s).as_ref() == Some(s))
        && p.servers.windows(2).all(|w| w[0] != w[1])
        && p.components.contains(&ComponentId::Service)
        && p.components.iter().enumerate().all(|(i, c)| {
            !p.components[..i].contains(c) && (cfg!(windows) || *c != ComponentId::Ssh)
        })
        && os::valid_key(p)
}
#[derive(Debug)]
struct Failure {
    kind: ErrorKind,
    step: String,
    code: Option<i32>,
    ssh: bool,
}
type Result<T> = std::result::Result<T, Failure>;
impl Failure {
    fn exit(kind: ErrorKind, step: impl Into<String>, code: Option<i32>) -> Self {
        Self {
            kind,
            step: step.into(),
            code,
            ssh: false,
        }
    }
    fn at(mut self, step: impl Into<String>) -> Self {
        self.step = step.into();
        self
    }
    fn file(path: &Path, e: io::Error) -> Self {
        let name = path.file_name().and_then(|v| v.to_str()).unwrap_or("файл");
        Self::from(e).at(name)
    }
    fn after_install(mut self) -> Self {
        self.ssh = true;
        self
    }
    fn should_rollback(&self) -> bool {
        !self.ssh && !matches!(self.kind, PairingExpired | AdminRefused)
    }
    fn detail(&self) -> String {
        let prefix = if self.ssh {
            "служба установлена; SSH: "
        } else {
            ""
        };
        let suffix = self.code.map(|n| format!(": код {n}")).unwrap_or_default();
        format!("{prefix}{}{suffix}", self.step)
    }
}
impl From<ErrorKind> for Failure {
    fn from(kind: ErrorKind) -> Self {
        let text = match kind {
            DeviceBusy => "DEVICE_BUSY",
            Network => "нет ответа от сервера",
            Checksum => "не совпала контрольная сумма",
            Disk => "ошибка работы с файлом",
            Permission => "доступ запрещён",
            AdminRefused => "отказ в повышении прав",
            ServiceDidNotStart => "служба не запустилась",
            PairingExpired => "истекло время подтверждения привязки",
            Cancelled => "операция отменена",
            Other => "ошибка установки",
        };
        Self::exit(kind, text, None)
    }
}
impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        let kind = if e.kind() == io::ErrorKind::PermissionDenied {
            Permission
        } else {
            Disk
        };
        Self {
            code: e.raw_os_error(),
            ..kind.into()
        }
    }
}
// Only fixed operation labels and numeric codes cross the logging boundary.
fn output(c: &mut Command, step: &str) -> Result<std::process::Output> {
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(c, 0);
    c.stdin(Stdio::null())
        .output()
        .map_err(|e| Failure::from(e).at(step))
}
fn checked(c: &mut Command, step: &str, kind: ErrorKind) -> Result<std::process::Output> {
    let out = output(c, step)?;
    if !out.status.success() {
        return Err(Failure::exit(kind, step, out.status.code()));
    }
    Ok(out)
}
fn client(seconds: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(seconds))
        .build()
        .map_err(|_| Network.into())
}
async fn probe(origin: &str) -> Result<ServerCheck> {
    let client = client(8)?;
    probe_with(&client, origin).await
}
async fn probe_with(client: &reqwest::Client, origin: &str) -> Result<ServerCheck> {
    // An empty object cannot register a pending device.
    let r = client
        .post(format!("{origin}/device-pair/request"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .map_err(|_| Network)?;
    if r.status() != 400 {
        return Ok(ServerCheck::NotKassentra);
    }
    if response(r).await? != json!({"error":"linux_read_denied"}) {
        return Ok(ServerCheck::NotKassentra);
    }
    let r = client
        .get(format!("{origin}/.well-known/oauth-protected-resource"))
        .send()
        .await
        .map_err(|_| Network)?;
    if r.status() != 200 {
        return Ok(ServerCheck::NotKassentra);
    }
    let metadata = response(r).await?;
    Ok(if metadata_matches(origin, &metadata) {
        ServerCheck::Ok
    } else {
        ServerCheck::NotKassentra
    })
}
fn metadata_matches(origin: &str, metadata: &Value) -> bool {
    metadata.get("resource").and_then(Value::as_str) == Some(&format!("{origin}/mcp"))
        && metadata
            .get("authorization_servers")
            .and_then(Value::as_array)
            .is_some_and(|servers| servers.len() == 1 && servers[0].as_str() == Some(origin))
}
async fn response(mut r: reqwest::Response) -> Result<Value> {
    let mut body = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|_| Network)? {
        if body.len() + chunk.len() > 4096 {
            return Ok(Value::Null);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&body).unwrap_or(Value::Null))
}
fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}
#[derive(Clone, Copy)]
struct Setup {
    payload: &'static [u8],
    digest: &'static str,
}
pub fn create() -> Box<dyn Engine> {
    #[cfg(windows)]
    windows::dispatch();
    Box::new(Setup {
        payload: PAYLOAD,
        digest: env!("SETUP_HASH"),
    })
}
struct Stop(Arc<AtomicBool>);
impl Cancel for Stop {
    fn cancel(&self) {
        self.0.store(true, Ordering::Release)
    }
}
struct Job {
    setup: Setup,
    tx: Sender<Event>,
    wake: Box<dyn Fn() + Send + Sync>,
    stop: Arc<AtomicBool>,
    conf: PathBuf,
    state: PathBuf,
    lib: PathBuf,
    rolled_back: bool,
    changed: bool,
    committed: bool,
    lock: Option<fs::File>,
    journal: Option<fs::File>,
    #[cfg(unix)]
    adb_backup: Vec<download::SavedFile>,
}
impl Engine for Setup {
    fn detect(&self) -> Detected {
        let (conf, _, lib) = platform::app_dirs();
        let installed = os::installed(&lib);
        let mut d = Detected {
            os_name: std::env::consts::OS.into(),
            install_dir: lib.clone(),
            installed_version: fs::read_to_string(lib.join("VERSION"))
                .ok()
                .and_then(|s| version(&s))
                .or_else(|| installed.then(|| "unknown".into())),
            // After a rollback both copies are the same: there is nothing to return to.
            can_roll_back: os::installed(&lib.join("previous"))
                && fs::read(lib.join("previous/VERSION")).ok()
                    != fs::read(lib.join("VERSION")).ok(),
            servers: if conf.join("server").is_file() {
                pairing::server_origins(&conf).unwrap_or_default()
            } else {
                vec![]
            },
            components: vec![Component {
                id: ComponentId::Service,
                required: true,
                size_bytes: Some(self.payload.len() as u64),
                source: Source::Bundled,
                needs_admin: false,
                installed,
            }],
            blockers: vec![],
        };
        if !platform::ordinary_user() {
            d.blockers.push(Blocker::RunAsOrdinaryUser)
        }
        if self.payload.is_empty() {
            d.blockers.push(Blocker::PayloadMissing)
        }
        os::detect(&mut d);
        d
    }
    fn check_server(&self, address: &str, reply: Sender<(String, ServerCheck)>) {
        let raw = address.to_owned();
        thread::spawn(move || {
            let result = match normalize(&raw) {
                None => (raw, ServerCheck::BadAddress),
                Some(origin) => {
                    let status = runtime()
                        .ok()
                        .and_then(|rt| rt.block_on(probe(&origin)).ok())
                        .unwrap_or(ServerCheck::Unreachable);
                    (origin, status)
                }
            };
            let _ = reply.send(result);
        });
    }
    fn start(
        &self,
        action: Action,
        plan: Plan,
        tx: Sender<Event>,
        wake: Box<dyn Fn() + Send + Sync>,
    ) -> Box<dyn Cancel> {
        let stop = Arc::new(AtomicBool::new(false));
        let (conf, state, lib) = platform::app_dirs();
        let mut job = Job {
            setup: *self,
            tx,
            wake,
            stop: stop.clone(),
            conf,
            state,
            lib,
            rolled_back: false,
            changed: false,
            committed: false,
            lock: None,
            journal: None,
            #[cfg(unix)]
            adb_backup: vec![],
        };
        thread::spawn(move || {
            let result = runtime()
                .map_err(Failure::from)
                .and_then(|rt| rt.block_on(job.run(action, &plan)));
            match result {
                Ok(()) => {
                    job.log("Готово");
                    job.send(Event::Progress(1.));
                    job.send(Event::Finished)
                }
                Err(failure) => {
                    let kind = failure.kind;
                    let detail = failure.detail();
                    job.log(&detail);
                    job.send(Event::Failed {
                        kind,
                        detail,
                        rolled_back: job.rolled_back,
                    })
                }
            }
        });
        Box::new(Stop(stop))
    }
    fn log_file(&self) -> Option<PathBuf> {
        Some(platform::app_dirs().1.join("setup.log"))
    }
}

fn reject_link(path: &Path) -> Result<()> {
    let meta = match path.symlink_metadata() {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        {
            return Err(Permission.into());
        }
    }
    if meta.is_symlink() {
        return Err(Permission.into());
    }
    Ok(())
}
fn remove(p: impl AsRef<Path>) -> Result<()> {
    let path = p.as_ref();
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r.map_err(|e| Failure::file(path, e)),
    }
}
fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension(pairing::uuid4(&mut pairing::OsRandom).map_err(|_| Disk)?);
    let mut f = fs::File::create_new(&tmp).map_err(|e| Failure::file(path, e))?;
    let result = (|| {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result.map_err(|e| Failure::file(path, e))
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> Result<Self> {
        let dir =
            std::env::temp_dir().join(pairing::uuid4(&mut pairing::OsRandom).map_err(|_| Disk)?);
        let b = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(&dir)?;
        Ok(Self(dir))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Job {
    fn send(&self, e: Event) {
        let _ = self.tx.send(e);
        (self.wake)()
    }
    fn log(&self, s: &str) {
        if let Some(mut f) = self.journal.as_ref() {
            let _ = writeln!(f, "{s}");
        }
        self.send(Event::Log(s.into()))
    }
    fn stage(&self, s: Stage, p: f32) {
        self.send(Event::Stage(s));
        self.send(Event::Progress(p));
        self.log(match s {
            Stage::Prepare => "Подготовка",
            Stage::Download => "Получение компонентов",
            Stage::Install => "Установка",
            Stage::Start => "Запуск службы",
            Stage::Pair => "Привязка",
            Stage::Verify => "Проверка установки",
        })
    }
    fn check(&self) -> Result<()> {
        if self.stop.load(Ordering::Acquire) {
            Err(Cancelled.into())
        } else {
            Ok(())
        }
    }
    async fn run(&mut self, action: Action, p: &Plan) -> Result<()> {
        if !platform::ordinary_user() || !self.lib.is_absolute() {
            return Err(Permission.into());
        }
        for path in [
            &self.lib,
            &self.state,
            &self.conf,
            &self.lib.join("previous"),
            &self.lib.join("scripts"),
            &self.lib.join("platform-tools"),
        ] {
            reject_link(path)?;
        }
        platform::private_dir_checked(&self.state)?;
        self.lock = Some(lock_file(&self.state.join("setup.lock"))?);
        let journal = self.state.join("setup.log");
        replace(&journal, b"")?;
        self.journal = Some(fs::OpenOptions::new().append(true).open(journal)?);
        self.stage(Stage::Prepare, 0.);
        self.check()?;
        if let Action::Uninstall { forget } = action {
            os::uninstall(self)?;
            if forget {
                for name in ["identity.json", "server", "service-token"] {
                    remove(self.conf.join(name))?
                }
            }
            return Ok(());
        }
        let temp = Temp::new()?;
        if action == Action::RollBack {
            return os::rollback(self, &temp.0);
        }
        if !valid(p) || !self.setup.detect().blockers.is_empty() {
            return Err(Failure::from(Other).at("Проверка плана и требований установки"));
        }
        if hash(self.setup.payload) != self.setup.digest {
            return Err(Failure::from(Checksum).at("Проверка SHA-256 комплекта"));
        }
        self.stage(Stage::Download, 0.1);
        tokio::select! {
            res=os::prepare(self,p,&temp.0)=>res?,
            _=async{while self.check().is_ok(){tokio::time::sleep(Duration::from_millis(150)).await}}=>return Err(Cancelled.into()),
        }
        self.check()?;
        platform::private_dir_checked(&self.conf)?;
        let server = self.conf.join("server");
        reject_link(&server)?;
        let old = if server.try_exists()? {
            Some(fs::read(&server).map_err(|e| Failure::file(&server, e))?)
        } else {
            None
        };
        let servers = p.servers.join("\n") + "\n";
        // shift::servers forwards a legacy service token to every configured origin.
        if self.conf.join("service-token").try_exists()?
            && pairing::server_origins(&self.conf).ok().as_ref() != Some(&p.servers)
        {
            return Err(
                Failure::from(Permission).at("Смена серверов запрещена при наличии service-token")
            );
        }
        let path = self.conf.join("identity.json");
        reject_link(&path)?;
        let existed = path.try_exists()?;
        let id = if existed {
            pairing::load(&path)
        } else {
            pairing::prepare(&path)
        }
        .map_err(|e| {
            Failure::exit(
                Disk,
                "identity.json",
                e.downcast_ref::<io::Error>()
                    .and_then(io::Error::raw_os_error),
            )
        })?;
        let had = os::installed(&self.lib);
        let result = self.install(p, &id, &temp.0, &servers).await;
        if let Err(failure) = &result {
            if !failure.should_rollback() || self.committed {
                return result;
            }
            #[cfg(unix)]
            let restored = !self.adb_backup.is_empty();
            #[cfg(unix)]
            if let Err(e) = download::restore(std::mem::take(&mut self.adb_backup)) {
                self.log(&format!("ADB: {}", e.detail()));
            }
            if let Some(bytes) = &old {
                replace(&server, bytes)?
            } else {
                remove(&server)?
            }
            #[cfg(windows)]
            let restored = false;
            if self.rolled_back && (restored || old.as_deref() != Some(servers.as_bytes())) {
                os::start(self, true, true)?;
            }
            if self.changed {
                let had = had || (cfg!(windows) && self.lib.join("previous/task.xml").is_file());
                let undone = if had {
                    os::rollback(self, &temp.0)
                } else {
                    os::uninstall(self)
                };
                match undone {
                    Ok(()) => self.rolled_back = had,
                    // Both causes stay in the journal; the first one is shown.
                    Err(undo) => self.log(&format!("Возврат прежней версии: {}", undo.detail())),
                }
            }
            if !existed {
                remove(path)?
            }
        }
        result
    }
    async fn install(
        &mut self,
        p: &Plan,
        id: &pairing::Identity,
        tmp: &Path,
        servers: &str,
    ) -> Result<()> {
        let mut pending = vec![];
        for origin in &p.servers {
            self.check()?;
            self.log(&format!("Сервер {origin}"));
            if !is_service(origin).await? {
                return Err(Failure::from(Network).at("Сервер не распознан как Kassentra IDC"));
            }
            if !paired(id, origin).await? {
                pending.push(origin.clone())
            }
        }
        self.stage(Stage::Install, 0.3);
        self.check()?;
        replace(&self.conf.join("server"), servers.as_bytes())?;
        os::install(self, tmp, !pending.is_empty())?;
        self.stage(Stage::Pair, 0.6);
        self.check()?;
        if !pending.is_empty() {
            request_pairing(id, &pending).await?;
            self.send(Event::PairingCode(PairingCode {
                short: pairing::short_code(id),
                full: id.code.clone(),
            }));
            let wait = async {
                let mut done = vec![false; pending.len()];
                loop {
                    self.send(Event::PairingServers(
                        pending.iter().cloned().zip(done.iter().copied()).collect(),
                    ));
                    if done.iter().all(|&ok| ok) {
                        return Ok::<_, Failure>(());
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    for (origin, ok) in pending.iter().zip(&mut done) {
                        self.check()?;
                        *ok = *ok || matches!(paired(id, origin).await, Ok(true));
                    }
                }
            };
            match tokio::time::timeout(Duration::from_secs(600), wait).await {
                Ok(r) => r?,
                Err(_) => {
                    self.committed = true;
                    os::start(self, true, false)?;
                    os::persist(self, p, tmp)?;
                    return Err(PairingExpired.into());
                }
            }
        }
        self.check()?;
        self.send(Event::Paired);
        self.stage(Stage::Start, 0.8);
        self.check()?;
        os::start(self, !pending.is_empty(), true)?;
        self.stage(Stage::Verify, 0.95);
        self.check()?;
        os::persist(self, p, tmp)?;
        self.committed = true;
        os::finish(self, p, tmp).map_err(Failure::after_install)
    }
}
/// LockFileEx needs a handle with read or write access: an append-only one is refused on Windows.
fn lock_file(path: &Path) -> Result<fs::File> {
    let file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(|e| Failure::file(path, e))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => {
            Err(Failure::from(Other).at("Мастер установки уже запущен в другом окне"))
        }
        Err(fs::TryLockError::Error(e)) => Err(Failure::file(path, e)),
    }
}
#[cfg(test)]
static FIXTURE_APPROVED: AtomicBool = AtomicBool::new(false);
async fn request_pairing(id: &pairing::Identity, origins: &[String]) -> Result<()> {
    #[cfg(test)]
    if origins == ["https://pending.invalid"] {
        FIXTURE_APPROVED.store(true, Ordering::Release);
        return Ok(());
    }
    pairing::request(id, origins, None)
        .await
        .map_err(|_| Failure::from(Network).at("Запрос привязки /device-pair/request"))
}
async fn is_service(origin: &str) -> Result<bool> {
    #[cfg(test)]
    if matches!(
        origin,
        "https://fixture.invalid" | "https://pending.invalid"
    ) {
        return Ok(true);
    }
    Ok(probe(origin).await? == ServerCheck::Ok)
}
async fn paired(id: &pairing::Identity, origin: &str) -> Result<bool> {
    #[cfg(test)]
    if origin == "https://fixture.invalid" {
        return Ok(true);
    }
    #[cfg(test)]
    if origin == "https://pending.invalid" {
        return Ok(FIXTURE_APPROVED.load(Ordering::Acquire));
    }
    // No X-IDC-Wait: the service's long poll can take 25 seconds.
    let r = client(8)?
        .post(format!("{origin}/device-agent/grant"))
        .json(&json!({"device_id":id.device_id,"token":id.credential}))
        .send()
        .await
        .map_err(|_| Failure::from(Network).at("Нет ответа /device-agent/grant"))?;
    grant(r.status().as_u16(), &response(r).await?)
}
fn grant(status: u16, body: &Value) -> Result<bool> {
    match status {
        200 if body
            .get("grant_until")
            .is_some_and(|v| v.is_null() || v.as_u64().is_some_and(|n| n > 0)) =>
        {
            Ok(true)
        }
        401 if body == &json!({"error":"unauthorized"}) => Ok(false),
        _ => Err(Failure::exit(
            Network,
            "Проверка привязки /device-agent/grant",
            Some(status.into()),
        )),
    }
}
