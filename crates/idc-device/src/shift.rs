//! Shift loop (Codex). Mirrors scripts/idc-device.py: wait for owner grant, serve one shift
//! through one persistent `idc-agent mcp` process, follow extensions without restart, close on
//! revoke/expiry/STOP, several servers at once.
use crate::{
    bridge::{options, Bridge, Outbox},
    pairing::sha256_hex as sha256,
    platform::private_dir_checked as private_dir,
    terminal::{stop_generation, TerminalAgent},
    transport::{fatal, now, HttpsQueue, Result, TransportError},
};
use anyhow::ensure;
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{sync::watch, task::JoinSet, time::sleep};
use TransportError::{Fatal, Retryable};

pub fn server_origins(value: &str) -> anyhow::Result<Vec<String>> {
    let mut out = Vec::new();
    for origin in value.split_whitespace() {
        let addr = origin
            .strip_prefix("https://")
            .ok_or_else(|| anyhow::anyhow!("invalid server origin"))?;
        let (name, port) = addr
            .split_once(':')
            .map_or((addr, None), |(s, p)| (s, Some(p)));
        ensure!(
            (1..=253).contains(&name.len())
                && name
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".-".contains(&c))
                && port.is_none_or(
                    |p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit())
                ),
            "invalid server origin"
        );
        if !out.iter().any(|v| v == origin) {
            out.push(origin.to_owned())
        }
    }
    ensure!((1..=4).contains(&out.len()), "1..4 servers");
    Ok(out)
}
#[derive(Clone)]
pub struct Config {
    pub agent: PathBuf,
    pub workspace: PathBuf,
    pub state_dir: PathBuf,
    pub scripts: PathBuf,
    pub adb: Option<PathBuf>,
    pub gradle: Option<PathBuf>,
    pub java_home: Option<PathBuf>,
    pub limits: Limits,
}
/// C421: limits the owner keeps on the computer itself, in ~/.config/kassentra-idc/limits.json, for
/// example {"readonly":true,"max_hours":4}. No server can widen them.
#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub readonly: bool,
    pub read_only_workspace_view: bool,
    pub max_hours: Option<u8>,
}
impl Limits {
    fn load(home: &Path) -> Self {
        match fs::read(home.join(".config/kassentra-idc/limits.json")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            // A damaged file must not silently lift the limit.
            other => other
                .ok()
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .unwrap_or(Self {
                    readonly: true,
                    read_only_workspace_view: false,
                    max_hours: None,
                }),
        }
    }
}
fn dirs(p: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<_> = fs::read_dir(p)
        .into_iter()
        .flatten()
        .flatten()
        .map(|f| f.path())
        .filter(|p| p.is_dir())
        .collect();
    paths.sort();
    paths
}
impl Config {
    pub fn new(lib: &Path, state: &Path, home: &Path) -> Self {
        let agent = crate::platform::agent_binary(lib);
        // C379: an owner may point the AI workspace elsewhere with ~/.config/kassentra-idc/workspace (one absolute
        // path); everyone else gets ~/idc-workspace. No path of the author is built in.
        let workspace = owner_path(home, "workspace").unwrap_or_else(|| home.join("idc-workspace"));
        let cache = home.join(".gradle");
        let java_home = ["21", "17"].into_iter().find_map(|ver| {
            dirs(&cache.join("jdks")).into_iter().find(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().contains(ver))
                    && p.join("bin/java").is_file()
            })
        });
        let gradle = dirs(&cache.join("wrapper/dists"))
            .into_iter()
            .filter(|p| p.to_string_lossy().ends_with("-bin"))
            .flat_map(|p| dirs(&p))
            .flat_map(|p| dirs(&p))
            .filter_map(|p| {
                let v = p
                    .file_name()?
                    .to_str()?
                    .strip_prefix("gradle-")?
                    .split('.')
                    .map(str::parse::<u32>)
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .ok()?;
                let bin = p.join("bin/gradle");
                bin.is_file().then_some((v.first() == Some(&8), v, bin))
            })
            .max()
            .map(|x| x.2);
        let local = crate::platform::local_app_data();
        let adb = owner_path(home, "adb").filter(|p| p.is_file()).or_else(|| {
            adb_candidates(cfg!(windows), lib, home, local.as_deref())
                .into_iter()
                .find(|p| p.is_file())
        });
        Self {
            agent,
            workspace: if workspace.is_dir() {
                workspace
            } else {
                home.join("idc-workspace")
            },
            state_dir: state.join("device"),
            scripts: lib.join("scripts"),
            gradle,
            java_home,
            adb,
            limits: Limits::load(home),
        }
    }
}
/// Where the phone tools may be. On Windows there is no common place: next to the
/// service first, then the Android SDK of the user.
/// C379: ~/.config/kassentra-idc/<name> holds one absolute path chosen by the owner (workspace, adb).
fn owner_path(home: &Path, name: &str) -> Option<PathBuf> {
    let p = PathBuf::from(
        std::fs::read_to_string(home.join(".config/kassentra-idc").join(name))
            .ok()?
            .trim(),
    );
    (p.is_absolute() && p.exists()).then_some(p)
}

fn adb_candidates(windows: bool, lib: &Path, home: &Path, local: Option<&Path>) -> Vec<PathBuf> {
    if windows {
        let sdk = "Android/Sdk/platform-tools/adb.exe";
        let mut found = vec![lib.join("platform-tools/adb.exe")];
        found.extend(local.map(|p| p.join(sdk)));
        found.push(home.join(sdk));
        return found;
    }
    vec![
        lib.join("platform-tools/adb"),
        home.join("Android/Sdk/platform-tools/adb"),
        "/usr/local/bin/adb".into(),
        "/usr/bin/adb".into(),
        "/bin/adb".into(),
    ]
}
pub struct Server {
    queue: HttpsQueue,
    config: Config,
    seed: String,
    tag: String,
}
impl Server {
    fn emit(&self, line: &str) {
        println!("{}{line}", self.tag);
        let _ = std::io::stdout().flush();
    }
}
pub fn store_token(path: &Path, token: &str) -> anyhow::Result<()> {
    ensure!(
        (20..=8192).contains(&token.len()) && !token.contains(['\r', '\n']),
        "invalid service token"
    );
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent"))?;
    private_dir(parent)?;
    let tmp = parent.join(format!(".service-token-{}-{}", std::process::id(), now()));
    let mut file = options().write(true).create_new(true).open(&tmp)?;
    let result = (|| -> std::io::Result<()> {
        writeln!(file, "{token}")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    Ok(result?)
}

pub fn servers(
    config: Config,
    conf: &Path,
    token_file: &Path,
    origins: Option<&str>,
    device: &str,
    credential: &str,
) -> anyhow::Result<Vec<Server>> {
    ensure!(crate::platform::ordinary_user(), "ordinary user required");
    if !config.workspace.try_exists()? {
        private_dir(&config.workspace)?
    }
    let file = conf.join("server");
    let origins = server_origins(&match origins {
        Some(s) => s.to_owned(),
        None if file.try_exists()? => fs::read_to_string(file)?,
        None => anyhow::bail!(
            "no IDC server set: run Kassentra IDC Setup or write your server address to {}",
            file.display()
        ),
    })?;
    let root = &config.state_dir;
    private_dir(root)?;
    let marker = root.join("state-origin.json");
    let first = sha256(origins[0].as_bytes());
    let previous: String = if marker.try_exists()? {
        serde_json::from_reader(options().read(true).open(&marker)?)?
    } else {
        crate::owner::save(root, "state-origin.json", &first)?;
        first.clone()
    };
    ensure!(
        previous.len() == 64 && previous.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid state origin"
    );
    let multi = origins.len() > 1 || first != previous || root.join(&first[..12]).is_dir();
    let mut service = String::new();
    if token_file.try_exists()? {
        let f = options().read(true).open(token_file)?;
        ensure!(
            crate::platform::is_private(&f.metadata()?, false),
            "private token required"
        );
        f.take(8194).read_to_string(&mut service)?;
        ensure!(
            service.len() <= 8193 && (20..=8192).contains(&service.trim().len()),
            "invalid service token"
        );
    }
    if multi {
        spread_state(root, &origins, &previous)?;
    }
    origins
        .into_iter()
        .map(|origin| {
            let mut config = config.clone();
            if multi {
                config.state_dir.push(&sha256(origin.as_bytes())[..12]);
            }
            private_dir(&config.state_dir)?;
            Ok(Server {
                queue: {
                    let mut q = HttpsQueue::new(&origin, credential, service.trim(), Some(device))?;
                    q.configure(conf, &config.state_dir);
                    q
                },
                config,
                seed: format!("{origin}:{device}:{}", sha256(credential.as_bytes())),
                tag: if multi {
                    format!("[{}] ", &origin[8..])
                } else {
                    String::new()
                },
            })
        })
        .collect()
}
/// With a second server every server gets a folder of its own. What the only server had written stays valid:
/// spent accesses for all of them, the open epoch, permit and pending reports for the original server.
fn spread_state(root: &Path, origins: &[String], previous: &str) -> anyhow::Result<()> {
    let folder = |origin: &String| root.join(&sha256(origin.as_bytes())[..12]);
    let spent = root.join("closed-epochs.json");
    if spent.is_file() {
        for origin in origins {
            let dir = folder(origin);
            private_dir(&dir)?;
            let copy = dir.join("closed-epochs.json");
            if !copy.exists() {
                let list: Vec<u64> = serde_json::from_reader(fs::File::open(&spent)?)?;
                crate::owner::save(&dir, "closed-epochs.json", &list)?;
            }
        }
    }
    let first = root.join(&previous[..12]);
    for name in ["permit-high.json", "open-epoch.json"] {
        let old = root.join(name);
        if old.try_exists()? {
            private_dir(&first)?;
            if !first.join(name).try_exists()? {
                fs::rename(old, first.join(name))?;
            }
        }
    }
    for entry in fs::read_dir(root).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let text = name.to_string_lossy();
        if text.starts_with("leftovers-") && text.ends_with(".json") {
            private_dir(&first)?;
            fs::rename(entry.path(), first.join(&name))?;
        }
    }
    Ok(())
}
async fn paused(ms: u64) {
    sleep(Duration::from_millis(ms)).await
}
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|v| *v).await;
}
async fn local_stop(data: &Path, generation: &[u8]) {
    while stop_generation(data).is_ok_and(|g| g == generation) {
        paused(200).await
    }
}
fn backoff(delay: &mut u64, left: u64) -> u64 {
    let wait = left.min(*delay);
    *delay = (*delay * 2).min(8000);
    wait
}

// A long poll or a blocked MCP call must not extend the lifetime of launched
// applications. A pinned grant query never acquires a lease or changes epoch.
pub(crate) async fn watch_apps(
    mut probe: HttpsQueue,
    mut apps: watch::Receiver<bool>,
    interval: u64,
) -> Result<()> {
    if apps.wait_for(|active| *active).await.is_err() {
        return Ok(());
    }
    loop {
        paused(interval.min(probe.until.unwrap_or(0).saturating_sub(now()))).await;
        match probe.grant().await {
            Ok(Some(end)) if end > now() => {}
            Ok(_) => return Ok(()),
            Err(Fatal(reason)) if matches!(reason.as_str(), "HTTP 401" | "HTTP 403") => {
                return Ok(())
            }
            Err(Retryable(_)) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

/// When this shift was first opened on this computer; written once.
fn started_at(data: &Path) -> Option<u64> {
    let path = data.join("started");
    match options().write(true).create_new(true).open(&path) {
        Ok(mut f) => {
            let at = now();
            f.write_all(at.to_string().as_bytes()).ok()?;
            f.sync_all().ok()?;
            Some(at)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            fs::read_to_string(path).ok()?.trim().parse().ok()
        }
        Err(_) => None,
    }
}

pub async fn run_shift(
    server: &Server,
    mut q: HttpsQueue,
    stop: &mut watch::Receiver<bool>,
) -> anyhow::Result<bool> {
    let epoch = q.epoch.ok_or_else(|| fatal("missing shift"))?;
    let scope = sha256(format!("kassentra-idc-shift-v1:{}:{epoch}", server.seed).as_bytes());
    let root = &server.config.state_dir;
    let data = root.join(format!("terminal-{epoch}"));
    private_dir(&data)?;
    let generation = stop_generation(&data)?;
    let outbox = Outbox::open(&root.join(format!("outbox-{epoch}")), scope)?;
    let mut bridge = Bridge::new(&q, outbox)?;
    bridge.frames = Some(root.join("recordings").join(epoch.to_string()));
    // C421: what starts by itself later (cron, services, login files), before the shift and after it.
    #[cfg(any(target_os = "linux", windows))]
    let before = crate::terminal::leftovers::snapshot(&server.config.workspace);
    #[cfg(windows)]
    let started_by_wmi = crate::terminal::wmi_children::Watch::start();
    let mut agent =
        TerminalAgent::open_with(&server.config, &data, q.sandbox, q.files_home).await?;
    // A shift longer than 13 h can only be the read-only access (up to 30 days): the machine may sleep then.
    let _awake = if epoch.saturating_sub(crate::transport::now()) <= 13 * 3_600_000 {
        crate::awake::hold()
    } else {
        None
    };
    q.local_read_only = server.config.limits.readonly;
    q.read_only |= q.local_read_only;
    // Counted from the first start of this shift here, so a restart does not begin the time anew.
    let own_end = server.config.limits.max_hours.map(|hours| {
        let full = u64::from(hours) * 3_600_000;
        started_at(&data).map_or(0, |at| {
            // A clock set back does not add time.
            now()
                .checked_sub(at)
                .map_or(0, |used| full.saturating_sub(used))
        })
    });
    let monitor = watch_apps(q.clone(), agent.apps.subscribe(), 2000);
    let work = async {
        let mut delay = 1000;
        // What the owner takes back in the middle of an access counts at once, not only at the next one.
        let mut check = now() + 15_000;
        loop {
            let step = async {
                let due = q.permit.is_some() && now() >= check;
                if (due || now() >= q.until.unwrap_or(0))
                    && q.grant().await?.is_none_or(|end| end <= now())
                {
                    return Ok(None);
                }
                if due {
                    check = now() + 15_000;
                }
                bridge.step(&mut q, &mut agent).await.map(Some)
            }
            .await;
            let left = q.until.unwrap_or(0).saturating_sub(now());
            match step {
                Ok(None) => break,
                Ok(Some(state)) => {
                    delay = 1000;
                    if state != "idle" {
                        server.emit(&format!("TASK {state}"))
                    } else if !q.waited {
                        paused(1000.min(left)).await
                    }
                }
                Err(Retryable(reason)) => {
                    if left == 0 {
                        break;
                    }
                    server.emit(&format!("RETRY {reason}"));
                    paused(backoff(&mut delay, left)).await;
                }
                Err(Fatal(reason)) if matches!(reason.as_str(), "HTTP 401" | "HTTP 403") => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    };
    let result = tokio::select! {
        biased;
        _=stopped(stop)=>Ok(false),
        _=local_stop(&data,&generation)=>Ok(false),
        _=paused(own_end.unwrap_or(0)), if own_end.is_some()=>Ok(true),
        result=monitor=>result.map(|_| false),
        result=work=>result.map(|_: ()| false),
    };
    agent.close().await;
    #[cfg(windows)]
    {
        let ended = started_by_wmi.finish();
        if ended > 0 {
            server.emit(&format!("SHIFT_ENDED_PROGRAMS {ended}"));
        }
    }
    #[cfg(any(target_os = "linux", windows))]
    {
        use crate::terminal::leftovers;
        let changes = leftovers::diff(&before, &leftovers::snapshot(&server.config.workspace));
        #[cfg(windows)]
        leftovers::end_new_tasks(&changes);
        if !changes.is_empty() {
            server.emit(&format!("SHIFT_LEFT_AUTOSTART {}", changes.len()));
            crate::owner::save(
                root,
                &format!("leftovers-{epoch}.json"),
                &serde_json::json!({"ended": now(), "changes": changes}),
            )?;
        }
    }
    Ok(result?)
}
pub async fn serve(server: &mut Server, stop: &mut watch::Receiver<bool>) -> anyhow::Result<()> {
    let mut waiting = false;
    let mut blocked = None;
    loop {
        tokio::select! {biased;_=stopped(stop)=>return Ok(()),_=server.queue.maintenance()=>{}}
        let grant =
            tokio::select! {biased;_=stopped(stop)=>return Ok(()),r=server.queue.grant()=>r};
        let wait = match grant {
            Err(Retryable(reason)) => {
                server.emit(&format!("RETRY {reason}"));
                5000
            }
            Err(e) => return Err(e.into()),
            Ok(Some(end)) if end > now() && server.queue.epoch != blocked => {
                let q = server.queue.pinned(end)?;
                let data = server
                    .config
                    .state_dir
                    .join(format!("terminal-{}", q.epoch.unwrap()));
                if stop_generation(&data).is_err() {
                    blocked = q.epoch;
                    continue;
                }
                waiting = false;
                server.emit(&format!("SHIFT_ACTIVE {end}"));
                let before = stop_generation(&data);
                let result = run_shift(server, q, stop).await;
                let result = match result {
                    // Closed on this computer: the same access does not open again.
                    Ok(limit)
                        if limit
                            || before.as_ref().ok() != stop_generation(&data).as_ref().ok() =>
                    {
                        server.queue.close_epoch()?;
                        Ok(limit)
                    }
                    other => other,
                };
                if result? {
                    // The owner's own time limit is used up: this shift is not opened again.
                    server.emit("SHIFT_LOCAL_LIMIT");
                    blocked = server.queue.epoch
                }
                if before.ok() != stop_generation(&data).ok() {
                    blocked = server.queue.epoch
                }
                server.queue.quick = true;
                server.emit("SHIFT_CLOSED");
                continue;
            }
            _ => {
                // The server says that the access is over: from now on its number is spent.
                server.queue.close_ended()?;
                if !waiting {
                    server.emit("WAIT_OWNER_GRANT");
                    waiting = true
                }
                3000
            }
        };
        tokio::select! {_=stopped(stop)=>return Ok(()),_=paused(wait)=>{}}
    }
}
pub async fn serve_forever(mut server: Server, mut stop: watch::Receiver<bool>) {
    loop {
        let delay = match serve(&mut server, &mut stop).await {
            Ok(()) => return,
            Err(e) => match e.downcast_ref::<TransportError>() {
                Some(reason) => {
                    server.emit(&format!("SERVER_REFUSED {reason}"));
                    60000
                }
                None => {
                    server.emit("SERVER_ERROR OSError");
                    30000
                }
            },
        };
        tokio::select! {_=stopped(&mut stop)=>return,_=paused(delay)=>{}}
    }
}
pub async fn run(mut servers: Vec<Server>, mut stop: watch::Receiver<bool>) -> anyhow::Result<()> {
    if servers.len() == 1 {
        return serve(&mut servers[0], &mut stop).await;
    }
    if servers.is_empty() {
        anyhow::bail!("no servers");
    }
    let mut tasks = JoinSet::new();
    for server in servers {
        tasks.spawn(serve_forever(server, stop.clone()));
    }
    while let Some(res) = tasks.join_next().await {
        res?
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    const ID: &str = "11111111-1111-4111-8111-111111111111";
    #[tokio::test]
    async fn monitor_keeps_same_epoch_then_closes() {
        let calls = Arc::new(AtomicUsize::new(0));
        let sent = calls.clone();
        let end = now() + 25000;
        let mut q = HttpsQueue::new("https://example.invalid", "", "", Some(ID))
            .unwrap()
            .pinned(end)
            .unwrap();
        q.fixture = Some(Arc::new(move |r| {
            assert_eq!(r.url().path(), "/device-agent/grant");
            assert!(!r.headers().contains_key("x-idc-wait"));
            let i = sent.fetch_add(1, Ordering::Relaxed);
            Ok(json!({"grant_until":end+1000,"shift_id":end+i as u64}))
        }));
        let (_tx, rx) = watch::channel(true);
        tokio::time::timeout(Duration::from_secs(1), watch_apps(q, rx, 1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 2)
    }
    #[test]
    fn backoff_caps_at_eight_seconds_and_expiry() {
        let mut delay = 1000;
        for want in [1000, 2000, 4000, 8000, 8000] {
            assert_eq!(backoff(&mut delay, 9000), want);
        }
        assert_eq!(backoff(&mut delay, 35), 35);
    }
}

#[cfg(all(test, unix))]
mod lifecycle {
    use super::*;
    use serde_json::{json, Value};
    use std::{
        os::unix::fs::PermissionsExt,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };
    const ID: &str = "11111111-1111-4111-8111-111111111111";
    #[tokio::test]
    async fn independent_servers_and_one_agent_through_extension() -> anyhow::Result<()> {
        let root =
            std::env::temp_dir().join(format!("idc-shifts-{}-{}", std::process::id(), now()));
        private_dir(&root)?;
        let agent = root.join("test-agent");
        fs::write(
            &agent,
            r#"#!/bin/sh
echo started >> "$IDC_DATA_DIR/lifetime"
read -r line
echo '{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2025-11-25"}}'
while read -r line; do :; done
echo closed >> "$IDC_DATA_DIR/lifetime"
"#,
        )?;
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o700))?;
        let cfg = Config {
            workspace: root.clone(),
            scripts: root.clone(),
            agent,
            state_dir: root.clone(),
            adb: None,
            java_home: None,
            gradle: None,
            limits: Limits::default(),
        };
        let mut servers = servers(
            cfg,
            &root,
            &root.join("service-token"),
            Some("https://one.invalid https://two.invalid"),
            ID,
            "",
        )?;
        assert_ne!(servers[0].config.state_dir, servers[1].config.state_dir);
        let (stop, rx) = watch::channel(false);
        let refused = Arc::new(AtomicUsize::new(0));
        let counter = refused.clone();
        servers[0].queue.fixture = Some(Arc::new(move |_| {
            counter.fetch_add(1, Ordering::Relaxed);
            Err(fatal("HTTP 401"))
        }));
        let epoch = now();
        let lifetime = servers[1]
            .config
            .state_dir
            .join(format!("terminal-{epoch}/lifetime"));
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        servers[1].queue.fixture = Some(Arc::new(move |request| {
            let path = request.url().path();
            if path == "/device-agent/owner-key" {
                return Ok(json!({"offer": null}));
            }
            let step = counter.fetch_add(1, Ordering::Relaxed);
            let v: Value =
                serde_json::from_slice(request.body().unwrap().as_bytes().unwrap()).unwrap();
            if (2..=5).contains(&step) {
                assert_eq!(v["grant_until"], epoch)
            }
            match step {
                0 => {
                    assert_eq!(path, "/device-agent/grant");
                    Ok(json!({"grant_until":now()+80,"shift_id":epoch}))
                }
                1 => {
                    assert_eq!(path, "/device-agent/grant");
                    assert!(!request.headers().contains_key("x-idc-wait"));
                    Ok(json!({"shift_id":epoch,"grant_until":epoch+30000}))
                }
                2 => {
                    assert_eq!(path, "/device-agent/poll");
                    Ok(
                        json!({"job":{"id":ID,"lease":ID,"op":"idc_system_health","args":{},"expires":epoch+30000}}),
                    )
                }
                3 => {
                    assert_eq!(v["start"], true);
                    Ok(json!({"execute":true}))
                }
                4 => {
                    assert_eq!(v["outcome"]["exit_code"], 0);
                    Ok(json!({"accepted":true}))
                }
                5 => Err(fatal("HTTP 403")),
                6 => {
                    assert_eq!(path, "/device-agent/grant");
                    stop.send(true).unwrap();
                    Ok(json!({"grant_until":null}))
                }
                _ => panic!("unexpected poll"),
            }
        }));
        tokio::time::timeout(Duration::from_secs(4), run(servers, rx)).await??;
        assert_eq!(calls.load(Ordering::Relaxed), 7);
        assert_eq!(refused.load(Ordering::Relaxed), 2);
        assert_eq!(fs::read_to_string(lifetime)?, "started\nclosed\n");
        fs::remove_dir_all(root)?;
        Ok(())
    }
}

#[cfg(test)]
mod adb_tests {
    use super::*;
    #[test]
    fn adb_places_depend_on_the_platform() {
        let (lib, home) = (Path::new("/lib"), Path::new("/home/u"));
        let win = adb_candidates(true, lib, home, Some(Path::new("/local")));
        assert_eq!(win[0], Path::new("/lib/platform-tools/adb.exe"));
        assert!(win.contains(&"/local/Android/Sdk/platform-tools/adb.exe".into()));
        assert!(win.iter().all(|p| p.ends_with("adb.exe")));
        let linux = adb_candidates(false, lib, home, None);
        assert_eq!(linux[0], Path::new("/lib/platform-tools/adb"));
        assert!(linux.contains(&"/usr/bin/adb".into()));
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;
    #[test]
    fn owner_limits_are_read_from_this_computer() {
        let home =
            std::env::temp_dir().join(format!("idc-limits-{}-{}", std::process::id(), now()));
        let conf = home.join(".config/kassentra-idc");
        fs::create_dir_all(&conf).unwrap();
        assert_eq!(Limits::load(&home), Limits::default());
        fs::write(
            conf.join("limits.json"),
            r#"{"readonly":true,"max_hours":4}"#,
        )
        .unwrap();
        let want = Limits {
            read_only_workspace_view: false,
            readonly: true,
            max_hours: Some(4),
        };
        assert_eq!(Limits::load(&home), want);
        fs::write(
            conf.join("limits.json"),
            r#"{"read_only_workspace_view":true}"#,
        )
        .unwrap();
        assert!(Limits::load(&home).read_only_workspace_view);
        fs::write(conf.join("limits.json"), "{broken").unwrap();
        assert!(Limits::load(&home).readonly);
        let first = started_at(&home).unwrap();
        assert_eq!(started_at(&home), Some(first), "a restart keeps the start");
        fs::write(home.join("started"), "x").unwrap();
        assert_eq!(started_at(&home), None);
        fs::remove_dir_all(home).unwrap();
    }
}

#[test]
fn signed_state_stays_with_the_original_server() -> anyhow::Result<()> {
    let root = std::env::temp_dir().join(format!("servers-{}-{}", std::process::id(), now()));
    private_dir(&root)?;
    let servers = server_origins("https://new.invalid https://old.invalid")?;
    let previous = sha256(servers[1].as_bytes());
    let old = root.join(&previous[..12]);
    let new = root.join(&sha256(servers[0].as_bytes())[..12]);
    for name in ["permit-high.json", "open-epoch.json"] {
        fs::write(root.join(name), "original")?;
    }
    spread_state(&root, &servers, &previous)?;
    private_dir(&new)?;
    fs::write(new.join("permit-high.json"), "second")?;
    spread_state(&root, &servers, &previous)?;
    assert_eq!(
        fs::read_to_string(old.join("permit-high.json"))?,
        "original"
    );
    assert_eq!(fs::read_to_string(old.join("open-epoch.json"))?, "original");
    assert_eq!(fs::read_to_string(new.join("permit-high.json"))?, "second");
    assert!(!new.join("open-epoch.json").exists());
    fs::remove_dir_all(root)?;
    Ok(())
}
