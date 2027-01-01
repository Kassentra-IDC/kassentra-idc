//! HTTPS queue transport (Codex). Mirrors scripts/sites_queue_transport.py:
//! POST JSON to <origin>/pilot-agent/{poll,result,blob} and /device-agent/* with the device
//! credential headers, long poll (wait), bounded body sizes, Retryable vs Fatal errors.

/// Error kinds that the shift loop distinguishes (Python: RetryableTransport / FatalTransport).
#[derive(Debug)]
pub enum TransportError {
    Retryable(String),
    Fatal(String),
}

use reqwest::{header::HeaderValue, Client, Url};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    error::Error,
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use TransportError::{Fatal, Retryable};
pub type Result<T> = std::result::Result<T, TransportError>;
impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fatal(s) | Retryable(s) => f.write_str(s),
        }
    }
}
impl Error for TransportError {}
pub(crate) fn fatal(s: &str) -> TransportError {
    Fatal(s.into())
}
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
pub(crate) use crate::pairing::is_uuid as uuid;
fn status(code: u16, json: bool) -> Result<()> {
    match code {
        408 | 429 | 500..=599 => Err(Retryable(format!("HTTP {code}"))),
        401 if !json => Err(fatal("hosting authorization failed")),
        200 if json => Ok(()),
        200 => Err(fatal("unexpected content type")),
        _ => Err(Fatal(format!("HTTP {code}"))),
    }
}
fn network(e: reqwest::Error) -> TransportError {
    if e.is_builder() {
        return fatal("invalid request");
    }
    let mut source = e.source();
    while let Some(e) = source {
        let msg = e.to_string().to_ascii_lowercase();
        if msg.contains("certificate") || msg.contains("unknownissuer") {
            return fatal("TLS trust failure");
        }
        if msg.contains("tls handshake")
            || msg.contains("peer sent")
            || msg.contains("received fatal alert")
            || msg.contains("invalid peer")
            || msg.contains("tls alert")
            || msg.contains("invalid message")
        {
            return fatal("TLS failure");
        }
        source = e.source();
    }
    Retryable("network".into())
}
#[derive(Clone, Copy, PartialEq)]
pub enum Route {
    Poll,
    Result,
    Blob,
}
#[cfg(test)]
pub(crate) type Fixture = std::sync::Arc<dyn Fn(reqwest::Request) -> Result<Value> + Send + Sync>;
struct SignedEnd {
    issued: u64,
    until: u64,
    end: u64,
}

#[derive(Clone)]
pub struct HttpsQueue {
    #[cfg(test)]
    pub(crate) fixture: Option<Fixture>,
    dirs: Option<(PathBuf, PathBuf)>,
    pub(crate) permit: Option<crate::owner::Permit>,
    screen: bool,
    signed_end: Option<Arc<Mutex<SignedEnd>>>,
    refused: Arc<Mutex<VecDeque<u64>>>,
    /// The last answer of the server was "no access is open".
    no_grant: bool,
    /// Right after an access the first question is not a long one: its end must be written down at once.
    pub(crate) quick: bool,
    next_offer: u64,
    client: Client,
    origin: Url,
    token: String,
    service: Option<HeaderValue>,
    device: Option<String>,
    pub(crate) epoch: Option<u64>,
    pub(crate) until: Option<u64>,
    pub(crate) waited: bool,
    /// C339: the owner's "change only the workspace" limit for this shift (Landlock on Linux).
    pub sandbox: bool,
    pub(crate) local_read_only: bool,
    /// C421: only reading operations for this shift. Once set it stays until the shift ends or a newer signature.
    pub read_only: bool,
    /// C378: the owner lets the file tools work from the home folder for this shift.
    pub files_home: bool,
}
/// C421: the longest time a working shift may still have left, whatever the server says (12 h and
/// 10 min for clock differences). A longer one can only be the read-only access.
pub(crate) const WORK_LEFT_MAX: u64 = (12 * 60 + 10) * 60_000;
fn parse_end(s: &str, epoch: u64) -> Result<u64> {
    s.parse::<u64>()
        .ok()
        .filter(|n| {
            s.len() <= 16 && s.bytes().all(|c| c.is_ascii_digit()) && *n >= epoch && *n < 1 << 53
        })
        .ok_or_else(|| fatal("invalid shift deadline"))
}
fn deadline(v: &Value) -> Result<u64> {
    v.as_u64()
        .filter(|x| (1..1 << 53).contains(x))
        .ok_or_else(|| fatal("invalid grant response"))
}
fn leftover_report(path: &Path) -> Option<Value> {
    let epoch: u64 = path
        .file_name()?
        .to_str()?
        .strip_prefix("leftovers-")?
        .strip_suffix(".json")?
        .parse()
        .ok()?;
    let file = crate::bridge::options().read(true).open(path).ok()?;
    let mut v: Value = serde_json::from_reader(&file).ok()?;
    // Earlier versions saved just the array at the end of the access.
    let ended = v["ended"].as_u64().or_else(|| {
        let time = file.metadata().ok()?.modified().ok()?;
        Some(time.duration_since(UNIX_EPOCH).ok()?.as_millis() as u64)
    })?;
    let changes = if v.is_array() {
        v.as_array_mut()?
    } else {
        v["changes"].as_array_mut()?
    };
    if changes.len() > 50 {
        changes.sort_by_key(|c| {
            !matches!(
                c["kind"].as_str(),
                Some("ssh" | "systemd" | "crontab" | "autostart" | "task" | "registry" | "shell")
            )
        });
        let omitted = changes.len() - 49;
        changes.truncate(49);
        changes.push(json!({"kind":"shell","change":"changed","path":format!("… +{omitted}")}));
    }
    for c in changes.iter_mut() {
        c["path"] = json!(c["path"].as_str()?.chars().take(200).collect::<String>());
        if let Some(text) = c["detail"].as_str() {
            let text: String = text
                .chars()
                .take(crate::terminal::leftovers::DETAIL)
                .collect();
            c["detail"] = json!(text);
        }
    }
    Some(json!({"epoch": epoch, "ended": ended, "changes": changes}))
}

impl HttpsQueue {
    pub fn new(origin: &str, token: &str, service: &str, device: Option<&str>) -> Result<Self> {
        let bad = || fatal("HTTPS origin required");
        let url = Url::parse(origin).map_err(|_| bad())?;
        if origin.chars().any(|c| c.is_control() || c.is_whitespace())
            || url.scheme() != "https"
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
            || origin.contains(['@', '\\'])
            || origin
                .split_once("://")
                .is_none_or(|(_, s)| s.strip_suffix('/').unwrap_or(s).contains('/'))
        {
            return Err(bad());
        }
        if device.is_some_and(|id| !uuid(id)) {
            return Err(fatal("invalid device identity"));
        }
        let service = if service.is_empty() {
            None
        } else {
            let mut h = HeaderValue::from_str(&format!("Bearer {service}"))
                .map_err(|_| fatal("invalid service header"))?;
            h.set_sensitive(true);
            Some(h)
        };
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(0)
            .build()
            .map_err(network)?;
        Ok(Self {
            #[cfg(test)]
            fixture: None,
            dirs: None,
            permit: None,
            screen: false,
            signed_end: None,
            refused: Default::default(),
            no_grant: false,
            quick: false,
            next_offer: 0,
            client,
            origin: url,
            token: token.into(),
            service,
            device: device.map(String::from),
            epoch: None,
            until: None,
            waited: false,
            sandbox: false,
            read_only: false,
            local_read_only: false,
            files_home: false,
        })
    }
    pub fn pinned(&self, end: u64) -> Result<Self> {
        let epoch = self.epoch.unwrap_or(end);
        if self.device.is_none() || epoch == 0 || epoch > end || end >= 1 << 53 {
            return Err(fatal("invalid shift identity"));
        }
        let mut q = self.clone();
        q.until = Some(q.bounded(end));
        q.epoch = Some(epoch);
        if let Some(p) = &self.permit {
            q.signed_end = Some(Arc::new(Mutex::new(SignedEnd {
                issued: p.issued,
                until: p.until,
                end: q.until.unwrap(),
            })));
        }
        Ok(q)
    }
    /// The end of the shift as this computer accepts it.
    fn bounded(&self, end: u64) -> u64 {
        let end = self.permit.as_ref().map_or(end, |p| end.min(p.until));
        if self.read_only {
            end
        } else {
            end.min(now() + WORK_LEFT_MAX)
        }
    }
    pub(crate) fn configure(&mut self, conf: &Path, state: &Path) {
        self.dirs = Some((conf.into(), state.into()));
    }

    fn closed(&self) -> anyhow::Result<Vec<u64>> {
        let Some((_, state)) = &self.dirs else {
            return Ok(Vec::new());
        };
        let path = state.join("closed-epochs.json");
        match crate::bridge::options().read(true).open(path) {
            Ok(f) => Ok(serde_json::from_reader(f)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        }
    }

    /// Called while no access is open: when the server has answered "no access" the last one is spent.
    pub(crate) fn close_ended(&mut self) -> anyhow::Result<()> {
        let Some((_, state)) = &self.dirs else {
            return Ok(());
        };
        let path = state.join("open-epoch.json");
        if !self.no_grant || !path.exists() {
            return Ok(());
        }
        let epoch: u64 = serde_json::from_reader(crate::bridge::options().read(true).open(&path)?)?;
        self.spend(epoch)?;
        std::fs::remove_file(path)?;
        Ok(())
    }

    pub(crate) fn close_epoch(&self) -> anyhow::Result<()> {
        match (&self.permit, self.epoch) {
            (Some(_), Some(epoch)) => self.spend(epoch),
            _ => Ok(()),
        }
    }

    fn spend(&self, epoch: u64) -> anyhow::Result<()> {
        if let Some((_, state)) = &self.dirs {
            let mut history = self.closed()?;
            if !history.contains(&epoch) {
                history.insert(0, epoch);
                history.truncate(200);
                crate::owner::save(state, "closed-epochs.json", &history)?;
            }
        }
        Ok(())
    }

    /// True when a key was accepted just now.
    async fn fetch_offer(&mut self, dir: &Path) -> bool {
        self.next_offer = now() + 60_000;
        let Ok(keys) = crate::owner::Keys::load(dir) else {
            return false;
        };
        let ids: Vec<_> = keys.keys.iter().map(|k| &k.id).collect();
        let body = json!({"device_id": self.device, "token": self.token, "pinned": ids});
        match self
            .post("/device-agent/owner-key", body, false, false)
            .await
        {
            Ok(v) if v["offer"].is_object() => {
                let origin = self.origin.as_str().trim_end_matches('/');
                let device = self.device.as_deref().unwrap();
                if let Ok(Some(id)) = crate::owner::offer(dir, origin, device, &v["offer"]) {
                    println!("OWNER_KEY_PINNED {id}");
                    return true;
                }
            }
            Err(Fatal(s)) if s == "HTTP 404" => self.next_offer = now() + 3_600_000,
            _ => {}
        }
        false
    }

    pub(crate) async fn maintenance(&mut self) {
        let Some((dir, state)) = self.dirs.clone() else {
            return;
        };
        if now() >= self.next_offer {
            // A new key is reported in the same breath: from then on the server asks for a permit.
            if self.fetch_offer(&dir).await {
                self.fetch_offer(&dir).await;
            }
        }
        let Ok(entries) = std::fs::read_dir(state) else {
            return;
        };
        for entry in entries.flatten() {
            let Some(mut body) = leftover_report(&entry.path()) else {
                continue;
            };
            body["device_id"] = json!(self.device);
            body["token"] = json!(self.token);
            let result = self
                .post("/device-agent/leftovers", body, false, false)
                .await;
            if result.is_ok() || matches!(result, Err(Fatal(ref s)) if s == "HTTP 404") {
                let _ = std::fs::remove_file(entry.path());
            }
            break;
        }
    }

    pub(crate) fn allows(&self, op: &str) -> bool {
        let phone = op.starts_with("idc_adb_");
        if self.until.is_some_and(|end| end <= now()) {
            return false;
        }
        if let Some(p) = &self.permit {
            if let Some(shared) = &self.signed_end {
                if !shared
                    .lock()
                    .is_ok_and(|last| last.issued == p.issued && last.end > now())
                {
                    return false;
                }
            }
            let phone_scope = matches!(
                p.scope.as_str(),
                "terminal-session-android" | "phone-session"
            );
            if phone && (!phone_scope || p.phone_until != 0 && now() >= p.phone_until)
                || p.scope == "phone-session"
                    && !matches!(
                        op,
                        "idc_adb_devices"
                            | "idc_adb_shell"
                            | "idc_adb_install"
                            | "idc_adb_connect"
                            | "idc_adb_pair"
                            | "idc_adb_screenshot"
                            | "idc_adb_input"
                            | "idc_adb_logcat"
                            | "idc_adb_awake"
                            | "idc_adb_launch"
                            | "idc_adb_info"
                            | "idc_adb_app_stop"
                            | "idc_process_output"
                            | "idc_kill"
                    )
            {
                return false;
            }
        }
        let sensitive = phone
            || matches!(
                op,
                "idc_window_list"
                    | "idc_screen_screenshot"
                    | "idc_a11y_tree"
                    | "idc_clipboard_get"
                    | "idc_process_output"
            );
        !self.read_only || crate::terminal::READ_OPS.contains(&op) && (self.screen || !sensitive)
    }

    fn checked_permit(
        &self,
        epoch: u64,
        v: &Value,
    ) -> anyhow::Result<Option<crate::owner::Permit>> {
        let Some((dir, state)) = &self.dirs else {
            return Ok(None);
        };
        let permit = crate::owner::check(
            dir,
            self.origin.as_str().trim_end_matches('/'),
            self.device.as_deref().unwrap(),
            epoch,
            &v["permit"],
        )?;
        if permit.is_some() {
            anyhow::ensure!(!self.closed()?.contains(&epoch), "closed epoch");
        }
        anyhow::ensure!(
            self.until.is_none() || self.permit.is_some() == permit.is_some(),
            "owner keys changed"
        );
        if let Some(p) = &permit {
            crate::owner::accept(state, epoch, p, |old| self.spend(old))?;
        }
        Ok(permit)
    }

    fn apply_header(&mut self, value: &str) -> Result<()> {
        let end = parse_end(value, self.epoch.unwrap_or(1))?;
        let end = if let Some(shared) = &self.signed_end {
            let mut limit = shared.lock().map_err(|_| fatal("deadline state"))?;
            limit.end = limit.end.min(end);
            limit.end
        } else {
            end
        };
        self.until = Some(self.bounded(end));
        Ok(())
    }

    fn accept_grant(&mut self, v: &Value) -> Result<Option<u64>> {
        self.no_grant = v["grant_until"].is_null() && v.get("grant_until").is_some();
        let mut end = match v.get("grant_until") {
            Some(Value::Null) => return Ok(None),
            Some(n) => deadline(n)?,
            None => return Err(fatal("invalid grant response")),
        };
        let epoch = v.get("shift_id").map(deadline).transpose()?.unwrap_or(end);
        if epoch > end {
            return Err(fatal("invalid shift identity"));
        }
        let active = self.until.is_some();
        if active && self.epoch != Some(epoch) {
            return Ok(None);
        }
        let permit = match self.checked_permit(epoch, v) {
            Ok(p) => p,
            Err(e) => {
                if let Ok(mut seen) = self.refused.lock() {
                    if !seen.contains(&epoch) {
                        println!("PERMIT_REFUSED {e}");
                        seen.push_front(epoch);
                        seen.truncate(200);
                    }
                }
                return Ok(None);
            }
        };
        let mut sandbox = v["sandbox"] == true;
        let mut home = v["files_home"] == true;
        let mut ro = v["readonly"] == true;
        let mut screen = v["readonly_screen"] == true;
        if let Some(p) = &permit {
            let bits = p.limits.as_bytes();
            end = end.min(p.until);
            if let Some(shared) = &self.signed_end {
                let mut limit = shared.lock().map_err(|_| fatal("deadline state"))?;
                if p.issued < limit.issued {
                    return Ok(None);
                }
                if p.issued == limit.issued && p.until == limit.until {
                    end = end.min(limit.end);
                }
                *limit = SignedEnd {
                    issued: p.issued,
                    until: p.until,
                    end,
                };
            }
            ro |= p.until.saturating_sub(p.issued) > WORK_LEFT_MAX
                || bits[0] == b'1'
                || p.scope == "workspace-read";
            sandbox |= bits[1] == b'1';
            home &= bits[2] == b'1';
            screen &= bits[3] == b'1';
        }
        home &= !sandbox;
        if active && (sandbox && !self.sandbox || self.files_home && !home) {
            return Ok(None);
        }
        let newer = permit
            .as_ref()
            .zip(self.permit.as_ref())
            .is_some_and(|(p, old)| p.issued > old.issued);
        self.permit = permit;
        self.screen = screen;
        if active {
            self.read_only = ro || self.local_read_only || self.read_only && !newer;
            end = self.bounded(end);
            self.until = Some(end);
        } else {
            self.epoch = Some(epoch);
            self.read_only = ro || end > now() + WORK_LEFT_MAX;
            self.sandbox = sandbox;
            self.files_home = home;
        }
        Ok(Some(end))
    }
    pub async fn grant(&mut self) -> Result<Option<u64>> {
        if self.device.is_none() {
            return Err(fatal("device identity required"));
        }
        let long = self.until.is_none() && !std::mem::take(&mut self.quick);
        let v = self
            .post(
                "/device-agent/grant",
                json!({"device_id":self.device,"token":self.token}),
                long,
                false,
            )
            .await?;
        self.accept_grant(&v)
    }
    pub async fn call(&mut self, route: Route, mut body: Value) -> Result<Value> {
        if !body.is_object()
            || ["token", "device_id", "grant_until"]
                .iter()
                .any(|k| body.get(*k).is_some())
        {
            return Err(fatal("invalid route or body"));
        }
        let path = match (self.device.is_some(), route) {
            (true, Route::Poll) => "/device-agent/poll",
            (true, Route::Result) => "/device-agent/result",
            (true, Route::Blob) => "/device-agent/blob",
            (false, Route::Poll) => "/pilot-agent/poll",
            (false, Route::Result) => "/pilot-agent/result",
            _ => return Err(fatal("blob requires device identity")),
        };
        let poll = path == "/device-agent/poll";
        if poll && self.until.is_some_and(|n| n <= now() + 100) && self.grant().await?.is_none() {
            return Err(fatal("HTTP 403"));
        }
        body["token"] = json!(self.token);
        if let Some(id) = &self.device {
            body["device_id"] = json!(id);
            if self.until.is_some() {
                body["grant_until"] = json!(self.epoch)
            }
        }
        self.post(path, body, poll, poll).await
    }
    async fn post(&mut self, path: &str, body: Value, long: bool, poll: bool) -> Result<Value> {
        if crate::terminal::ascii_len(&body)
            > if path.ends_with("/blob") {
                65536
            } else if path.ends_with("/result") || path.ends_with("/leftovers") {
                1048576
            } else {
                4096
            }
        {
            return Err(fatal("request too large"));
        }
        let data = serde_json::to_vec(&body).map_err(|_| fatal("invalid JSON"))?;
        let mut timeout = if long { 35000 } else { 6000 };
        if poll {
            if let Some(end) = self.until {
                timeout = timeout.min(end.saturating_sub(now() + 100));
                if timeout == 0 {
                    return Err(fatal("HTTP 403"));
                }
            }
        }
        let wait = if long {
            25.min((timeout / 1000).saturating_sub(1))
        } else {
            0
        };
        let mut url = self.origin.clone();
        url.set_path(path);
        let mut req = self
            .client
            .post(url)
            .timeout(Duration::from_millis(timeout))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .body(data);
        if path.ends_with("/poll") {
            req = req.header("X-IDC-Operations", "idc");
        }
        if let Some(value) = &self.service {
            req = req.header("OAI-Sites-Authorization", value)
        }
        if wait > 0 {
            req = req.header("X-IDC-Wait", wait)
        }
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            return fixture(req.build().map_err(network)?);
        }
        #[cfg(all(unix, feature = "test-http"))]
        if self.origin.as_str() == "https://socketpair.invalid/"
            && self.token == "0".repeat(64)
            && self.service.is_none()
        {
            return test_http::exchange(req.build().map_err(network)?);
        }
        let start = Instant::now();
        let mut res = req.send().await.map_err(network)?;
        if path.ends_with("/leftovers") && res.status().as_u16() == 204 {
            return Ok(Value::Null);
        }
        status(
            res.status().as_u16(),
            res.headers()
                .get("content-type")
                .and_then(|h| h.to_str().ok())
                .is_some_and(|s| {
                    s.split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("application/json")
                }),
        )?;
        if self.until.is_some() && path != "/device-agent/grant" {
            if let Some(v) = res.headers().get("x-idc-deadline") {
                self.apply_header(v.to_str().unwrap_or(""))?;
            }
        }
        let mut raw = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(network)? {
            if raw.len() + chunk.len() > if poll { 1048576 } else { 16384 } {
                return Err(fatal("response too large"));
            }
            raw.extend_from_slice(&chunk);
        }
        if poll {
            self.waited = res.headers().get("x-idc-waited").is_some_and(|v| v == "1")
                || start.elapsed() >= Duration::from_secs(1)
        }
        serde_json::from_slice(&raw).map_err(|_| fatal("invalid JSON"))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn errors() {
        assert_eq!(
            status(401, false).unwrap_err().to_string(),
            "hosting authorization failed"
        );
        for n in [401, 403] {
            assert_eq!(
                status(n, true).unwrap_err().to_string(),
                format!("HTTP {n}")
            )
        }
        for n in [408, 429, 503] {
            assert!(matches!(status(n, false), Err(Retryable(_))))
        }
        assert!(status(200, false).is_err());
    }
    #[test]
    fn a_working_shift_has_an_upper_bound_on_this_computer() {
        let id = Some("11111111-1111-4111-8111-111111111111");
        let mut q = HttpsQueue::new("https://a", "", "", id).unwrap();
        let start = now() + 3_600_000;
        q.accept_grant(&json!({"grant_until":start,"shift_id":start}))
            .unwrap();
        assert!(!q.read_only);
        let mut q = q.pinned(start).unwrap();
        q.accept_grant(&json!({"grant_until":(1u64 << 53) - 1,"shift_id":start}))
            .unwrap();
        assert!(q.until.unwrap() <= now() + WORK_LEFT_MAX);
        q.accept_grant(&json!({"grant_until":start,"shift_id":start,"readonly":true}))
            .unwrap();
        q.accept_grant(&json!({"grant_until":start,"shift_id":start}))
            .unwrap();
        assert!(q.read_only, "read-only stays until the shift ends");
        let mut long = HttpsQueue::new("https://a", "", "", id).unwrap();
        let month = now() + 30 * 86_400_000;
        assert_eq!(
            long.accept_grant(&json!({"grant_until":month})).unwrap(),
            Some(month)
        );
        assert!(long.read_only, "a longer access is only for reading");
    }
    #[test]
    fn extension() {
        let mut q = HttpsQueue::new(
            "https://a",
            "",
            "",
            Some("11111111-1111-4111-8111-111111111111"),
        )
        .unwrap()
        .pinned(5000)
        .unwrap();
        assert_eq!(
            q.accept_grant(&json!({"grant_until":8000,"shift_id":5000}))
                .unwrap(),
            Some(8000)
        );
        assert_eq!(q.accept_grant(&json!({"grant_until":9000})).unwrap(), None);
        assert_eq!((q.epoch, q.until), (Some(5000), Some(8000)));
        assert!(q.accept_grant(&json!({"grant_until":true})).is_err());
    }
}

#[cfg(test)]
mod request_tests {
    use super::*;
    use std::sync::Arc;
    const ID: &str = "11111111-1111-4111-8111-111111111111";
    #[tokio::test]
    async fn discovery_long_poll_and_pinned_refresh() {
        let mut q =
            HttpsQueue::new("https://fixture.invalid", "", "fixture-service", Some(ID)).unwrap();
        let epoch = now() + 5000;
        q.fixture = Some(Arc::new(move |r| {
            assert_eq!(r.url().path(), "/device-agent/grant");
            assert_eq!(r.headers()["x-idc-wait"], "25");
            assert_eq!(r.headers()["accept"], "application/json");
            assert_eq!(r.headers()["content-type"], "application/json");
            assert!(r.headers()["oai-sites-authorization"].is_sensitive());
            assert_eq!(r.timeout(), Some(&Duration::from_secs(35)));
            Ok(json!({"grant_until":epoch}))
        }));
        assert_eq!(q.grant().await.unwrap(), Some(epoch));
        let mut q = q.pinned(epoch).unwrap();
        q.fixture = Some(Arc::new(move |r| {
            let timeout = r.timeout().unwrap().as_secs_f64();
            assert_eq!(r.headers()["x-idc-operations"], "idc");
            let wait = r.headers()["x-idc-wait"]
                .to_str()
                .unwrap()
                .parse::<f64>()
                .unwrap();
            assert!(wait > 0.0 && wait < timeout && timeout < 5.0);
            let body: Value =
                serde_json::from_slice(r.body().unwrap().as_bytes().unwrap()).unwrap();
            assert_eq!(body["grant_until"], epoch);
            Ok(json!({"job":null}))
        }));
        q.call(Route::Poll, json!({})).await.unwrap();
        q.until = Some(now());
        q.fixture = Some(Arc::new(move |r| {
            assert_eq!(r.url().path(), "/device-agent/grant");
            assert!(!r.headers().contains_key("x-idc-wait"));
            assert_eq!(r.timeout(), Some(&Duration::from_secs(6)));
            Ok(json!({"grant_until":null}))
        }));
        assert_eq!(
            q.call(Route::Poll, json!({}))
                .await
                .unwrap_err()
                .to_string(),
            "HTTP 403"
        );
    }
    #[tokio::test]
    async fn reject_body_override_and_oversize_before_post() {
        let mut q = HttpsQueue::new("https://fixture.invalid", "", "", Some(ID)).unwrap();
        q.fixture = Some(Arc::new(|_| panic!("request should be rejected locally")));
        for key in ["token", "device_id", "grant_until"] {
            assert!(q.call(Route::Result, json!({(key):false})).await.is_err());
        }
        assert!(q
            .call(Route::Result, json!({"data":"a".repeat(1048576)}))
            .await
            .is_err());
        assert!(q
            .call(Route::Blob, json!({"data":"a".repeat(65536)}))
            .await
            .is_err());
    }
    #[test]
    fn extension_header_is_decimal_and_epoch_bound() {
        for h in [
            "+5000",
            "5000 ",
            "1000",
            "9007199254740992",
            "12345678901234567",
        ] {
            assert!(parse_end(h, 5000).is_err())
        }
        assert_eq!(parse_end("9000", 5000).unwrap(), 9000);
    }
}

#[cfg(all(unix, feature = "test-http"))]
#[path = "../tests/support/http.rs"]
mod test_http;

#[cfg(test)]
mod protocol_tests {
    use super::*;
    use crate::{extra::base64, owner};
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING as ALG},
    };
    const ID: &str = "11111111-1111-4111-8111-111111111111";
    fn key() -> (EcdsaKeyPair, String, String) {
        let rng = SystemRandom::new();
        let pk = EcdsaKeyPair::generate_pkcs8(&ALG, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ALG, pk.as_ref(), &rng).unwrap();
        let mut der = vec![
            0x30, 0x59, 0x30, 0x13, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61,
            3, 1, 7, 3, 66, 0,
        ];
        der.extend(pair.public_key().as_ref());
        (
            pair,
            base64(&der),
            crate::pairing::sha256_hex(&der)[..16].into(),
        )
    }
    #[tokio::test]
    async fn signed_access_and_delivery() {
        let root = std::env::temp_dir().join(format!("signed-{}-{}", std::process::id(), now()));
        crate::platform::private_dir(&root).unwrap();
        let mut q = HttpsQueue::new("https://A/", "", "", Some(ID)).unwrap();
        q.configure(&root, &root);
        let (pair, spki, id) = key();
        q.fixture = Some(std::sync::Arc::new(move |r| {
            assert_eq!(r.url().path(), "/device-agent/owner-key");
            Ok(json!({"offer": {"spki": spki, "name": "phone"}}))
        }));
        q.maintenance().await;
        let mut probe = q.clone();
        probe.fixture = Some(std::sync::Arc::new(|_| panic!("offer interval")));
        probe.maintenance().await;
        let epoch = now() + 50000;
        let mut v = json!({"grant_until": epoch+1000, "shift_id": epoch, "files_home": true});
        assert_eq!(q.accept_grant(&v).unwrap(), None);
        let sign = |s: &str| {
            base64(
                pair.sign(&SystemRandom::new(), s.as_bytes())
                    .unwrap()
                    .as_ref(),
            )
        };
        let counter = std::cell::Cell::new(now());
        let permit = |scope: &str, phone: u64, limits: &str| {
            let issued = counter.get() + 1;
            counter.set(issued);
            json!({"key": id, "until": epoch, "issued": issued, "scope": scope, "phone_until": phone, "limits": limits, "sig": sign(&format!("kassentra-idc-permit-v1\nhttps://a\n{ID}\n{epoch}\n{epoch}\n{scope}\n{phone}\n{limits}\n{issued}"))})
        };
        v["permit"] = permit("terminal-session", 0, "1100");
        assert_eq!(q.accept_grant(&v).unwrap(), Some(epoch));
        assert!(q.read_only && q.sandbox && !q.files_home);
        assert!(
            !q.allows("idc_adb_info") && !q.allows("idc_window_list") && q.allows("idc_file_read")
        );
        assert_eq!(q.bounded(epoch + 1000), epoch);
        for field in [
            "key",
            "sig",
            "limits",
            "scope",
            "phone_until",
            "until",
            "issued",
        ] {
            let mut invalid = v.clone();
            invalid["permit"][field] = json!("other");
            assert_eq!(q.accept_grant(&invalid).unwrap(), None);
        }
        let mut collision = v.clone();
        counter.set(counter.get() - 1);
        collision["permit"] = permit("terminal-session", 0, "0000");
        assert_eq!(q.accept_grant(&collision).unwrap(), None);
        let mut other = q.clone();
        other.origin = Url::parse("https://b").unwrap();
        assert_eq!(other.accept_grant(&v).unwrap(), None);
        other = q.clone();
        other.device = Some("22222222-2222-4222-8222-222222222222".into());
        assert_eq!(other.accept_grant(&v).unwrap(), None);
        let mut wrong_epoch = v.clone();
        wrong_epoch["shift_id"] = json!(epoch - 1);
        assert_eq!(q.accept_grant(&wrong_epoch).unwrap(), None);
        let stale = v.clone();
        v["permit"] = permit("phone-session", 0, "0000");
        assert!(q.accept_grant(&v).unwrap().is_some());
        assert!(q.allows("idc_adb_info") && !q.allows("idc_file_read"));
        assert_eq!(q.accept_grant(&stale).unwrap(), None);
        for op in [
            "idc_adb_push",
            "idc_adb_pull",
            "idc_adb_record",
            "idc_adb_future",
        ] {
            assert!(!q.allows(op));
        }
        for op in ["idc_process_output", "idc_kill", "idc_adb_install"] {
            assert!(q.allows(op));
        }
        v["permit"] = permit("terminal-session-android", 1, "0000");
        q.accept_grant(&v).unwrap();
        assert!(!q.allows("idc_adb_info"));
        v["permit"] = permit("workspace-read", 0, "0001");
        v["readonly_screen"] = json!(true);
        q.accept_grant(&v).unwrap();
        assert!(q.read_only && q.allows("idc_window_list"));
        v["permit"]["issued"] = json!(counter.get() + 1);
        assert_eq!(q.accept_grant(&v).unwrap(), None);
        let (_, next, next_id) = key();
        let mut offer = json!({"spki": next, "name": "second"});
        assert!(owner::offer(&root, "https://a", ID, &offer)
            .unwrap()
            .is_none());
        offer["by"] = json!({"key": id, "sig": sign(&format!("kassentra-idc-owner-key-v1\nhttps://a\n{ID}\n{next_id}"))});
        assert!(owner::offer(&root, "https://a", ID, &offer)
            .unwrap()
            .is_some());
        v["permit"] = permit("terminal-session", 0, "0000");
        let mut retry = q.clone();
        retry.next_offer = 0;
        retry.fixture = Some(std::sync::Arc::new(|_| Err(fatal("HTTP 404"))));
        retry.maintenance().await;
        assert!(retry.next_offer >= now() + 3599000);
        assert_eq!(q.accept_grant(&v).unwrap(), Some(epoch));
        let mut until = q.pinned(epoch).unwrap();
        let mut changed = v.clone();
        changed["permit"] = permit("terminal-session", 0, "1000");
        assert_eq!(until.accept_grant(&changed).unwrap(), Some(epoch));
        assert!(until.read_only);
        assert_eq!(until.accept_grant(&v).unwrap(), None);
        v["permit"] = permit("terminal-session", 0, "0000");
        assert_eq!(until.accept_grant(&v).unwrap(), Some(epoch));
        assert!(!until.read_only);
        until.apply_header(&epoch.to_string()).unwrap();
        assert_eq!(until.until, Some(epoch));
        let end = epoch + 1000;
        let mut extension = v.clone();
        let issued = counter.get() + 1;
        extension["permit"]["issued"] = json!(issued);
        extension["permit"]["until"] = json!(end);
        extension["permit"]["sig"] = json!(sign(&format!("kassentra-idc-permit-v1\nhttps://a\n{ID}\n{epoch}\n{end}\nterminal-session\n0\n0000\n{issued}")));
        assert_eq!(until.accept_grant(&extension).unwrap(), Some(end));
        assert_eq!(until.accept_grant(&v).unwrap(), None);
        let mut monitor = until.clone();
        until.apply_header(&epoch.to_string()).unwrap();
        assert_eq!(monitor.accept_grant(&extension).unwrap(), Some(epoch));
        assert_eq!(until.until, Some(epoch));
        assert_eq!(until.accept_grant(&extension).unwrap(), Some(epoch));
        // The end told by the server is remembered, a pause in the connection or a restart is not an end.
        q.epoch = Some(epoch);
        q.close_ended().unwrap();
        assert!(q.closed().unwrap().is_empty());
        let mut later = HttpsQueue::new("https://A/", "", "", Some(ID)).unwrap();
        later.configure(&root, &root);
        assert_eq!(later.accept_grant(&extension).unwrap(), Some(end));
        assert_eq!(later.accept_grant(&v).unwrap(), None);
        later.accept_grant(&json!({"grant_until": null})).unwrap();
        later.close_ended().unwrap();
        assert_eq!(q.closed().unwrap(), [epoch]);
        assert_eq!(q.accept_grant(&v).unwrap(), None);
        let next_epoch = epoch + 2000;
        let stamp = issued + 1;
        let long_end = stamp + WORK_LEFT_MAX + 1;
        let new_grant = |epoch: u64, stamp: u64| {
            json!({
                "grant_until": epoch, "shift_id": epoch,
                "permit": {"key":id,"issued":stamp,"until":long_end,"scope":"terminal-session",
                "limits":"0000","phone_until":0,
                "sig":sign(&format!("kassentra-idc-permit-v1\nhttps://a\n{ID}\n{epoch}\n{long_end}\nterminal-session\n0\n0000\n{stamp}"))}
            })
        };
        assert_eq!(
            later.accept_grant(&new_grant(next_epoch, stamp)).unwrap(),
            Some(next_epoch)
        );
        assert!(later.read_only);
        let newest = new_grant(next_epoch + 1, stamp + 1);
        assert!(later.accept_grant(&newest).unwrap().is_some());
        assert!(later.closed().unwrap().contains(&next_epoch));
        assert_eq!(
            later
                .accept_grant(&new_grant(next_epoch, stamp + 2))
                .unwrap(),
            None
        );
        std::fs::write(root.join("permit-high.json"), "{").unwrap();
        assert_eq!(later.accept_grant(&newest).unwrap(), None);
        std::fs::write(root.join("owner-keys.json"), "{").unwrap();
        assert_eq!(
            q.accept_grant(&json!({"grant_until": epoch+1})).unwrap(),
            None
        );
        owner::command(&root, &["reset".into()]).unwrap();
        owner::command(&root, &["add".into(), next.clone(), "second".into()]).unwrap();
        assert_eq!(owner::Keys::load(&root).unwrap().keys.len(), 1);
        owner::command(&root, &["remove".into(), next_id.clone()]).unwrap();
        assert!(owner::Keys::load(&root).unwrap().keys.is_empty());
        let p = root.join("leftovers-17.json");
        let mut changes = vec![json!({"kind":"git-hook","path":"hook","change":"added"}); 50];
        changes.push(json!({"kind":"ssh","path":"x".repeat(300),"change":"changed"}));
        std::fs::write(&p, json!(changes).to_string()).unwrap();
        q.fixture = Some(std::sync::Arc::new(|_| Err(Retryable("offline".into()))));
        q.maintenance().await;
        assert!(p.exists());
        q.fixture = Some(std::sync::Arc::new(|r| {
            assert_eq!(r.url().path(), "/device-agent/leftovers");
            let v: Value = serde_json::from_slice(r.body().unwrap().as_bytes().unwrap()).unwrap();
            assert_eq!(v["changes"].as_array().unwrap().len(), 50);
            assert!(v["changes"][49]["path"].as_str().unwrap().contains('2'));
            assert_eq!(v["changes"][0]["kind"], "ssh");
            assert_eq!(v["changes"][0]["path"].as_str().unwrap().len(), 200);
            Ok(Value::Null)
        }));
        q.maintenance().await;
        assert!(!p.exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn readonly_screen_defaults_to_private() {
    let mut q = HttpsQueue::new("https://a", "", "", None).unwrap();
    let mut v = json!({"grant_until": now()+10000, "readonly": true});
    for allow in [false, true] {
        if allow {
            v["readonly_screen"] = json!(true);
        }
        q.accept_grant(&v).unwrap();
        for op in [
            "idc_process_output",
            "idc_window_list",
            "idc_screen_screenshot",
            "idc_clipboard_get",
            "idc_a11y_tree",
            "idc_adb_screenshot",
            "idc_adb_info",
        ] {
            assert_eq!(q.allows(op), allow);
        }
        assert!(q.allows("idc_file_read"));
        assert!(!q.allows("idc_run"));
    }
}
