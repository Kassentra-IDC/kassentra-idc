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
    error::Error,
    fmt,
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
#[derive(Clone)]
pub struct HttpsQueue {
    #[cfg(test)]
    pub(crate) fixture: Option<Fixture>,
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
    /// C421: only reading operations for this shift; once set it stays until the shift ends.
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
        Ok(q)
    }
    /// The end of the shift as this computer accepts it.
    fn bounded(&self, end: u64) -> u64 {
        if self.read_only {
            end
        } else {
            end.min(now() + WORK_LEFT_MAX)
        }
    }
    fn accept_grant(&mut self, v: &Value) -> Result<Option<u64>> {
        let end = match v.get("grant_until") {
            Some(Value::Null) => return Ok(None),
            Some(n) => deadline(n)?,
            None => return Err(fatal("invalid grant response")),
        };
        let epoch = v.get("shift_id").map(deadline).transpose()?.unwrap_or(end);
        if epoch > end {
            return Err(fatal("invalid shift identity"));
        }
        if self.until.is_some() {
            if self.epoch != Some(epoch) {
                return Ok(None);
            }
            self.read_only |= v["readonly"] == true;
            let end = self.bounded(end);
            self.until = Some(end);
            return Ok(Some(end));
        } else {
            self.epoch = Some(epoch);
            self.read_only = v["readonly"] == true || end > now() + WORK_LEFT_MAX;
            self.sandbox = v["sandbox"] == true;
            self.files_home = v["files_home"] == true && !self.sandbox;
        }
        Ok(Some(end))
    }
    pub async fn grant(&mut self) -> Result<Option<u64>> {
        if self.device.is_none() {
            return Err(fatal("device identity required"));
        }
        let v = self
            .post(
                "/device-agent/grant",
                json!({"device_id":self.device,"token":self.token}),
                self.until.is_none(),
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
            } else if path.ends_with("/result") {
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
                let end = parse_end(v.to_str().unwrap_or(""), self.epoch.unwrap_or(1))?;
                self.until = Some(self.bounded(end));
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
