//! Single-flight job bridge with durable outbox (Codex). Mirrors scripts/sites_queue_bridge.py.
use crate::{
    pairing::sha256_hex as sha256,
    platform::private_dir_checked as private_dir,
    terminal::{command_hash, session_args, TerminalAgent},
    transport::{fatal, now, uuid, HttpsQueue, Result, Route, TransportError},
};
use anyhow::ensure;
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(crate) fn options() -> OpenOptions {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(0x20000 | 0x800);
    } // Linux O_NOFOLLOW | O_NONBLOCK
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x00200000);
    } // OPEN_REPARSE_POINT
    opts
}
#[cfg(unix)]
pub(crate) fn lock(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn flock(fd: i32, op: i32) -> i32;
    }
    // SAFETY: a live file descriptor, LOCK_EX | LOCK_NB. Released on close.
    if unsafe { flock(file.as_raw_fd(), 6) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
#[cfg(windows)]
pub(crate) fn lock(file: &File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LockFile(handle: *mut std::ffi::c_void, lo: u32, hi: u32, len: u32, high: u32) -> i32;
    }
    // SAFETY: the handle remains open for the lifetime of the outbox.
    if unsafe { LockFile(file.as_raw_handle(), 0, 0, 1, 0) } != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
fn remove(path: PathBuf) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}
fn ids(v: &Value) -> bool {
    ["id", "lease"]
        .iter()
        .all(|k| v[*k].as_str().is_some_and(uuid))
}
pub struct Outbox {
    dir: PathBuf,
    scope: String,
    _lock: File,
    #[cfg(unix)]
    directory: File,
}
impl Outbox {
    pub fn open(dir: &Path, scope: String) -> anyhow::Result<Self> {
        ensure!(
            scope.len() == 64
                && scope
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "invalid scope"
        );
        private_dir(dir)?;
        #[cfg(unix)]
        let directory = options().read(true).open(dir)?;
        #[cfg(unix)]
        let dir = {
            use std::os::fd::AsRawFd;
            ensure!(crate::platform::is_private(&directory.metadata()?, true));
            PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()))
        };
        let file = options()
            .read(true)
            .write(true)
            .create(true)
            .open(dir.join("lock"))?;
        ensure!(crate::platform::is_private(&file.metadata()?, false));
        lock(&file)?;
        remove(dir.join(".pending.tmp"))?;
        Ok(Self {
            dir: dir.to_owned(),
            scope,
            _lock: file,
            #[cfg(unix)]
            directory,
        })
    }
    fn sync(&self) -> io::Result<()> {
        #[cfg(unix)]
        self.directory.sync_all()?;
        Ok(())
    }
    fn validate(&self, v: &Value) -> anyhow::Result<u64> {
        let p = &v["payload"];
        ensure!(
            v.as_object().is_some_and(|m| m.len() == 3)
                && v["scope"] == self.scope
                && p.as_object().is_some_and(|m| m.len() == 3)
                && ids(p)
                && p["outcome"].is_object(),
            "invalid or mismatched outbox"
        );
        v["expires"]
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or_else(|| anyhow::anyhow!("invalid expiry"))
    }
    pub fn load(&self) -> anyhow::Result<Option<(Value, u64)>> {
        let file = match options().read(true).open(self.dir.join("pending.json")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            r => r?,
        };
        ensure!(crate::platform::is_private(&file.metadata()?, false));
        let mut bytes = Vec::new();
        file.take(140_001).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 140_000);
        let mut v: Value = serde_json::from_slice(&bytes)?;
        let expires = self.validate(&v)?;
        Ok(Some((v["payload"].take(), expires)))
    }
    pub fn save(&self, p: &Value, expires: u64) -> anyhow::Result<()> {
        let v = json!({"scope":self.scope,"payload":p,"expires":expires});
        self.validate(&v)?;
        let bytes = serde_json::to_vec(&v)?;
        ensure!(bytes.len() <= 140_000);
        let tmp = self.dir.join(".pending.tmp");
        let mut file = options().create_new(true).write(true).open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(tmp, self.dir.join("pending.json"))?;
        self.sync()?;
        Ok(())
    }
    pub fn clear(&self) -> io::Result<()> {
        remove(self.dir.join("pending.json"))?;
        self.sync()
    }
}

pub struct Bridge {
    epoch: Option<u64>,
    outbox: Outbox,
    pending: Option<(Value, Instant)>,
    failed: bool,
    /// C326: every image the AI looked at is also kept here for the owner (frames of the access).
    pub frames: Option<std::path::PathBuf>,
}
fn refused(reply: &Result<Value>) -> bool {
    matches!(reply, Err(TransportError::Fatal(reason)) if reason == "HTTP 400")
}
fn expiry(expires: u64, max: u64) -> Instant {
    Instant::now() + Duration::from_millis(expires.saturating_sub(now()).min(max))
}
fn lease(reply: &Value) -> Result<(&str, u64)> {
    let j = &reply["job"];
    let wire = j["op"].as_str().unwrap_or("");
    // Existing D1 leases use the old prefix. Resolve only known operations.
    let op = std::iter::once(crate::terminal::RUN_OP)
        .chain(crate::terminal::SESSION_OPS.iter().copied())
        .find(|name| {
            wire == *name
                || wire
                    .strip_prefix("rdc_")
                    .is_some_and(|suffix| name.strip_prefix("idc_") == Some(suffix))
        })
        .ok_or_else(|| fatal("invalid lease"))?;
    let bad = || fatal("invalid lease");
    if !ids(j) {
        return Err(bad());
    }
    session_args(op, &j["args"]).map_err(|_| bad())?;
    if op == "idc_run" {
        let digest =
            command_hash(j["args"]["command"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
        if reply["command_hash"] != digest {
            return Err(fatal("invalid exact terminal approval"));
        }
    } else if op == "idc_batch" {
        // C335: the server pins the exact list of commands of a batch, like the command of idc_run.
        let digest = crate::extra::batch_hash(&j["args"]["commands"]).map_err(|_| bad())?;
        if reply["command_hash"] != digest {
            return Err(fatal("invalid exact batch approval"));
        }
    } else if reply.get("command_hash").is_some() {
        return Err(bad());
    }
    Ok((op, j["expires"].as_u64().ok_or_else(bad)?))
}
impl Bridge {
    pub fn new(remote: &HttpsQueue, outbox: Outbox) -> anyhow::Result<Self> {
        let pending = match outbox.load()? {
            Some((_, end)) if end <= now() => {
                outbox.clear()?;
                None
            }
            Some((v, end)) => Some((v, expiry(end, 30000))),
            None => None,
        };
        Ok(Self {
            epoch: remote.epoch,
            outbox,
            pending,
            frames: None,
            failed: false,
        })
    }
    fn persist(&mut self, result: bool) -> Result<()> {
        if !result {
            self.failed = true;
            return Err(fatal("outbox unavailable; restart required"));
        }
        Ok(())
    }
    async fn flush(&mut self, q: &mut HttpsQueue) -> Result<&'static str> {
        let (p, end) = self
            .pending
            .as_ref()
            .ok_or_else(|| fatal("missing pending result"))?;
        let state = if Instant::now() >= *end {
            "result_expired"
        } else {
            // HTTP 400 is about this one answer (a damaged body or a shape the server does not
            // accept), not about the shift: send it once more, then drop it and go on working.
            // A repeated result is safe: the server compares it with the stored one.
            let mut reply = q.call(Route::Result, p.clone()).await;
            if refused(&reply) {
                reply = q.call(Route::Result, p.clone()).await;
            }
            if refused(&reply) {
                "result_refused"
            } else {
                match reply?["accepted"].as_bool() {
                    Some(true) => "accepted",
                    Some(false) => "result_rejected",
                    None => return Err(fatal("invalid result acknowledgement")),
                }
            }
        };
        self.persist(self.outbox.clear().is_ok())?;
        self.pending = None;
        Ok(state)
    }
    async fn upload(q: &mut HttpsQueue, j: &Value, out: &Value) -> Option<Value> {
        let text = out["_blob"].as_str()?;
        let mut meta = out["meta"].as_object()?.clone();
        let chunks = text.len().div_ceil(49152);
        if !(1..=64).contains(&chunks) {
            return None;
        }
        let raw = decode(text)?;
        for (seq, data) in text.as_bytes().chunks(49152).enumerate() {
            let ack=q.call(Route::Blob,json!({"id":j["id"],"lease":j["lease"],"seq":seq,"data":std::str::from_utf8(data).ok()?})).await.ok()?;
            if ack["stored"] != true {
                return None;
            }
        }
        meta.insert("bytes".into(), json!(raw.len()));
        meta.insert("sha256".into(), json!(sha256(&raw)));
        meta.insert("chunks".into(), json!(chunks));
        Some(json!({"image":meta}))
    }
    pub async fn step(
        &mut self,
        q: &mut HttpsQueue,
        terminal: &mut TerminalAgent,
    ) -> Result<&'static str> {
        if self.failed || self.epoch != q.epoch {
            return Err(fatal("bridge unavailable"));
        }
        if self.pending.is_some() {
            return self.flush(q).await;
        }
        let reply = q.call(Route::Poll, json!({})).await?;
        let j = reply
            .get("job")
            .ok_or_else(|| fatal("invalid poll response"))?;
        if j.is_null() {
            return Ok("idle");
        }
        let (op, expires) = lease(&reply)?;
        let end = expiry(
            expires,
            match op {
                "idc_screen_batch" => 90000,
                "idc_batch" => 120000,
                "idc_shell_exec" => (j["args"]["wait_seconds"].as_u64().unwrap_or(10) + 20) * 1000,
                "idc_run" if j["args"]["wait_seconds"].is_u64() => {
                    (j["args"]["wait_seconds"].as_u64().unwrap_or(10) + 20) * 1000
                }
                _ => 30000,
            },
        );
        if Instant::now() >= end {
            return Ok("lease_expired");
        }
        // A lost START acknowledgement must never be retried.
        let decision = q
            .call(
                Route::Result,
                json!({"id":j["id"],"lease":j["lease"],"start":true}),
            )
            .await?;
        if !decision["execute"]
            .as_bool()
            .ok_or_else(|| fatal("invalid start acknowledgement"))?
            || Instant::now() >= end
        {
            return Ok("start_denied");
        }
        // The owner may have allowed more a moment ago (the phone, for example): ask once before a refusal.
        if q.permit.is_some() && !q.allows(op) && q.grant().await?.is_none() {
            return Err(fatal("HTTP 403"));
        }
        let mut out = if !q.allows(op) {
            json!({"error":true})
        } else {
            terminal
                .execute(op, &j["args"], reply["command_hash"].as_str(), q)
                .await
                .unwrap_or_else(|err| {
                    if err
                        .to_string()
                        .contains(idc_core::pathguard::PRIVATE_FOLDER)
                    {
                        eprintln!("{}", idc_core::pathguard::PRIVATE_FOLDER);
                    }
                    json!({"error":true})
                })
        };
        if out.get("_blob").is_some() {
            if let (Some(dir), Some(raw)) = (&self.frames, out["_blob"].as_str().and_then(decode)) {
                crate::extra::keep_frame(dir, op, &raw);
            }
            out = Self::upload(q, j, &out)
                .await
                .unwrap_or_else(|| json!({"error":true}))
        }
        let p = json!({"id":j["id"],"lease":j["lease"],"outcome":out});
        self.persist(self.outbox.save(&p, expires).is_ok())?;
        self.pending = Some((p, end));
        self.flush(q).await
    }
}

pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    for (i, group) in text.as_bytes().chunks_exact(4).enumerate() {
        let mut word = 0u32;
        let mut pad = 0;
        for &ch in group {
            let n = match ch {
                b'A'..=b'Z' => ch - b'A',
                b'a'..=b'z' => ch - b'a' + 26,
                b'0'..=b'9' => ch - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' if (i + 1) * 4 == text.len() => {
                    pad += 1;
                    0
                }
                _ => return None,
            };
            if pad > 2 || (pad > 0 && ch != b'=') {
                return None;
            }
            word = word << 6 | n as u32;
        }
        out.extend_from_slice(&word.to_be_bytes()[1..4 - pad]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::TransportError::Retryable;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    const ID: &str = "11111111-1111-4111-8111-111111111111";
    fn queue() -> HttpsQueue {
        HttpsQueue::new("https://fixture.invalid", "", "", Some(ID))
            .unwrap()
            .pinned(now() + 60000)
            .unwrap()
    }
    fn body(r: &reqwest::Request) -> Value {
        serde_json::from_slice(r.body().unwrap().as_bytes().unwrap()).unwrap()
    }
    #[test]
    fn exact_approval() {
        const LEGACY_RUN: &str = "rdc_run";
        let mut r = json!({"job":{"id":ID,"lease":ID,"op":LEGACY_RUN,"args":{"command":"echo one"},"expires":1}});
        assert!(lease(&r).is_err());
        r["command_hash"] = json!(command_hash("echo one").unwrap());
        assert_eq!(lease(&r).unwrap().0, "idc_run");
        r["job"]["args"]["command"] = json!("echo two");
        assert!(lease(&r).is_err());
        r["job"]["op"] = json!("idc_system_health");
        r["job"]["args"] = json!({});
        assert!(lease(&r).is_err());
        // C335: a batch carries the pinned digest of its exact command list (the server's batchHash).
        let mut b = json!({"job":{"id":ID,"lease":ID,"op":"rdc_batch","args":{"commands":["pwd","echo ü"],"stop_on_error":true},"expires":1}});
        assert!(lease(&b).is_err());
        b["command_hash"] = json!(crate::extra::batch_hash(&b["job"]["args"]["commands"]).unwrap());
        assert_eq!(lease(&b).unwrap().0, "idc_batch");
        b["job"]["args"]["commands"] = json!(["pwd", "echo other"]);
        assert!(lease(&b).is_err());
    }
    #[tokio::test]
    async fn blob_limits() {
        let mut q = queue();
        let n = Arc::new(AtomicUsize::new(0));
        let count = n.clone();
        q.fixture = Some(Arc::new(move |r| {
            assert_eq!(r.url().path(), "/device-agent/blob");
            let b = body(&r);
            let i = count.fetch_add(1, Ordering::SeqCst);
            assert_eq!(b["seq"], i);
            assert_eq!(
                b["data"].as_str().unwrap().len(),
                if i == 0 { 49152 } else { 4 }
            );
            Ok(json!({"stored":true}))
        }));
        let key = json!({"id":ID,"lease":ID});
        let mut out = json!({"_blob":"A".repeat(49156),"meta":{"mime":"image/png"}});
        let image = Bridge::upload(&mut q, &key, &out).await.unwrap();
        assert_eq!(image["image"]["chunks"], 2);
        assert_eq!(image["image"]["bytes"], 36867);
        assert_eq!(n.load(Ordering::SeqCst), 2);
        out["_blob"] = json!("A".repeat(64 * 49152 + 4));
        assert!(Bridge::upload(&mut q, &key, &out).await.is_none());
        assert_eq!(
            sha256(&[b'a'; 1000]),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn refused_answer_does_not_end_the_shift() -> anyhow::Result<()> {
        let dir =
            std::env::temp_dir().join(format!("idc-refused-{}-{}", std::process::id(), now()));
        let mut q = queue();
        let n = Arc::new(AtomicUsize::new(0));
        let count = n.clone();
        q.fixture = Some(Arc::new(move |_| {
            match count.fetch_add(1, Ordering::SeqCst) {
                0 | 2 | 3 => Err(fatal("HTTP 400")),
                1 => Ok(json!({"accepted":true})),
                _ => Err(fatal("HTTP 401")),
            }
        }));
        let payload = json!({"id":ID,"lease":ID,"outcome":{}});
        let end = Instant::now() + Duration::from_secs(30);
        let mut b = Bridge::new(&q, Outbox::open(&dir, "a".repeat(64))?)?;
        for expected in ["accepted", "result_refused"] {
            b.outbox.save(&payload, now() + 30000)?;
            b.pending = Some((payload.clone(), end));
            assert_eq!(b.flush(&mut q).await?, expected);
            assert!(b.pending.is_none() && b.outbox.load()?.is_none());
        }
        // A lost right to work still stops everything.
        b.pending = Some((payload, end));
        assert!(b.flush(&mut q).await.is_err() && b.pending.is_some());
        assert_eq!(n.load(Ordering::SeqCst), 5);
        drop(b);
        fs::remove_dir_all(dir)?;
        Ok(())
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn reconnect_never_replays_start_or_execution() -> anyhow::Result<()> {
        use crate::shift::Config;
        use std::os::unix::fs::PermissionsExt;

        let root =
            std::env::temp_dir().join(format!("idc-reconnect-{}-{}", std::process::id(), now()));
        private_dir(&root)?;
        let agent = root.join("fake-agent");
        fs::write(
            &agent,
            r#"#!/bin/sh
read -r line
echo '{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2025-11-25"}}'
read -r initialized
while read -r line; do
 echo called >> "$IDC_DATA_DIR/calls"
 echo '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"{\"session_id\":\"s-11111111111111111111111111111111\",\"running\":false,\"output\":\"hi\",\"stderr\":\"\",\"exit_code\":0}"}]}}'
done
"#,
        )?;
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o700))?;
        let cfg = Config {
            agent,
            workspace: root.clone(),
            state_dir: root.clone(),
            scripts: root.clone(),
            adb: None,
            java_home: None,
            limits: Default::default(),
            gradle: None,
        };
        let mut t = TerminalAgent::open(&cfg, &root).await?;
        let mut q = queue();
        let epoch = q.epoch.unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let log = received.clone();
        q.fixture = Some(Arc::new(move |r| {
            let mut calls = log.lock().unwrap();
            let v = body(&r);
            assert_eq!(v["grant_until"], epoch);
            let i = calls.len();
            if matches!(i, 0 | 2 | 4 | 8) {
                assert_eq!(r.url().path(), "/device-agent/poll");
                assert_eq!(r.headers()["x-idc-wait"], "25");
            } else {
                assert_eq!(r.url().path(), "/device-agent/result");
            }
            calls.push(v);
            match i {
                0 | 2 | 4 | 8 => Ok(
                    json!({"command_hash":command_hash("echo hi").unwrap(),"job":{"id":ID,"lease":ID,"op":"idc_run","args":{"command":"echo hi"},"expires":if i==8{1}else{now()+30000}}}),
                ),
                1 | 6 => Err(Retryable("network".into())),
                3 | 5 => Ok(json!({"execute":i==5})),
                7 => Ok(json!({"accepted":true})),
                _ => panic!("unexpected POST"),
            }
        }));
        // A child forked by a parallel test holds a copy of the lock until its exec.
        let open = || {
            let busy = |e: &anyhow::Error| {
                e.downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock)
            };
            let mut result = Outbox::open(&root.join("outbox"), "a".repeat(64));
            for _ in 0..100 {
                if !result.as_ref().err().is_some_and(busy) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
                result = Outbox::open(&root.join("outbox"), "a".repeat(64));
            }
            result
        };
        let mut b = Bridge::new(&q, open()?)?;
        assert!(matches!(b.step(&mut q, &mut t).await, Err(Retryable(_))));
        assert_eq!(b.step(&mut q, &mut t).await?, "start_denied");
        assert_eq!(
            fs::read_to_string(root.join("calls"))
                .unwrap_or_default()
                .lines()
                .count(),
            0
        );
        assert!(matches!(b.step(&mut q, &mut t).await, Err(Retryable(_))));
        assert!(b.outbox.load()?.is_some());
        drop(b);
        let mut b = Bridge::new(&q, open()?)?;
        assert_eq!(b.step(&mut q, &mut t).await?, "accepted");
        assert_eq!(b.step(&mut q, &mut t).await?, "lease_expired");
        assert_eq!(
            fs::read_to_string(root.join("calls"))
                .unwrap_or_default()
                .lines()
                .count(),
            1
        );
        assert!(b.outbox.load()?.is_none());
        {
            let log = received.lock().unwrap();
            assert!(log[6] == log[7]);
            assert_eq!(log[6]["outcome"]["output"], "hi");
        }
        let payload = json!({"id":ID,"lease":ID,"outcome":{}});
        b.outbox.save(&payload, 1)?;
        drop(b);
        let mut restored = Bridge::new(&q, open()?)?;
        assert!(restored.pending.is_none() && restored.outbox.load()?.is_none());
        restored.pending = Some((payload, Instant::now()));
        assert_eq!(restored.step(&mut q, &mut t).await?, "result_expired");
        // A storage failure must block the next poll even after the file is repaired.
        fs::create_dir(root.join("outbox/pending.json"))?;
        restored.pending = Some((json!({}), Instant::now()));
        assert!(restored.step(&mut q, &mut t).await.is_err());
        fs::remove_dir(root.join("outbox/pending.json"))?;
        assert!(restored.step(&mut q, &mut t).await.is_err());
        drop(restored);
        t.close().await;
        fs::remove_dir_all(&root)?;
        Ok(())
    }
}
