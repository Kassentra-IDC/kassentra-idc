//! Device pairing (MiniMax). Mirrors scripts/sites_device_pairing.py: prepare (identity.json 0600,
//! device_id uuid4, credential and code 32-byte hex), load (private regular file), payload
//! digests ("kassentra-device-v1:" / "kassentra-pairing-v1:" + value, sha256 hex), request to every
//! server listed in the config server file (one https origin per line), show-code.
//!
//! The credential and the pairing code are secrets: they are never printed, never logged
//! and never part of an error message. The Debug output of Identity is redacted.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::json;

use crate::platform::is_private;

/// Domain of the credential digest (must match the Python service).
pub const CREDENTIAL_DOMAIN: &str = "kassentra-device-v1:";
/// Domain of the pairing code digest (must match the Python service).
pub const CODE_DOMAIN: &str = "kassentra-pairing-v1:";
/// The server file may list from 1 to 4 IDC servers.
pub const MAX_SERVERS: usize = 4;
/// The state file may not be larger than this.
pub const MAX_STATE_BYTES: usize = 4096;

/// The local device identity: device id, credential and pairing code.
#[derive(Clone, PartialEq, Eq)]
pub struct Identity {
    pub device_id: String,
    pub credential: String,
    pub code: String,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The credential and the code are secrets: they never reach a log.
        f.debug_struct("Identity")
            .field("device_id", &self.device_id)
            .field("credential", &"<redacted>")
            .field("code", &"<redacted>")
            .finish()
    }
}

/// A source of cryptographically strong random bytes.
///
/// Linux reads /dev/urandom. Windows uses the system-preferred BCrypt RNG.
pub trait RandomSource {
    /// Fills the whole buffer with random bytes.
    fn fill(&mut self, dest: &mut [u8]) -> Result<()>;
}

/// The random source of the platform.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRandom;

impl RandomSource for OsRandom {
    fn fill(&mut self, dest: &mut [u8]) -> Result<()> {
        #[cfg(unix)]
        {
            let mut file = fs::File::open("/dev/urandom").context("cannot open /dev/urandom")?;
            file.read_exact(dest).context("cannot read /dev/urandom")?;
            Ok(())
        }
        #[cfg(windows)]
        {
            #[link(name = "bcrypt")]
            unsafe extern "system" {
                fn BCryptGenRandom(
                    handle: *mut std::ffi::c_void,
                    data: *mut u8,
                    len: u32,
                    flags: u32,
                ) -> i32;
            }
            let len = u32::try_from(dest.len())?;
            // SAFETY: valid writable buffer, system-preferred RNG with a null provider.
            if unsafe { BCryptGenRandom(std::ptr::null_mut(), dest.as_mut_ptr(), len, 2) } != 0 {
                bail!("system random source failed");
            }
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        bail!("unsupported platform")
    }
}

/// A deterministic random source for the tests.
pub struct FixedRandom {
    pub bytes: Vec<u8>,
    pub position: usize,
}

impl RandomSource for FixedRandom {
    fn fill(&mut self, dest: &mut [u8]) -> Result<()> {
        if self.bytes.len() < self.position + dest.len() {
            bail!("fixed random source is exhausted");
        }
        dest.copy_from_slice(&self.bytes[self.position..self.position + dest.len()]);
        self.position += dest.len();
        Ok(())
    }
}

/// Creates the identity file: uuid4 device id, 32 random bytes of credential and
/// 16 random bytes of the pairing code (hex), file mode 0600, created exclusively.
pub fn prepare(path: &Path) -> Result<Identity> {
    prepare_with(path, &mut OsRandom)
}

/// Creates the identity file with an explicit random source.
pub fn prepare_with(path: &Path, rng: &mut dyn RandomSource) -> Result<Identity> {
    let device_id = uuid4(rng)?;
    let mut credential = [0u8; 32];
    rng.fill(&mut credential)?;
    let mut code = [0u8; 16];
    rng.fill(&mut code)?;
    let identity = Identity {
        device_id,
        credential: hex(&credential),
        code: hex(&code),
    };
    write_identity(path, &identity)?;
    Ok(identity)
}

/// Writes the identity file: O_CREAT|O_EXCL|O_NOFOLLOW, mode 0600.
fn write_identity(path: &Path, identity: &Identity) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        // O_NOFOLLOW on Linux (asm-generic): the path must not be a symlink.
        options.custom_flags(O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create the identity file {}", path.display()))?;
    let body = serde_json::to_vec(&json!({
        "device_id": identity.device_id,
        "credential": identity.credential,
        "code": identity.code,
    }))?;
    file.write_all(&body)?;
    file.sync_all()?;
    let meta = file.metadata()?;
    if !is_private(&meta, false) {
        bail!("the identity file is not private");
    }
    Ok(())
}

#[cfg(unix)]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(unix)]
const O_NONBLOCK: i32 = 0o4000;

/// Reads the identity file: it must be a regular private file of the current user.
pub fn load(path: &Path) -> Result<Identity> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW: no symlink. O_NONBLOCK: no hang on a FIFO before the type check.
        options.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    let file = options
        .open(path)
        .with_context(|| format!("cannot open the identity file {}", path.display()))?;
    let meta = file.metadata()?;
    if !is_private(&meta, false) {
        bail!("pairing state must be private and owned by current user");
    }
    let mut raw = Vec::new();
    file.take(MAX_STATE_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .context("cannot read the identity file")?;
    if raw.len() > MAX_STATE_BYTES {
        bail!("state too large");
    }
    parse_identity(&raw)
}

/// Checks the format of the identity file.
pub fn parse_identity(raw: &[u8]) -> Result<Identity> {
    let value: serde_json::Value =
        serde_json::from_slice(raw).map_err(|_| anyhow!("invalid pairing state"))?;
    let object = value
        .as_object()
        .ok_or_else(|| anyhow!("invalid pairing state"))?;
    if object.len() != 3 {
        bail!("invalid pairing state");
    }
    let device_id = object
        .get("device_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("invalid pairing state"))?;
    let credential = object
        .get("credential")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("invalid pairing state"))?;
    let code = object
        .get("code")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("invalid pairing state"))?;
    if !is_uuid(device_id) || !is_lower_hex(credential, 64) || !is_lower_hex(code, 32) {
        bail!("invalid pairing state");
    }
    Ok(Identity {
        device_id: device_id.to_string(),
        credential: credential.to_string(),
        code: code.to_string(),
    })
}

/// The request body of the pairing request: the digests, never the secrets.
pub fn payload(identity: &Identity) -> serde_json::Value {
    json!({
        "device_id": identity.device_id,
        "credential_digest": digest(CREDENTIAL_DOMAIN, &identity.credential),
        "code_digest": digest(CODE_DOMAIN, &identity.code),
    })
}

/// sha256 of "domain + value", hex.
pub fn digest(domain: &str, value: &str) -> String {
    sha256_hex(format!("{domain}{value}").as_bytes())
}

/// Public comparison code, derived only from the request fields.
pub fn short_code(identity: &Identity) -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let input = format!(
        "kassentra-pairing-short-v1:{}:{}:{}",
        identity.device_id,
        digest(CREDENTIAL_DOMAIN, &identity.credential),
        digest(CODE_DOMAIN, &identity.code)
    );
    let hash = sha256(input.as_bytes());
    let bits = hash[..5].iter().fold(0u64, |v, &b| (v << 8) | u64::from(b));
    let mut result = String::with_capacity(9);
    for i in (0..8).rev() {
        if i == 3 {
            result.push('-');
        }
        result.push(ALPHABET[((bits >> (5 * i)) & 31) as usize] as char);
    }
    result
}

/// The user-only action: prints the device id and the pairing code.
/// The credential is never printed.
pub fn show_code(identity: &Identity) -> String {
    format!(
        "DEVICE_ID {}\nPAIRING_CODE {}\nSHORT_CODE {}\n",
        identity.device_id,
        identity.code,
        short_code(identity)
    )
}

/// The IDC servers of the config: one https origin per line in the "server" file,
/// C380: there is no built-in server; setup writes this file for the owner's own server.
pub fn server_origins(config_dir: &Path) -> Result<Vec<String>> {
    let path = config_dir.join("server");
    if !path.exists() {
        bail!(
            "no IDC server set: run Kassentra IDC Setup or write your server address to {}",
            path.display()
        );
    }
    let text = fs::read_to_string(&path).context("cannot read the server file")?;
    let mut origins = Vec::new();
    for token in text.split_whitespace() {
        let host = parse_origin(token).ok_or_else(|| anyhow!("invalid server origin"))?;
        origins.push(host);
    }
    if origins.is_empty() || origins.len() > MAX_SERVERS {
        bail!("invalid server list");
    }
    Ok(origins)
}

/// A single server origin: https://host with a lowercase host name.
pub fn parse_origin(token: &str) -> Option<String> {
    let host = token.strip_prefix("https://")?;
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(format!("https://{host}"))
}

/// The service credential is required unless the config names the servers itself.
pub fn validate_service(service: &str, config_dir: &Path) -> Result<()> {
    if service.len() < 20 && !config_dir.join("server").exists() {
        bail!("invalid service credential");
    }
    Ok(())
}

fn pairing_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .context("cannot build the https client")
}

async fn read_limited(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    while let Some(chunk) = response.chunk().await.context("pairing response failed")? {
        if raw.len() + chunk.len() > MAX_STATE_BYTES {
            bail!("oversized response");
        }
        raw.extend_from_slice(&chunk);
    }
    Ok(raw)
}

/// Asks every server to accept the pairing: POST /device-pair/request,
/// 202 and {"pending":true} are expected, redirects are not followed.
pub async fn request(identity: &Identity, origins: &[String], service: Option<&str>) -> Result<()> {
    if origins.is_empty() {
        bail!("no server origin");
    }
    let client = pairing_client()?;
    let body = payload(identity);
    for origin in origins {
        let host = origin
            .strip_prefix("https://")
            .ok_or_else(|| anyhow!("invalid server origin"))?;
        let url = format!("https://{host}/device-pair/request");
        let mut request = client
            .post(&url)
            .header("Content-Type", "application/json")
            .json(&body);
        if let Some(service) = service {
            if !service.is_empty() {
                request = request.header("OAI-Sites-Authorization", format!("Bearer {service}"));
            }
        }
        let response = request.send().await.context("pairing request failed")?;
        let status = response.status();
        if let Some(length) = response.content_length() {
            if length > MAX_STATE_BYTES as u64 {
                bail!("oversized response");
            }
        }
        let raw = read_limited(response).await?;
        if status.as_u16() != 202 {
            bail!("pairing not accepted");
        }
        let value: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|_| anyhow!("pairing not accepted"))?;
        if value != json!({"pending": true}) {
            bail!("pairing not accepted");
        }
    }
    Ok(())
}

/// A uuid4 in the lower-case hyphenated form.
pub fn uuid4(rng: &mut dyn RandomSource) -> Result<String> {
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let h = hex(&bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// Lower-case hex of the bytes.
pub fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Lower-case hex of the given length.
pub fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The uuid form of the Python service: 8-4-4-4-12 lower-case hex.
pub fn is_uuid(value: &str) -> bool {
    let groups = [8usize, 4, 4, 4, 12];
    let parts: Vec<&str> = value.split('-').collect();
    if parts.len() != groups.len() {
        return false;
    }
    parts
        .iter()
        .zip(groups.iter())
        .all(|(part, len)| is_lower_hex(part, *len))
}

/// sha256 of the data.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = data.to_vec();
    let bit_length = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_length.to_be_bytes());
    for block in message.chunks(64) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().enumerate().take(16) {
            let mut chunk = [0u8; 4];
            chunk.copy_from_slice(&block[i * 4..i * 4 + 4]);
            *word = u32::from_be_bytes(chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// sha256 of the data, lower-case hex.
pub fn sha256_hex(data: &[u8]) -> String {
    hex(&sha256(data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn client_refuses_plain_http() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = pairing_client().unwrap();
        let result = rt.block_on(client.post("http://127.0.0.1:9/x").send());
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn long_response_without_content_length_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(b"HTTP/1.1 202 Accepted\r\nConnection: close\r\n\r\n");
            let block = vec![b'a'; 1024];
            for _ in 0..256 {
                if stream.write_all(&block).is_err() {
                    break;
                }
            }
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let response = client
            .post(format!("http://{addr}/device-pair/request"))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert!(read_limited(response).await.is_err());
        server.join().unwrap();
    }
}
