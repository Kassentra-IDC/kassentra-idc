//! Bounded, read-only laboratory messages over the standard WebSocket transport.
use anyhow::{ensure, Context, Result};
use rmcp::model::CallToolResult;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

pub const MAX_RESPONSE: usize = 2 * 1024 * 1024;
pub const MAX_REQUEST: usize = 16 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadRequest {
    pub id: u64,
    pub path: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadResponse {
    pub id: u64,
    pub result: CallToolResult,
}

pub fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub fn valid_path(s: &str) -> bool {
    !s.is_empty() && s.len() <= 4096 && !s.contains('\0')
}

pub fn digest(token: &str) -> Option<[u8; 32]> {
    (token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| Sha256::digest(token.as_bytes()).into())
}

pub fn token_file(path: &Path) -> Result<String> {
    let token = std::fs::read_to_string(path).context("read private lab credential")?;
    let token = token.trim().to_owned();
    ensure!(
        digest(&token).is_some(),
        "credential must be 32 random bytes in hex"
    );
    Ok(token)
}
