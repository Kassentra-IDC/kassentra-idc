//! Durable local laboratory registry. The database and admin CLI are owner-only.
//! No TLS/OAuth is implied by provisioning; all HTTP pairing is loopback only.
use crate::wire::{digest, valid_id};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::{
    fs::{self, OpenOptions},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone)]
pub struct Store(PathBuf);
#[derive(Debug)]
pub struct Record {
    pub id: String,
    pub name: String,
    pub credential: [u8; 32],
}
#[derive(Debug, PartialEq, Eq)]
pub enum Redeem {
    Ok,
    Denied,
    Conflict,
}

fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}
fn private(path: &Path, dir: bool) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        if dir { meta.is_dir() } else { meta.is_file() },
        "not a regular private path"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "registry path must be private (0700 directory / 0600 file)"
        );
    }
    Ok(())
}
pub fn parse_digest(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, v) in out.iter_mut().enumerate() {
        *v = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}
pub fn random_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("OS random: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
pub fn private_new(path: &Path) -> Result<std::fs::File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    Ok(o.open(path)?)
}
impl Store {
    pub fn init(path: &Path) -> Result<Self> {
        private(
            path.parent().context("database needs private directory")?,
            true,
        )?;
        private_new(path)?;
        let s = Self(path.to_owned());
        let c = s.conn()?;
        c.execute_batch("BEGIN IMMEDIATE;
          CREATE TABLE devices(id TEXT PRIMARY KEY,name TEXT NOT NULL,credential BLOB NOT NULL UNIQUE,revoked INTEGER NOT NULL CHECK(revoked IN (0,1)));
          CREATE TABLE pairing(id TEXT PRIMARY KEY,name TEXT NOT NULL,code BLOB NOT NULL UNIQUE,expires INTEGER NOT NULL);
          CREATE TABLE audit(seq INTEGER PRIMARY KEY,ts INTEGER NOT NULL,action TEXT NOT NULL,device_id TEXT NOT NULL,actor TEXT NOT NULL,outcome TEXT NOT NULL);
          PRAGMA user_version=1;
          COMMIT;")?;
        Ok(s)
    }
    pub fn existing(path: &Path) -> Result<Self> {
        let s = Self(path.to_owned());
        let c = s.conn()?;
        let version: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        ensure!(version == 1, "unsupported registry schema");
        Ok(s)
    }
    fn conn(&self) -> Result<Connection> {
        private(
            self.0
                .parent()
                .context("database needs private directory")?,
            true,
        )?;
        private(&self.0, false)?;
        let c = Connection::open_with_flags(
            &self.0,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        c.busy_timeout(Duration::from_millis(500))?;
        Ok(c)
    }
    pub fn snapshot(&self) -> Result<Vec<Record>> {
        let c = self.conn()?;
        let mut statement = c.prepare(
            "SELECT id,name,credential FROM devices WHERE revoked=0 ORDER BY id LIMIT 17",
        )?;
        let rows = statement.query_map([], |r| {
            Ok(Record {
                id: r.get(0)?,
                name: r.get(1)?,
                credential: r.get(2)?,
            })
        })?;
        let records = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        ensure!(
            records.len() <= 16
                && records
                    .iter()
                    .all(|v| valid_id(&v.id) && !v.name.is_empty() && v.name.len() <= 128),
            "invalid registry records"
        );
        Ok(records)
    }
    pub fn issue(&self, id: &str, name: &str, ttl: u64, code: &str) -> Result<()> {
        ensure!(
            valid_id(id) && !name.is_empty() && name.len() <= 128 && (1..=600).contains(&ttl),
            "invalid pairing parameters"
        );
        let hash = digest(code).context("invalid pairing code")?;
        let time = now()?;
        let mut c = self.conn()?;
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM pairing WHERE expires<=?1", [time])?;
        let active: i64 =
            tx.query_row("SELECT COUNT(*) FROM devices WHERE revoked=0", [], |r| {
                r.get(0)
            })?;
        let pending: i64 = tx.query_row("SELECT COUNT(*) FROM pairing", [], |r| r.get(0))?;
        ensure!(active + pending < 16, "registry limit");
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1 AND revoked=0)",
            [id],
            |r| r.get(0),
        )?;
        ensure!(!exists, "already active");
        tx.execute(
            "INSERT INTO pairing(id,name,code,expires) VALUES(?1,?2,?3,?4)",
            params![id, name, hash, time + ttl as i64],
        )?;
        event(&tx, "issue", id, "lab-admin", "ok")?;
        tx.commit()?;
        Ok(())
    }
    pub fn redeem(
        &self,
        id: &str,
        code: [u8; 32],
        new: [u8; 32],
        client: [u8; 32],
    ) -> Result<Redeem> {
        let mut c = self.conn()?;
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let name: Option<String> = tx
            .query_row(
                "SELECT name FROM pairing WHERE id=?1 AND code=?2 AND expires>?3",
                params![id, code, now()?],
                |r| r.get(0),
            )
            .optional()?;
        let Some(name) = name else {
            return Ok(Redeem::Denied);
        };
        let duplicate:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE credential=?1) OR EXISTS(SELECT 1 FROM pairing WHERE code=?1)",[new],|r|r.get(0))?;
        if duplicate || new == client || new == code || code == client {
            return Ok(Redeem::Conflict);
        }
        tx.execute("DELETE FROM pairing WHERE id=?1", [id])?;
        let updated=tx.execute("INSERT INTO devices(id,name,credential,revoked) VALUES(?1,?2,?3,0)
          ON CONFLICT(id) DO UPDATE SET name=excluded.name,credential=excluded.credential,revoked=0 WHERE devices.revoked=1",params![id,name,new])?;
        ensure!(updated == 1, "active device conflict");
        event(&tx, "pair", id, "pair-code", "ok")?;
        tx.commit()?;
        Ok(Redeem::Ok)
    }
    pub fn revoke(&self, id: &str) -> Result<()> {
        ensure!(valid_id(id), "invalid device id");
        let mut c = self.conn()?;
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "UPDATE devices SET revoked=1 WHERE id=?1 AND revoked=0",
            [id],
        )?;
        let pending = tx.execute("DELETE FROM pairing WHERE id=?1", [id])?;
        ensure!(n + pending > 0, "no active registration or pending pairing");
        event(&tx, "revoke", id, "lab-admin", "ok")?;
        tx.commit()?;
        Ok(())
    }
    pub fn audit(&self, action: &str, id: &str, actor: &str, outcome: &str) -> Result<()> {
        event(&self.conn()?, action, id, actor, outcome)
    }
}
fn event(c: &Connection, action: &str, id: &str, actor: &str, outcome: &str) -> Result<()> {
    c.execute(
        "INSERT INTO audit(ts,action,device_id,actor,outcome) VALUES(?1,?2,?3,?4,?5)",
        params![now()?, action, id, actor, outcome],
    )?;
    Ok(())
}
