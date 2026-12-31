//! Local owner keys and verification of signed access permits.
use crate::{
    bridge::{decode, options},
    pairing::sha256_hex,
    transport::now,
};
use anyhow::{ensure, Context, Result};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fs, io::Write, path::Path};

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct Keys {
    pub keys: Vec<Key>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Key {
    pub id: String,
    spki: String,
    name: String,
    added: u64,
}

fn der(s: &str) -> Result<Vec<u8>> {
    let bytes = decode(s).context("invalid base64")?;
    ensure!(crate::extra::base64(&bytes) == s, "invalid base64");
    Ok(bytes)
}

// DER AlgorithmIdentifier for id-ecPublicKey / prime256v1 and the BIT STRING header.
// ring accepts the uncompressed SEC1 point and validates it during verification.
const SPKI: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7,
    3, 66, 0,
];

fn public(s: &str) -> Result<Vec<u8>> {
    let bytes = der(s)?;
    ensure!(
        bytes.len() == 91 && bytes.starts_with(SPKI) && bytes[SPKI.len()] == 4,
        "invalid P-256 SPKI"
    );
    Ok(bytes)
}

impl Keys {
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join("owner-keys.json");
        match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            meta => ensure!(
                crate::platform::is_private(&meta?, false),
                "private key list required"
            ),
        }
        let file = options().read(true).open(path)?;
        ensure!(file.metadata()?.len() <= 1_048_576, "invalid key list");
        let keys: Self = serde_json::from_reader(file)?;
        for k in &keys.keys {
            ensure!(
                k.id == sha256_hex(&public(&k.spki)?)[..16],
                "invalid key id"
            );
        }
        Ok(keys)
    }

    fn verify(&self, key: &str, sig: &str, text: &str) -> Result<()> {
        let k = self
            .keys
            .iter()
            .find(|k| k.id == key)
            .context("unknown key")?;
        let bytes = public(&k.spki)?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &bytes[SPKI.len()..])
            .verify(text.as_bytes(), &der(sig)?)
            .map_err(|_| anyhow::anyhow!("signature"))
    }
}

pub(crate) fn save(dir: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    let tmp = dir.join(format!(".{name}-{}-{}", std::process::id(), now()));
    let mut file = options().write(true).create_new(true).open(&tmp)?;
    let result = (|| -> Result<()> {
        file.write_all(&serde_json::to_vec(value)?)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, dir.join(name))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

fn update(
    dir: &Path,
    reset: bool,
    action: impl FnOnce(&mut Keys) -> Result<Option<String>>,
) -> Result<Option<String>> {
    crate::platform::private_dir_checked(dir)?;
    let lock = options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(".owner-lock"))?;
    crate::bridge::lock(&lock)?;
    let mut keys = if reset {
        Keys::default()
    } else {
        Keys::load(dir)?
    };
    let id = action(&mut keys)?;
    if id.is_some() {
        save(dir, "owner-keys.json", &keys)?;
    }
    Ok(id)
}

fn add(keys: &mut Keys, spki: &str, name: &str) -> Result<Option<String>> {
    let id = sha256_hex(&public(spki)?)[..16].to_owned();
    if keys.keys.iter().any(|k| k.id == id) {
        return Ok(None);
    }
    ensure!(
        name.len() <= 512 && !name.chars().any(char::is_control),
        "invalid name"
    );
    keys.keys.push(Key {
        id: id.clone(),
        spki: spki.into(),
        name: name.into(),
        added: now(),
    });
    Ok(Some(id))
}

pub(crate) fn offer(dir: &Path, origin: &str, device: &str, v: &Value) -> Result<Option<String>> {
    let spki = v["spki"].as_str().context("spki")?;
    let id = &sha256_hex(&public(spki)?)[..16];
    let text = format!("kassentra-idc-owner-key-v1\n{origin}\n{device}\n{id}");
    update(dir, false, |keys| {
        let by = &v["by"];
        let key = by["key"].as_str().unwrap_or("");
        let sig = by["sig"].as_str().unwrap_or("");
        if !keys.keys.is_empty() && keys.verify(key, sig, &text).is_err() {
            return Ok(None);
        }
        add(keys, spki, v["name"].as_str().context("name")?)
    })
}

pub fn command(dir: &Path, args: &[String]) -> Result<()> {
    match args {
        [a] if a == "list" => {
            for k in Keys::load(dir)?.keys {
                let id = &k.id;
                println!(
                    "{} {} {} {}  {}",
                    &id[..4],
                    &id[4..8],
                    &id[8..12],
                    &id[12..],
                    k.name
                );
            }
        }
        [a, s, rest @ ..] if a == "add" && rest.len() <= 1 => {
            let name = rest.first().map_or("", String::as_str);
            if let Some(id) = update(dir, false, |k| add(k, s, name))? {
                println!("OWNER_KEY_PINNED {id}");
            }
        }
        [a, id] if a == "remove" => {
            update(dir, false, |k| {
                let n = k.keys.len();
                k.keys.retain(|v| v.id != *id);
                ensure!(n != k.keys.len(), "unknown key");
                Ok(Some(id.clone()))
            })?;
        }
        [a] if a == "reset" => {
            update(dir, true, |_| Ok(Some(String::new())))?;
        }
        _ => anyhow::bail!("owner-key list | add <spki> [name] | remove <id> | reset"),
    }
    Ok(())
}

#[derive(Clone, Deserialize)]
pub(crate) struct Permit {
    key: String,
    pub until: u64,
    pub scope: String,
    pub phone_until: u64,
    pub limits: String,
    pub issued: u64,
    sig: String,
}

pub(crate) fn check(
    dir: &Path,
    origin: &str,
    device: &str,
    epoch: u64,
    v: &Value,
) -> Result<Option<Permit>> {
    let keys = Keys::load(dir).context("key file")?;
    if keys.keys.is_empty() {
        return Ok(None);
    }
    let p: Permit = serde_json::from_value(v.clone()).context("missing or malformed permit")?;
    ensure!(
        p.until >= epoch
            && p.until < 1 << 53
            && p.issued <= now() + 300_000
            && p.limits.len() == 4
            && p.limits.bytes().all(|b| matches!(b, b'0' | b'1'))
            && matches!(
                p.scope.as_str(),
                "terminal-session"
                    | "terminal-session-android"
                    | "phone-session"
                    | "workspace-read"
            ),
        "permit fields"
    );
    let text = format!(
        "kassentra-idc-permit-v1\n{origin}\n{device}\n{epoch}\n{}\n{}\n{}\n{}\n{}",
        p.until, p.scope, p.phone_until, p.limits, p.issued
    );
    keys.verify(&p.key, &p.sig, &text)?;
    Ok(Some(p))
}
