use std::collections::BTreeMap;
use std::io;
#[cfg(unix)]
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;

use crate::pathguard::Guard;

use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Intent,
    Result,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AuditMeta {
    pub path_rel: Option<String>,
    pub bytes: Option<u64>,
    pub session_id: Option<String>,
    pub extra: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub ts: String,
    pub phase: Phase,
    pub request_id: String,
    pub device_id: String,
    pub client_id: String,
    pub tool: String,
    pub risk: String,
    pub decision: String,
    pub profile: String,
    pub meta: AuditMeta,
    pub status: String,
    pub duration_ms: u64,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub full_text: Option<String>,
}

pub struct AuditWriter {
    path: PathBuf,
    full_text_tools: Vec<String>,
    max_bytes: u64,
    root: Option<Guard>,
}

fn secret_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            // Значение схемы авторизации (Bearer/Basic/Token) обязательно входит в совпадение:
            // иначе «Authorization: Bearer abc» маскируется до «*** abc» и токен утекает в журнал.
            r#"(?i)((?:set-)?cookie[ \t]*:[^\r\n]*|https?://[^/\s@]+@|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)|-----BEGIN PGP PRIVATE KEY BLOCK-----(?s:.*?)(?:-----END PGP PRIVATE KEY BLOCK-----|\z)|\b(?:gh[posr]_|github_pat_|sk[-_]|rk_|whsec_|AIza|ya29\.|glpat-|npm_|pypi-|xox[a-z]*-|SG\.|AGE-SECRET-KEY-1)[a-z0-9_.-]{4,}|\b[0-9]{7,12}:[a-z0-9_-]{16,}|(?:AKIA|ASIA)[A-Z0-9]{16}|eyJ[\w-]+\.[\w-]+\.[\w-]+|bearer\s+\S+|\b(?:[a-z_][a-z0-9_]*_)?(?:password|passwd|secret|token|api[_-]?key)\s*=\s*(?:"[^"\r\n]*"|'[^'\r\n]*')|(?:\b[a-z_][a-z0-9_]*_)?(?:password|passwd|secret|token|api[_-]?key|authorization)["'\s:=]+(?:(?:bearer|basic|token)\s+)?\S+)"#,
        )
        .expect("валидное регулярное выражение масскирования")
    })
}

/// Маскирует секреты и усекает текст до 200 символов.
pub fn sanitize(text: &str) -> String {
    let masked = secret_re().replace_all(text, "***");
    let mut out: String = masked.chars().take(200).collect();
    if masked.chars().count() > 200 {
        out.push('…');
    }
    out
}

impl AuditWriter {
    pub fn new(path: PathBuf, full_text_tools: Vec<String>, max_bytes: u64) -> Self {
        Self {
            path,
            full_text_tools,
            max_bytes,
            root: None,
        }
    }

    /// Привязывает журнал к открытому каталогу данных. Относительный путь
    /// проверяется Guard при каждом открытии каталога журнала.
    pub fn within(
        root: Guard,
        path: PathBuf,
        full_text_tools: Vec<String>,
        max_bytes: u64,
    ) -> Self {
        Self {
            path,
            full_text_tools,
            max_bytes,
            root: Some(root),
        }
    }

    /// Входит ли инструмент в список тех, для которых в журнал попадает полный текст.
    pub fn allows_full_text(&self, tool: &str) -> bool {
        self.full_text_tools.iter().any(|t| t == tool)
    }

    /// Дописывает событие. Каталог журнала заранее создаёт вызывающий код:
    /// если каталога нет, запись завершается ошибкой (fail-closed для записи, shell и ввода).
    pub fn append(&self, ev: &AuditEvent) -> std::io::Result<()> {
        let mut ev = ev.clone();
        if let Some(text) = &ev.full_text {
            if !self.full_text_tools.iter().any(|t| t == &ev.tool) {
                ev.full_text = None;
            } else {
                ev.full_text = Some(sanitize(text));
            }
        }
        if let Some(msg) = &ev.error_message {
            ev.error_message = Some(sanitize(msg));
        }

        let mut line =
            serde_json::to_vec(&ev).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        line.push(b'\n');
        self.append_line(&line)
    }

    #[cfg(unix)]
    fn append_line(&self, line: &[u8]) -> io::Result<()> {
        use std::os::unix::fs::FileExt;
        use std::path::{Component, Path};

        use crate::local_state;

        let fallback;
        let (root, path) = match &self.root {
            Some(root) => (root, self.path.as_path()),
            None => {
                let parent = self
                    .path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let name = self.path.file_name().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "missing audit file name")
                })?;
                fallback = Guard::open(&[parent.to_owned()], false).map_err(io::Error::other)?;
                (&fallback, Path::new(name))
            }
        };
        if path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid audit path",
            ));
        }
        let (dir, name) = root.open_parent(0, path).map_err(io::Error::other)?;
        let mut lock_name = name.clone();
        lock_name.push(".lock");
        let _lock = local_state::lock(&dir, &lock_name)?;
        let flags = libc::O_APPEND | libc::O_RDWR | libc::O_CREAT;
        let mut file = local_state::open_file(&dir, &name, flags, true)?;
        let length = file.metadata()?.len();
        if length > 0 {
            let mut last = [0];
            file.read_exact_at(&mut last, length - 1)?;
            if last != *b"\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "partial audit record",
                ));
            }
        }
        if length > 0 && length >= self.max_bytes {
            let archive = PathBuf::from(&name).with_extension("jsonl.1");
            // rename заменяет саму запись каталога и не следует по симлинку.
            dir.rename(&name, &dir, archive)?;
            file = local_state::open_file(&dir, &name, flags | libc::O_EXCL, true)?;
        }
        file.write_all(line)?;
        file.sync_data()?;
        dir.open(".")?.sync_all()
    }

    /// Windows (C206): та же схема — запись под межпроцессной блокировкой,
    /// ротация по размеру, путь только внутри корня через Guard.
    #[cfg(windows)]
    fn append_line(&self, line: &[u8]) -> io::Result<()> {
        use std::io::{Read, Seek, SeekFrom, Write};
        use std::path::{Component, Path};

        let fallback;
        let (root, path) = match &self.root {
            Some(root) => (root, self.path.as_path()),
            None => {
                let parent = self
                    .path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let name = self.path.file_name().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "missing audit file name")
                })?;
                fallback = Guard::open(&[parent.to_owned()], false).map_err(io::Error::other)?;
                (&fallback, Path::new(name))
            }
        };
        if path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid audit path",
            ));
        }
        let (dir, name) = root.open_parent(0, path).map_err(io::Error::other)?;
        let mut lock_name = name.clone();
        lock_name.push(".lock");
        let lock_path = dir_path(root, path).with_file_name(&lock_name);
        let _lock = crate::winlock::lock_exclusive(&lock_path)?;
        let mut opts = cap_std::fs::OpenOptions::new();
        opts.read(true).append(true).create(true);
        let mut file = dir.open_with(&name, &opts)?.into_std();
        let length = file.metadata()?.len();
        if length > 0 {
            let mut last = [0];
            file.seek(SeekFrom::Start(length - 1))?;
            file.read_exact(&mut last)?;
            if last != *b"\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "partial audit record",
                ));
            }
        }
        if length > 0 && length >= self.max_bytes {
            drop(file);
            let archive = PathBuf::from(&name).with_extension("jsonl.1");
            // На Windows переименование не заменяет существующий файл.
            match dir.remove_file(&archive) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            dir.rename(&name, &dir, &archive)?;
            file = dir.open_with(&name, &opts)?.into_std();
        }
        file.write_all(line)?;
        file.sync_data()
    }

    #[cfg(not(any(unix, windows)))]
    fn append_line(&self, _line: &[u8]) -> io::Result<()> {
        let _ = (&self.path, &self.root, self.max_bytes);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "audit locking is not implemented on this platform",
        ))
    }
}

/// Полный путь к файлу журнала внутри корня Guard (для файла-замка рядом с ним).
#[cfg(windows)]
fn dir_path(root: &Guard, rel: &std::path::Path) -> PathBuf {
    root.root_path(0).join(rel)
}

#[test]
fn private_values_are_masked() {
    for item in [
        "ghp_example",
        "github_pat_example",
        "gho_example",
        "sk-example",
        "AKIA1234567890123456",
        "xoxb-test",
        "xoxa-test",
        "xoxp-test",
        "xoxr-test",
        "xoxs-test",
        "eyJtest.part.sig",
        "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
        "Cookie: a=b; c=d",
        "Set-Cookie: a=b; HttpOnly",
        "https://user:pass@",
    ] {
        assert_eq!(sanitize(item), "***", "{item}");
    }
}

#[test]
fn credential_formats() {
    for prefix in [
        "sk_",
        "rk_",
        "whsec_",
        "ASIA",
        "AKIA",
        "AIza",
        "ya29.",
        "glpat-",
        "npm_",
        "pypi-",
        "xoxe-",
        "SG.",
        "123456789:",
        "AGE-SECRET-KEY-1",
        "ghp_",
        "gho_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-",
        "sk-ant-",
        "eyJheader.payload.",
        "API_TOKEN=",
        "PASSWORD=",
    ] {
        let value = [prefix, "ABCDEFGHIJKLMNOP"].concat();
        assert_eq!(sanitize(&value), "***", "{prefix}");
    }
    for key in ["password", "token"] {
        assert_eq!(
            sanitize(&format!("https://host/?{key}=example")),
            "https://host/?***"
        );
    }
    assert_eq!(sanitize(&["DB_PASSWORD=", "'a b c'"].concat()), "***");
    let pgp = [
        "-----BEGIN PGP ",
        "PRIVATE KEY BLOCK-----\nexample\n-----END PGP ",
        "PRIVATE KEY BLOCK-----",
    ]
    .concat();
    assert_eq!(sanitize(&pgp), "***");
}

#[test]
fn ordinary_values() {
    for text in [
        "ordinary text",
        "/home/user/task-list/file.txt",
        "cba67890456789abcdef12345678901234567890",
        "12345678-abcd-4321-8123-123456789abc",
    ] {
        assert_eq!(sanitize(text), text);
    }
}
