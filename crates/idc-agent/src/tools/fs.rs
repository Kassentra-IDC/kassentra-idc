//! Файловые инструменты: чтение, запись, правка, список каталога, поиск, перемещение.
//!
//! Все операции выполняются относительно дескриптора корня (`Guard`). Блокирующие
//! вызовы обёрнуты в `spawn_blocking`; в циклах проверяется отмена.

use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use cap_std::fs::{Dir, OpenOptions};
use futures::future::BoxFuture;
use idc_core::args::{arg_bool, arg_str, arg_str_opt, arg_u64};
use idc_core::error::{IdcError, Result};
use idc_core::ids::new_id;
use idc_core::pathguard::Guard;
use idc_core::tool::{validate_args, ToolSpec};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::ctx::ToolCtx;
use crate::tools::{Registry, Tool};

const DEFAULT_READ_LINES: u64 = 1000;
const MAX_READ_LINES: u64 = 10_000;
const MAX_EDIT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_HASH_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_LIST_DEPTH: u64 = 10;
const DEFAULT_LIST_ENTRIES: u64 = 1000;
const DEFAULT_SEARCH_RESULTS: u64 = 200;
const BINARY_PROBE_BYTES: usize = 8 * 1024;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(&h.finalize())
}

fn read_opts(guard: &Guard) -> OpenOptions {
    let mut o = OpenOptions::new();
    o.read(true);
    if !guard.allows_symlinks() {
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use cap_std::fs::OpenOptionsExt;
            o.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        }
    }
    o
}

fn hash_of(guard: &Guard, parent: &Dir, name: &OsStr) -> Result<Option<String>> {
    let (mut f, meta) = match guard.open_file_in_parent(parent, name) {
        Ok(opened) => opened,
        Err(e) if e.code() == "not_found" => return Ok(None),
        Err(e) => return Err(e),
    };
    if meta.len() > MAX_HASH_BYTES {
        return Err(IdcError::TooLarge("file is too large to hash".into()));
    }
    // Ограничивает чтение, даже если сторонний процесс дописывает файл.
    let mut f = (&mut f).take(MAX_HASH_BYTES + 1);
    let mut remaining = MAX_HASH_BYTES;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| IdcError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        remaining = remaining
            .checked_sub(n as u64)
            .ok_or_else(|| IdcError::TooLarge("file is too large to hash".into()))?;
        h.update(&buf[..n]);
    }
    Ok(Some(hex(&h.finalize())))
}

fn check_cancel(cancel: &CancellationToken) -> Result<()> {
    if cancel.is_cancelled() {
        return Err(IdcError::Cancelled("cancelled by client".into()));
    }
    Ok(())
}

#[cfg(unix)]
struct LockDir {
    file: cap_std::fs::File,
    identity: (u64, u64),
}

#[cfg(unix)]
impl LockDir {
    fn open(dir: &Dir) -> Result<Self> {
        use cap_std::fs::{MetadataExt, OpenOptionsExt};

        // Новый open file description. try_clone() разделяет состояние flock.
        let mut opts = OpenOptions::new();
        opts.read(true).custom_flags(libc::O_DIRECTORY);
        let file = dir
            .open_with(".", &opts)
            .map_err(|e| IdcError::Io(format!("open directory for locking: {e}")))?;
        let meta = file.metadata().map_err(|e| IdcError::Io(e.to_string()))?;
        Ok(Self {
            file,
            identity: (meta.dev(), meta.ino()),
        })
    }

    fn lock(&self, cancel: &CancellationToken) -> Result<()> {
        use std::os::fd::AsRawFd;

        loop {
            check_cancel(cancel)?;
            if unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            match err.kind() {
                std::io::ErrorKind::Interrupted => continue,
                std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                _ => return Err(IdcError::Io(format!("lock directory: {err}"))),
            }
        }
    }
}

/// Согласует мутации IDC по идентичности каталога, включая пути через alias.
/// Блокировка освобождается при закрытии отдельно открытого дескриптора.
fn with_directory_locks<T>(
    first: &Dir,
    second: Option<&Dir>,
    cancel: &CancellationToken,
    f: impl FnOnce() -> Result<T>,
) -> Result<T> {
    #[cfg(unix)]
    let (_first, _second) = {
        let mut first = LockDir::open(first)?;
        let mut second = second.map(LockDir::open).transpose()?;
        if let Some(other) = &mut second {
            if first.identity > other.identity {
                std::mem::swap(&mut first, other);
            }
        }
        first.lock(cancel)?;
        if let Some(other) = &second {
            if other.identity != first.identity {
                other.lock(cancel)?;
            }
        }
        (first, second)
    };
    #[cfg(not(unix))]
    let _lock = {
        let _ = (first, second);
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    };
    check_cancel(cancel)?;
    f()
}

/// Атомарная замена содержимого с сохранением режима файла.
/// SHA проверяется дважды. Сторонний редактор может изменить файл между
/// последней проверкой и rename, поэтому эта проверка не является атомарным CAS.
fn atomic_write(
    guard: &Guard,
    index: usize,
    rel: &Path,
    data: &[u8],
    expected_sha256: Option<&str>,
    cancel: &CancellationToken,
) -> Result<(u64, String)> {
    let (parent, name) = guard.open_parent(index, rel)?;
    with_directory_locks(&parent, None, cancel, || {
        atomic_write_locked(guard, &parent, &name, rel, data, expected_sha256, cancel)
    })
}

/// Запись под уже взятой блокировкой каталога и с уже открытым каталогом-родителем.
fn atomic_write_locked(
    guard: &Guard,
    parent: &Dir,
    name: &OsStr,
    rel: &Path,
    data: &[u8],
    expected_sha256: Option<&str>,
    cancel: &CancellationToken,
) -> Result<(u64, String)> {
    let what = rel.display().to_string();
    let opts = read_opts(guard);

    if let Some(expected) = expected_sha256 {
        match hash_of(guard, parent, name)? {
            Some(actual) if actual == expected => {}
            Some(_) => return Err(IdcError::Conflict("file changed since it was read".into())),
            None => return Err(IdcError::NotFound(what.clone())),
        }
    }

    #[cfg(unix)]
    let mode = {
        use cap_std::fs::PermissionsExt;

        match parent.symlink_metadata(name) {
            Ok(meta) if meta.is_file() => Some(meta.permissions().mode() & 0o777),
            Ok(_) => None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(IdcError::Io(format!("{what}: {e}"))),
        }
    };

    let tmp_name = format!(".idc-tmp-{}", new_id("w"));
    let builder = cap_std::fs::DirBuilder::new();
    let mut tmp_opts = OpenOptions::new();
    tmp_opts.write(true).create_new(true);
    #[cfg(unix)]
    let builder = {
        use cap_std::fs::{DirBuilderExt, OpenOptionsExt};
        let mut builder = builder;
        builder.mode(0o700);
        tmp_opts.mode(0o600);
        builder
    };
    check_cancel(cancel)?;
    parent
        .create_dir_with(&tmp_name, &builder)
        .map_err(|e| IdcError::Io(format!("{tmp_name}: {e}")))?;

    // Каталог закрывает доступ к файлу до rename, в том числе после смены mode.
    let result = (|| -> Result<()> {
        let staging = parent
            .open_dir(&tmp_name)
            .map_err(|e| IdcError::Io(format!("{tmp_name}: {e}")))?;
        let mut tmp = staging
            .open_with("data", &tmp_opts)
            .map_err(|e| IdcError::Io(format!("{tmp_name}: {e}")))?;
        let result = (|| {
            tmp.write_all(data)
                .map_err(|e| IdcError::Io(e.to_string()))?;

            #[cfg(unix)]
            if let Some(mode) = mode {
                use cap_std::fs::{Permissions, PermissionsExt};
                tmp.set_permissions(Permissions::from_mode(mode))
                    .map_err(|e| IdcError::Io(format!("{what}: {e}")))?;
            }

            tmp.sync_all().map_err(|e| IdcError::Io(e.to_string()))?;
            drop(tmp);

            if let Some(expected) = expected_sha256 {
                match hash_of(guard, parent, name)? {
                    Some(actual) if actual == expected => {}
                    Some(_) => return Err(IdcError::Conflict("file changed during write".into())),
                    None => return Err(IdcError::NotFound(what.clone())),
                }
            }

            check_cancel(cancel)?;
            staging
                .rename("data", parent, name)
                .map_err(|e| IdcError::Io(format!("{what}: {e}")))
        })();
        if result.is_err() {
            let _ = staging.remove_file("data");
        }
        result
    })();
    let _ = parent.remove_dir(&tmp_name);
    result?;

    // Синхронизация каталога — по возможности: у `Dir` в cap-std нет `sync_all`,
    // поэтому каталог открывается как файл и синхронизируется best-effort.
    if let Ok(d) = parent.open_with(".", &opts) {
        let _ = d.sync_all();
    }
    Ok((data.len() as u64, sha256_hex(data)))
}

fn ensure_dirs(
    guard: &Guard,
    index: usize,
    rel_dir: &Path,
    cancel: &CancellationToken,
) -> Result<()> {
    let mut cur = PathBuf::new();
    for comp in rel_dir.components() {
        if matches!(comp, Component::CurDir) {
            continue;
        }
        cur.push(comp);
        match guard.open_dir(index, &cur) {
            Ok(_) => {}
            Err(e) if e.code() == "not_found" => {
                check_cancel(cancel)?;
                match guard.dir(index).create_dir(&cur) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(IdcError::Io(format!("{}: {e}", cur.display()))),
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn display_path(guard: &Guard, index: usize, rel: &Path) -> String {
    guard.root_path(index).join(rel).display().to_string()
}

fn read_text(
    guard: &Guard,
    index: usize,
    rel: &Path,
    offset: u64,
    limit: u64,
    cap_bytes: u64,
) -> Result<Value> {
    let mut file = guard.open_file(index, rel, &read_opts(guard))?.0;
    let total = guard.open_file(index, rel, &read_opts(guard))?.1.len();
    let mut head = Vec::new();
    (&file)
        .take(BINARY_PROBE_BYTES as u64)
        .read_to_end(&mut head)
        .map_err(|e| IdcError::Io(format!("{}: {e}", rel.display())))?;
    if head.contains(&0) || std::str::from_utf8(&head).is_err() {
        return Err(IdcError::InvalidArgs(
            "file looks binary; use encoding=base64".into(),
        ));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| IdcError::Io(e.to_string()))?;

    let mut reader = BufReader::new(file);
    let mut line_no = 1u64;
    let mut buf = Vec::new();
    while line_no < offset {
        buf.clear();
        let n = reader
            .skip_until(b'\n')
            .map_err(|e| IdcError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        line_no += 1;
    }

    let mut content = String::new();
    let mut overflow = false;
    let mut bytes = 0u64;
    let mut read_lines = 0u64;
    while read_lines < limit && bytes < cap_bytes {
        buf.clear();
        let n = reader
            .by_ref()
            .take((cap_bytes - bytes).saturating_add(1))
            .read_until(b'\n', &mut buf)
            .map_err(|e| IdcError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        if n as u64 > cap_bytes - bytes {
            overflow = true;
            break;
        }
        let s = String::from_utf8(buf.clone()).map_err(|_| {
            IdcError::InvalidArgs("file is not valid UTF-8; use encoding=base64".into())
        })?;
        content.push_str(&s);
        bytes += n as u64;
        read_lines += 1;
    }

    let truncated = overflow
        || !reader
            .fill_buf()
            .map_err(|e| IdcError::Io(e.to_string()))?
            .is_empty();

    Ok(json!({
        "content": content,
        "start_line": offset,
        "next_line": offset + read_lines,
        "truncated": truncated,
        "total_bytes": total
    }))
}

fn read_binary(
    guard: &Guard,
    index: usize,
    rel: &Path,
    offset_bytes: u64,
    max_bytes: u64,
    with_hash: bool,
) -> Result<Value> {
    let (mut file, meta) = guard.open_file(index, rel, &read_opts(guard))?;
    let total = meta.len();
    let mut out = json!({});
    let data = if offset_bytes >= total {
        Vec::new()
    } else {
        file.seek(SeekFrom::Start(offset_bytes))
            .map_err(|e| IdcError::Io(e.to_string()))?;
        let mut buf = Vec::new();
        (&file)
            .take(max_bytes)
            .read_to_end(&mut buf)
            .map_err(|e| IdcError::Io(e.to_string()))?;
        buf
    };
    let next_offset = offset_bytes + data.len() as u64;
    out["data"] = json!(BASE64.encode(&data));
    out["next_offset"] = json!(next_offset);
    out["total_bytes"] = json!(total);
    if with_hash {
        if total > MAX_HASH_BYTES {
            return Err(IdcError::TooLarge("file is too large to hash".into()));
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|e| IdcError::Io(e.to_string()))?;
        let mut h = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| IdcError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        out["sha256"] = json!(hex(&h.finalize()));
    }
    Ok(out)
}

pub struct ReadFileTool;

impl Tool for ReadFileTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_read_file",
            description: "Read a file inside the allowed roots. Text mode returns lines by offset and limit (up to 10,000 lines per call); base64 mode returns raw bytes for binary files. If you don't know the path yet, use idc_list_dir or idc_search first. Read-only.",
            input_schema: object_schema(
                json!({
                    "path": {"type": "string", "description": "File path, absolute or relative to an allowed root."},
                    "encoding": {"type": "string", "description": "text (default) or base64 for binary files."},
                    "offset": {"type": "integer", "description": "First line to return, 1-based, in text mode. Default 1."},
                    "limit": {"type": "integer", "description": "Max lines to return in text mode. Default 1000, max 10000."},
                    "offset_bytes": {"type": "integer", "description": "Byte offset to start from in base64 mode. Default 0."},
                    "max_bytes": {"type": "integer", "description": "Max bytes to return in base64 mode. Capped by the agent's read limit."},
                    "with_hash": {"type": "boolean", "description": "Also return the sha256 of the file. Default false."}
                }),
                &["path"],
            ),
        }
    }

    fn call<'a>(
        &'a self,
        args: &'a Value,
        ctx: &'a ToolCtx,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async move {
            validate_args(&self.spec(), args)?;
            let path = arg_str(args, "path")?;
            let encoding = arg_str_opt(args, "encoding")?.unwrap_or("text").to_string();
            let offset = arg_u64(args, "offset")?.unwrap_or(1).max(1);
            let limit = arg_u64(args, "limit")?
                .unwrap_or(DEFAULT_READ_LINES)
                .min(MAX_READ_LINES);
            let offset_bytes = arg_u64(args, "offset_bytes")?.unwrap_or(0);
            let max_bytes = arg_u64(args, "max_bytes")?
                .unwrap_or(ctx.limits.read_bytes)
                .min(ctx.limits.base64_max_bytes);
            let with_hash = arg_bool(args, "with_hash")?.unwrap_or(false);

            let (index, rel) = ctx.guard.locate(path)?;
            let guard = ctx.guard.clone();
            let cap = ctx.limits.read_bytes;
            let rel2 = rel.clone();
            tokio::task::spawn_blocking(move || match encoding.as_str() {
                "text" => read_text(&guard, index, &rel2, offset, limit, cap),
                "base64" => read_binary(&guard, index, &rel2, offset_bytes, max_bytes, with_hash),
                other => Err(IdcError::InvalidArgs(format!(
                    "encoding must be text or base64, got {other}"
                ))),
            })
            .await
            .map_err(|e| IdcError::Internal(format!("read task: {e}")))?
        })
    }
}

pub struct WriteFileTool;

impl Tool for WriteFileTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_write_file",
            description: "Create or overwrite a file inside the allowed roots. The write is atomic (temp file in the same folder, then rename), so nobody sees a half-written file. Pass expected_sha256 to refuse the write if the file changed since you read it. To change a few lines, idc_edit_file is safer. Changes files, so the agent's policy may deny it (denied in the restricted profile).",
            input_schema: object_schema(
                json!({
                    "path": {"type": "string", "description": "Target file path inside an allowed root."},
                    "content": {"type": "string", "description": "The full new content of the file, UTF-8 text."},
                    "create_dirs": {"type": "boolean", "description": "Create missing parent folders. Default false."},
                    "expected_sha256": {"type": "string", "description": "Write only if the current file has this sha256 (get it from idc_read_file or idc_file_info with with_hash)."}
                }),
                &["path", "content"],
            ),
        }
    }

    fn call<'a>(
        &'a self,
        args: &'a Value,
        ctx: &'a ToolCtx,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async move {
            validate_args(&self.spec(), args)?;
            let path = arg_str(args, "path")?;
            let content = arg_str(args, "content")?.to_string();
            let create_dirs = arg_bool(args, "create_dirs")?.unwrap_or(false);
            let expected = arg_str_opt(args, "expected_sha256")?.map(str::to_string);

            let (index, rel) = ctx.guard.locate(path)?;
            let guard = ctx.guard.clone();
            let rel2 = rel.clone();
            let written = tokio::task::spawn_blocking(move || {
                if create_dirs {
                    if let Some(parent) = rel2.parent() {
                        ensure_dirs(&guard, index, parent, &cancel)?;
                    }
                }
                atomic_write(
                    &guard,
                    index,
                    &rel2,
                    content.as_bytes(),
                    expected.as_deref(),
                    &cancel,
                )
            })
            .await
            .map_err(|e| IdcError::Internal(format!("write task: {e}")))??;

            Ok(json!({
                "path": path,
                "bytes_written": written.0,
                "sha256": written.1
            }))
        })
    }
}

pub struct EditFileTool;

impl Tool for EditFileTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_edit_file",
            description: "Replace exact text in a file. old_string must occur exactly expected_replacements times (default 1), otherwise nothing is changed and you get an error, so include enough surrounding text to make it unique. Works on files up to 8 MB. Changes files, so the agent's policy may deny it (denied in the restricted profile).",
            input_schema: object_schema(
                json!({
                    "path": {"type": "string", "description": "File path inside an allowed root."},
                    "old_string": {"type": "string", "description": "Exact text to find, including spaces, indentation and line breaks."},
                    "new_string": {"type": "string", "description": "Replacement text. An empty string deletes old_string."},
                    "expected_replacements": {"type": "integer", "description": "How many occurrences must be found and replaced. Default 1."},
                    "expected_sha256": {"type": "string"}
                }),
                &["path", "old_string", "new_string"],
            ),
        }
    }

    fn call<'a>(
        &'a self,
        args: &'a Value,
        ctx: &'a ToolCtx,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async move {
            validate_args(&self.spec(), args)?;
            let path = arg_str(args, "path")?.to_string();
            let old_string = arg_str(args, "old_string")?.to_string();
            let new_string = arg_str(args, "new_string")?.to_string();
            let expected_replacements = arg_u64(args, "expected_replacements")?.unwrap_or(1);
            let expected = arg_str_opt(args, "expected_sha256")?.map(str::to_string);
            if old_string.is_empty() {
                return Err(IdcError::InvalidArgs("old_string must not be empty".into()));
            }

            let (index, rel) = ctx.guard.locate(&path)?;
            let guard = ctx.guard.clone();
            let rel2 = rel.clone();
            let out = tokio::task::spawn_blocking(move || {
                let (parent, name) = guard.open_parent(index, &rel2)?;
                with_directory_locks(&parent, None, &cancel, || {
                    let (file, meta) = guard.open_file_in_parent(&parent, &name)?;
                    if meta.len() > MAX_EDIT_BYTES {
                        return Err(IdcError::TooLarge("file is too large to edit".into()));
                    }
                    let mut raw = Vec::new();
                    file.take(MAX_EDIT_BYTES + 1)
                        .read_to_end(&mut raw)
                        .map_err(|e| IdcError::Io(e.to_string()))?;
                    if raw.len() as u64 > MAX_EDIT_BYTES {
                        return Err(IdcError::TooLarge("file is too large to edit".into()));
                    }
                    let snapshot = sha256_hex(&raw);
                    if expected.as_ref().is_some_and(|hash| *hash != snapshot) {
                        return Err(IdcError::Conflict("file changed since it was read".into()));
                    }
                    let text = String::from_utf8(raw)
                        .map_err(|_| IdcError::InvalidArgs("file is not valid UTF-8".into()))?;
                    let count = text.matches(&old_string).count() as u64;
                    if count != expected_replacements {
                        return Err(IdcError::InvalidArgs(format!(
                        "expected {expected_replacements} occurrences of old_string, found {count}"
                    )));
                    }
                    let new_text = text.replace(&old_string, &new_string);
                    let (bytes, sha) = atomic_write_locked(
                        &guard,
                        &parent,
                        &name,
                        &rel2,
                        new_text.as_bytes(),
                        Some(&snapshot),
                        &cancel,
                    )?;
                    Ok::<Value, IdcError>(json!({
                        "path": path,
                        "replacements": count,
                        "bytes_written": bytes,
                        "sha256": sha
                    }))
                })
            })
            .await
            .map_err(|e| IdcError::Internal(format!("edit task: {e}")))??;
            Ok(out)
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_dir(
    guard: &Guard,
    index: usize,
    rel: &Path,
    depth: u64,
    max_entries: usize,
    cancel: &CancellationToken,
    out: &mut Vec<Value>,
    truncated: &mut bool,
) -> Result<()> {
    if cancel.is_cancelled() {
        return Err(IdcError::Cancelled("cancelled by client".into()));
    }
    let dir = guard.open_dir(index, rel)?;
    let mut entries: Vec<_> = dir
        .entries()
        .map_err(|e| IdcError::Io(e.to_string()))?
        .flatten()
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        if cancel.is_cancelled() {
            return Err(IdcError::Cancelled("cancelled by client".into()));
        }
        if out.len() >= max_entries {
            *truncated = true;
            return Ok(());
        }
        let name = entry.file_name();
        let child_rel = if rel.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel.join(&name)
        };
        if guard.hides(&guard.root_path(index).join(&child_rel)) {
            continue;
        }
        let file_type = entry.file_type().map_err(|e| IdcError::Io(e.to_string()))?;
        let kind = if file_type.is_dir() {
            "dir"
        } else if file_type.is_symlink() {
            "symlink"
        } else {
            "file"
        };
        out.push(json!({
            "name": name.to_string_lossy(),
            "path": display_path(guard, index, &child_rel),
            "type": kind,
        }));
        if file_type.is_dir() && depth > 1 {
            walk_dir(
                guard,
                index,
                &child_rel,
                depth - 1,
                max_entries,
                cancel,
                out,
                truncated,
            )?;
            if *truncated {
                return Ok(());
            }
        }
    }
    Ok(())
}

pub struct ListDirTool;

impl Tool for ListDirTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_list_dir",
            description: "List a folder inside the allowed roots, optionally several levels deep. Returns names, types and sizes; symlinks are shown but not followed. A good first step to explore an unknown folder. Read-only.",
            input_schema: object_schema(
                json!({
                    "path": {"type": "string", "description": "Folder path inside an allowed root."},
                    "depth": {"type": "integer", "description": "How many levels to go down, up to 10."},
                    "max_entries": {"type": "integer", "description": "Stop after this many entries. Default 1000."}
                }),
                &["path"],
            ),
        }
    }

    fn call<'a>(
        &'a self,
        args: &'a Value,
        ctx: &'a ToolCtx,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async move {
            validate_args(&self.spec(), args)?;
            let path = arg_str(args, "path")?;
            let depth = arg_u64(args, "depth")?
                .unwrap_or(2)
                .clamp(1, MAX_LIST_DEPTH);
            let max_entries = arg_u64(args, "max_entries")?
                .unwrap_or(DEFAULT_LIST_ENTRIES)
                .min(ctx.limits.list_max_entries) as usize;
            let (index, rel) = ctx.guard.locate(path)?;
            let guard = ctx.guard.clone();
            let rel2 = rel.clone();
            tokio::task::spawn_blocking(move || {
                let mut out = Vec::new();
                let mut truncated = false;
                walk_dir(
                    &guard,
                    index,
                    &rel2,
                    depth,
                    max_entries,
                    &cancel,
                    &mut out,
                    &mut truncated,
                )?;
                Ok::<Value, IdcError>(json!({ "entries": out, "truncated": truncated }))
            })
            .await
            .map_err(|e| IdcError::Internal(format!("list task: {e}")))?
        })
    }
}

struct SearchState {
    results: Vec<Value>,
    scanned_bytes: u64,
    truncated: bool,
    reason: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn search_dir(
    guard: &Guard,
    index: usize,
    rel: &Path,
    depth: u64,
    re: &Regex,
    by_name: bool,
    max_results: usize,
    max_file_bytes: u64,
    max_scan_bytes: u64,
    deadline: Instant,
    cancel: &CancellationToken,
    st: &mut SearchState,
) -> Result<()> {
    let stop = |st: &mut SearchState| -> Result<bool> {
        check_cancel(cancel)?;
        if !st.truncated && Instant::now() >= deadline {
            st.truncated = true;
            st.reason = Some("timeout".into());
        }
        Ok(st.truncated)
    };
    if stop(st)? {
        return Ok(());
    }
    let dir = guard.open_dir(index, rel)?;
    let mut entries = Vec::new();
    for entry in dir.entries().map_err(|e| IdcError::Io(e.to_string()))? {
        if stop(st)? {
            return Ok(());
        }
        if let Ok(entry) = entry {
            entries.push(entry);
        }
    }
    entries.sort_by_cached_key(|e| e.file_name());
    for entry in entries {
        if stop(st)? {
            return Ok(());
        }
        if st.results.len() >= max_results {
            st.truncated = true;
            st.reason = Some("max_results".into());
            return Ok(());
        }
        let name = entry.file_name();
        let child_rel = if rel.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel.join(&name)
        };
        if guard.hides(&guard.root_path(index).join(&child_rel)) {
            continue;
        }
        let file_type = entry.file_type().map_err(|e| IdcError::Io(e.to_string()))?;
        if file_type.is_dir() {
            if depth > 1 {
                search_dir(
                    guard,
                    index,
                    &child_rel,
                    depth - 1,
                    re,
                    by_name,
                    max_results,
                    max_file_bytes,
                    max_scan_bytes,
                    deadline,
                    cancel,
                    st,
                )?;
            }
            continue;
        }
        let full = display_path(guard, index, &child_rel);
        if by_name {
            if re.is_match(&name.to_string_lossy()) {
                st.results.push(json!({ "path": full }));
            }
            continue;
        }
        if file_type.is_symlink() {
            continue;
        }
        let (file, meta) = match guard.open_file(index, &child_rel, &read_opts(guard)) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if meta.len() > max_file_bytes {
            continue;
        }
        let limit = max_file_bytes.min(max_scan_bytes - st.scanned_bytes);
        let mut reader = file.take(limit.saturating_add(1));
        let mut raw = Vec::new();
        let mut chunk = [0; 16384];
        loop {
            if stop(st)? {
                return Ok(());
            }
            let n = reader
                .read(&mut chunk)
                .map_err(|e| IdcError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            st.scanned_bytes = st.scanned_bytes.saturating_add(n as u64);
            if st.scanned_bytes > max_scan_bytes {
                st.truncated = true;
                st.reason = Some("max_scan_bytes".into());
                return Ok(());
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        if raw.len() as u64 > max_file_bytes {
            continue;
        }
        let text = String::from_utf8_lossy(&raw);
        for (i, line) in text.lines().enumerate() {
            if stop(st)? {
                return Ok(());
            }
            if st.results.len() >= max_results {
                st.truncated = true;
                st.reason = Some("max_results".into());
                return Ok(());
            }
            if re.is_match(line) {
                st.results.push(json!({
                    "path": full,
                    "line": i + 1,
                    "text": line
                }));
            }
        }
    }
    stop(st)?;
    Ok(())
}

pub struct SearchTool;

impl Tool for SearchTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_search",
            description: "Search files inside the allowed roots by content (regular expression) or by file name. Limited by time, bytes scanned and number of results, so it is safe on big folders. Read-only.",
            input_schema: object_schema(
                json!({
                    "path": {"type": "string", "description": "Folder or file to search in, inside an allowed root."},
                    "pattern": {"type": "string", "description": "Regular expression to match file contents or file names."},
                    "mode": {"type": "string", "description": "content (default) to search inside files, or filename to match names."},
                    "max_results": {"type": "integer", "description": "Max matches to return. Default 200."},
                    "max_file_bytes": {"type": "integer", "description": "Skip files bigger than this many bytes."},
                    "max_scan_bytes": {"type": "integer", "description": "Stop after scanning this many bytes in total."},
                    "timeout_ms": {"type": "integer", "description": "Stop the search after this many milliseconds."}
                }),
                &["path", "pattern"],
            ),
        }
    }

    fn call<'a>(
        &'a self,
        args: &'a Value,
        ctx: &'a ToolCtx,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async move {
            validate_args(&self.spec(), args)?;
            if cancel.is_cancelled() {
                return Err(IdcError::Cancelled("cancelled by client".into()));
            }
            let path = arg_str(args, "path")?;
            let pattern = arg_str(args, "pattern")?;
            let mode = arg_str_opt(args, "mode")?.unwrap_or("content");
            let by_name = match mode {
                "content" => false,
                "filename" => true,
                other => {
                    return Err(IdcError::InvalidArgs(format!(
                        "mode must be content or filename, got {other}"
                    )))
                }
            };
            let re = Regex::new(pattern)
                .map_err(|e| IdcError::InvalidArgs(format!("invalid pattern: {e}")))?;
            let max_results = arg_u64(args, "max_results")?
                .unwrap_or(DEFAULT_SEARCH_RESULTS)
                .min(ctx.limits.search_max_results) as usize;
            // Клиент может только понизить пределы, но не поднять их выше настроенных.
            let max_file_bytes = arg_u64(args, "max_file_bytes")?
                .unwrap_or(ctx.limits.search_max_file_bytes)
                .min(ctx.limits.search_max_file_bytes);
            let max_scan_bytes = arg_u64(args, "max_scan_bytes")?
                .unwrap_or(ctx.limits.search_max_scan_bytes)
                .min(ctx.limits.search_max_scan_bytes);
            let timeout_ms = arg_u64(args, "timeout_ms")?
                .unwrap_or(ctx.limits.search_timeout_ms)
                .min(ctx.limits.search_timeout_ms);

            let (index, rel) = match ctx.guard.locate(path) {
                Err(IdcError::PathDenied(msg)) if msg == idc_core::pathguard::PRIVATE_FOLDER => {
                    return Ok(
                        json!({"results":[],"truncated":false,"truncated_reason":null,"scanned_bytes":0}),
                    )
                }
                other => other?,
            };
            let guard = ctx.guard.clone();
            let rel2 = rel.clone();
            tokio::task::spawn_blocking(move || {
                let deadline = Instant::now() + std::time::Duration::from_millis(timeout_ms);
                let mut st = SearchState {
                    results: Vec::new(),
                    scanned_bytes: 0,
                    truncated: false,
                    reason: None,
                };
                search_dir(
                    &guard,
                    index,
                    &rel2,
                    MAX_LIST_DEPTH,
                    &re,
                    by_name,
                    max_results,
                    max_file_bytes,
                    max_scan_bytes,
                    deadline,
                    &cancel,
                    &mut st,
                )?;
                Ok::<Value, IdcError>(json!({
                    "results": st.results,
                    "truncated": st.truncated,
                    "truncated_reason": st.reason,
                    "scanned_bytes": st.scanned_bytes
                }))
            })
            .await
            .map_err(|e| IdcError::Internal(format!("search task: {e}")))?
        })
    }
}

fn rename_noreplace(from: &Dir, source: &OsStr, to: &Dir, dest: &OsStr) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        let source = CString::new(source.as_bytes())?;
        let dest = CString::new(dest.as_bytes())?;
        // Имена — одиночные компоненты от Guard::open_parent. Ядро проверяет
        // отсутствие получателя в той же операции, которая переносит запись.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                from.as_raw_fd(),
                source.as_ptr(),
                to.as_raw_fd(),
                dest.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "atomic no-replace rename is unavailable",
            ));
        }
        Err(err)
    }
    #[cfg(windows)]
    {
        use cap_std::fs::OpenOptionsExt;
        use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{
            FileRenameInfo, GetFinalPathNameByHandleW, SetFileInformationByHandle, DELETE,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_RENAME_INFO,
        };
        // Источник — по handle внутри Guard (сама запись, не цель ссылки); получатель —
        // итоговый путь открытого каталога. ReplaceIfExists = false: отсутствие получателя
        // проверяет файловая система в той же операции.
        let mut options = cap_std::fs::OpenOptions::new();
        options
            .access_mode(DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
        let file = from.open_with(source, &options)?;
        let mut path = vec![0u16; 32768];
        // SAFETY: буфер описан своей длиной, handle каталога жив.
        let length = unsafe {
            GetFinalPathNameByHandleW(to.as_raw_handle(), path.as_mut_ptr(), path.len() as u32, 0)
        } as usize;
        if length == 0 || length >= path.len() {
            return Err(std::io::Error::last_os_error());
        }
        path.truncate(length);
        path.push(u16::from(b'\\'));
        path.extend(dest.encode_wide());
        let head = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
        let size = head + (path.len() + 1) * 2;
        let mut buffer = vec![0u64; size.div_ceil(8)];
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: буфер обнулён (ReplaceIfExists = 0, RootDirectory = null), выровнен и
        // вмещает заголовок, имя и завершающий ноль.
        let done = unsafe {
            (*info).FileNameLength = (path.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(
                path.as_ptr(),
                info.cast::<u8>().add(head).cast::<u16>(),
                path.len(),
            );
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileRenameInfo,
                info.cast(),
                size as u32,
            )
        };
        if done == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (from, source, to, dest);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "atomic no-replace rename is unavailable on this platform",
        ))
    }
}

#[cfg(unix)]
fn check_move_parent(guard: &Guard, index: usize, parent: &Dir, name: &OsStr) -> Result<()> {
    use cap_std::fs::MetadataExt;
    if !guard.allows_symlinks() {
        return Ok(());
    }
    let identity = |dir: &Dir| {
        dir.dir_metadata()
            .map(|m| (m.dev(), m.ino()))
            .map_err(|e| IdcError::Io(e.to_string()))
    };
    for denied in guard.denied_paths() {
        let Ok(relative) = Path::new(&denied).strip_prefix(guard.root_path(index)) else {
            continue;
        };
        for ancestor in relative.ancestors().filter(|p| p.file_name() == Some(name)) {
            let (expected, _) = guard.open_parent(index, ancestor)?;
            if identity(parent)? == identity(&expected)? {
                return Err(IdcError::PathDenied(
                    idc_core::pathguard::PRIVATE_FOLDER.into(),
                ));
            }
        }
    }
    Ok(())
}

pub struct MoveTool;

impl Tool for MoveTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_move",
            description: "Rename or move a file within one allowed root. Refuses to replace an existing target unless overwrite is true. Changes files, so the agent's policy may deny it (denied in the restricted profile).",
            input_schema: object_schema(
                json!({
                    "from": {"type": "string", "description": "Current path of the file."},
                    "to": {"type": "string", "description": "New path, inside the same root."},
                    "overwrite": {"type": "boolean", "description": "Replace the target if it already exists. Default false."}
                }),
                &["from", "to"],
            ),
        }
    }

    fn call<'a>(
        &'a self,
        args: &'a Value,
        ctx: &'a ToolCtx,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async move {
            validate_args(&self.spec(), args)?;
            let from = arg_str(args, "from")?.to_string();
            let to = arg_str(args, "to")?.to_string();
            let overwrite = arg_bool(args, "overwrite")?.unwrap_or(false);
            let (idx_from, rel_from) = ctx.guard.locate(&from)?;
            let (idx_to, rel_to) = ctx.guard.locate(&to)?;
            ctx.guard.check_path(Path::new(&from), true)?;
            ctx.guard.check_path(Path::new(&to), true)?;
            if idx_from != idx_to {
                return Err(IdcError::Unsupported(
                    "move between different roots is not supported".into(),
                ));
            }
            let guard = ctx.guard.clone();
            tokio::task::spawn_blocking(move || {
                let (parent_from, name_from) = guard.open_parent(idx_from, &rel_from)?;
                let (parent_to, name_to) = guard.open_parent(idx_to, &rel_to)?;
                with_directory_locks(&parent_from, Some(&parent_to), &cancel, || {
                    #[cfg(unix)]
                    {
                        check_move_parent(&guard, idx_from, &parent_from, &name_from)?;
                        check_move_parent(&guard, idx_to, &parent_to, &name_to)?;
                    }
                    let result = if overwrite {
                        parent_from.rename(&name_from, &parent_to, &name_to)
                    } else {
                        rename_noreplace(&parent_from, &name_from, &parent_to, &name_to)
                    };
                    match result {
                        Ok(()) => Ok(json!({ "from": from, "to": to })),
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                            Err(IdcError::Conflict("destination already exists".into()))
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                            Err(IdcError::Unsupported(e.to_string()))
                        }
                        Err(e) => Err(IdcError::Io(format!("{}: {e}", rel_to.display()))),
                    }
                })
            })
            .await
            .map_err(|e| IdcError::Internal(format!("move task: {e}")))?
        })
    }
}

pub struct FileInfoTool;

impl Tool for FileInfoTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "idc_file_info",
            description: "Get facts about a file or folder without reading it: size, type, modification time, read-only flag and, on request, sha256. Use it to check that a file exists or has changed. Read-only.",
            input_schema: object_schema(
                json!({
                    "path": {"type": "string", "description": "File or folder path inside an allowed root."},
                    "with_hash": {"type": "boolean", "description": "Also compute sha256 (files up to 2 GB). Default false."}
                }),
                &["path"],
            ),
        }
    }

    fn call<'a>(
        &'a self,
        args: &'a Value,
        ctx: &'a ToolCtx,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async move {
            validate_args(&self.spec(), args)?;
            let path = arg_str(args, "path")?;
            let with_hash = arg_bool(args, "with_hash")?.unwrap_or(false);
            let (index, rel) = ctx.guard.locate(path)?;
            let guard = ctx.guard.clone();
            let rel2 = rel.clone();
            tokio::task::spawn_blocking(move || {
                let meta = guard.metadata(index, &rel2)?;
                let modified_unix = meta
                    .modified()
                    .ok()
                    .and_then(|t| {
                        t.duration_since(cap_std::time::SystemTime::from_std(UNIX_EPOCH))
                            .ok()
                    })
                    .map(|d| d.as_secs());
                let mut out = json!({
                    "size": meta.len(),
                    "is_dir": meta.is_dir(),
                    "is_file": meta.is_file(),
                    "is_symlink": meta.is_symlink(),
                    "modified_unix": modified_unix,
                    "readonly": meta.permissions().readonly()
                });
                if with_hash {
                    if !meta.is_file() {
                        return Err(IdcError::InvalidArgs(
                            "hash is available only for regular files".into(),
                        ));
                    }
                    if meta.len() > MAX_HASH_BYTES {
                        return Err(IdcError::TooLarge("file is too large to hash".into()));
                    }
                    let (mut file, _) = guard.open_file(index, &rel2, &read_opts(&guard))?;
                    let mut h = Sha256::new();
                    let mut buf = [0u8; 64 * 1024];
                    loop {
                        let n = file
                            .read(&mut buf)
                            .map_err(|e| IdcError::Io(e.to_string()))?;
                        if n == 0 {
                            break;
                        }
                        h.update(&buf[..n]);
                    }
                    out["sha256"] = json!(hex(&h.finalize()));
                }
                Ok::<Value, IdcError>(out)
            })
            .await
            .map_err(|e| IdcError::Internal(format!("info task: {e}")))?
        })
    }
}

fn object_schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false
    })
}

pub fn register(r: &mut Registry) {
    r.register(Box::new(ReadFileTool));
    r.register(Box::new(WriteFileTool));
    r.register(Box::new(EditFileTool));
    r.register(Box::new(ListDirTool));
    r.register(Box::new(SearchTool));
    r.register(Box::new(MoveTool));
    r.register(Box::new(FileInfoTool));
}
