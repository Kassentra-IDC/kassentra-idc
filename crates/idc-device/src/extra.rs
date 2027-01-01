//! C324: file tools that work straight on the workspace (lines, line edits, backups, images).
//! Files are opened through the held workspace folder (wsdir.rs); links that lead out are refused.
use anyhow::{anyhow, bail, ensure, Result};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek};
use std::path::{Path, PathBuf};

use crate::wsdir;

/// Text per result: commands, process pages, file pages and line slices.
pub const TEXT_MAX: usize = 131072;
/// C376: commands and stdin text (was 1 KB).
pub const CMD_MAX: usize = 16384;
const BACKUP_DAYS: u64 = 7;
const BACKUP_KEEP: usize = 300;
const BACKUP_MAX_FILE: u64 = 50 << 20;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(data: &[u8]) -> String {
    crate::pairing::sha256_hex(data)
}

/// Backups live next to the per-shift folders (device state root), so they outlive the shift.
fn backup_dir(data: &Path) -> Result<PathBuf> {
    let dir = data.parent().unwrap_or(data).join("backups");
    if !dir.exists() {
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let mut builder = builder;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
    }
    Ok(dir)
}

/// Keeps a copy of a file before it is changed. Returns the backup id, or None when there was no file.
pub fn backup(workspace: &Path, data: &Path, rel: &str) -> Result<Option<String>> {
    let (folder, name) = wsdir::target(workspace, rel)?;
    if folder.symlink_metadata(&name).is_err() {
        return Ok(None);
    }
    keep(workspace, data, wsdir::open(workspace, rel)?)
}

fn keep(workspace: &Path, data: &Path, mut file: wsdir::Opened) -> Result<Option<String>> {
    if file.meta.len() > BACKUP_MAX_FILE {
        return Ok(None);
    }
    let rel = file.rel.to_string_lossy().replace('\\', "/");
    let dir = backup_dir(data)?;
    let created = now_ms();
    let root = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let mut n = 0;
    let (id, mut out) = loop {
        let tag = &sha256_hex(
            format!(
                "{}/{rel}:{created}:{}:{n}",
                root.display(),
                std::process::id()
            )
            .as_bytes(),
        )[..8];
        let id = format!("b-{created:013}-{tag}");
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(format!("{id}.bak")))
        {
            Ok(f) => break (id, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 100 => n += 1,
            Err(e) => return Err(e.into()),
        }
    };
    let size = std::io::copy(&mut file.file, &mut out)?;
    let info = json!({"path": rel, "root": root.display().to_string(), "created_unix": created / 1000, "size": size});
    fs::write(dir.join(format!("{id}.json")), info.to_string())?;
    prune(&dir);
    Ok(Some(id))
}

fn prune(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut ids: Vec<String> = rd
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter_map(|n| n.strip_suffix(".json").map(str::to_owned))
        .filter(|n| valid_id(n))
        .collect();
    ids.sort();
    let cutoff = now_ms().saturating_sub(BACKUP_DAYS * 86_400_000);
    let extra = ids.len().saturating_sub(BACKUP_KEEP);
    for (i, id) in ids.iter().enumerate() {
        let created: u64 = id[2..15].parse().unwrap_or(0);
        if i < extra || created < cutoff {
            let _ = fs::remove_file(dir.join(format!("{id}.bak")));
            let _ = fs::remove_file(dir.join(format!("{id}.json")));
        }
    }
}

pub fn valid_id(s: &str) -> bool {
    s.len() == 24
        && s.starts_with("b-")
        && s[2..15].bytes().all(|b| b.is_ascii_digit())
        && &s[15..16] == "-"
        && s[16..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn backup_list(workspace: &Path, data: &Path, a: &Value) -> Result<Value> {
    let guard = wsdir::guard(workspace, Path::new(a["path"].as_str().unwrap_or(".")))?;
    let dir = backup_dir(data)?;
    let filter = a["path"].as_str();
    let mut rows = Vec::new();
    let mut names: Vec<String> = fs::read_dir(&dir)?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter_map(|n| n.strip_suffix(".json").map(str::to_owned))
        .filter(|n| valid_id(n))
        .collect();
    names.sort_by(|x, y| y.cmp(x));
    for id in names {
        let Ok(text) = fs::read_to_string(dir.join(format!("{id}.json"))) else {
            continue;
        };
        let Ok(info) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let path = info["path"].as_str().unwrap_or("").to_owned();
        if filter.is_some_and(|f| f != path)
            || guard.check_path(&workspace.join(&path), false).is_err()
        {
            continue;
        }
        rows.push(json!({"id": id, "path": path.chars().take(1000).collect::<String>(),
            "created_unix": info["created_unix"].as_u64().unwrap_or(0), "size": info["size"].as_u64().unwrap_or(0)}));
        if rows.len() >= 100 {
            break;
        }
    }
    Ok(json!({ "backups": rows }))
}

/// Puts a backup back over its file; the current content is backed up first.
pub fn restore(workspace: &Path, data: &Path, a: &Value) -> Result<Value> {
    let id = a["backup_id"].as_str().unwrap_or("");
    ensure!(valid_id(id), "invalid backup id");
    let dir = backup_dir(data)?;
    let info: Value = serde_json::from_str(
        &fs::read_to_string(dir.join(format!("{id}.json")))
            .map_err(|_| anyhow!("backup not found"))?,
    )?;
    let rel = info["path"]
        .as_str()
        .ok_or_else(|| anyhow!("backup damaged"))?
        .to_owned();
    let mut saved = fs::File::open(dir.join(format!("{id}.bak")))?;
    let (folder, name) = wsdir::target(workspace, &rel)?;
    backup(workspace, data, &rel)?;
    wsdir::replace(&folder, &name, &mut saved)?;
    Ok(json!({"restored": true, "path": rel}))
}

fn read_text(file: &mut wsdir::Opened) -> Result<String> {
    const MAX: u64 = 64 << 20;
    let mut raw = Vec::new();
    (&mut file.file).take(MAX + 1).read_to_end(&mut raw)?;
    ensure!(raw.len() as u64 <= MAX, "file too large for line tools");
    ensure!(
        !raw[..raw.len().min(8192)].contains(&0),
        "file looks binary"
    );
    String::from_utf8(raw).map_err(|_| anyhow!("file is not UTF-8 text"))
}

/// Numbered lines of a text file: a range, the tail, or only lines that contain `grep`.
pub fn read_lines(workspace: &Path, a: &Value) -> Result<Value> {
    let mut opened = wsdir::open(workspace, a["path"].as_str().unwrap_or(""))?;
    ensure!(opened.meta.len() <= 1 << 30, "file too large");
    let mut head = vec![0u8; 8192];
    let n = opened.file.read(&mut head)?;
    ensure!(!head[..n].contains(&0), "file looks binary");
    opened.file.seek(std::io::SeekFrom::Start(0))?;
    let count = a["count"].as_u64().unwrap_or(200).min(2000) as usize;
    let grep = a["grep"].as_str().map(str::to_lowercase);
    let mut reader = BufReader::new(opened.file);
    let mut total = 0usize;
    let mut picked: std::collections::VecDeque<(usize, String)> = Default::default();
    let tail = a["tail"].as_u64().map(|t| t.min(2000) as usize);
    let start = a["start_line"].as_u64().unwrap_or(1).max(1) as usize;
    let mut stopped_at: Option<usize> = None;
    // A line longer than a whole answer is cut: the rest of it is passed over without keeping it.
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut reader)
            .take(TEXT_MAX as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        } else if n > TEXT_MAX {
            line.truncate(TEXT_MAX / 2);
            reader.skip_until(b'\n')?;
        }
        total += 1;
        if stopped_at.is_some() {
            continue;
        }
        let text = String::from_utf8_lossy(&line)
            .trim_end_matches('\r')
            .to_string();
        if grep
            .as_ref()
            .is_some_and(|g| !text.to_lowercase().contains(g.as_str()))
        {
            continue;
        }
        if let Some(t) = tail {
            picked.push_back((total, text));
            if picked.len() > t {
                picked.pop_front();
            }
        } else if total >= start {
            if picked.len() >= count {
                stopped_at = Some(total);
                continue;
            }
            picked.push_back((total, text));
        }
    }
    let mut out = String::new();
    let mut truncated = stopped_at.is_some();
    let mut next = stopped_at.unwrap_or(total + 1);
    let first = picked.front().map(|p| p.0).unwrap_or(start.min(total + 1));
    for (no, text) in picked.iter() {
        let row = format!("{no}: {text}\n");
        if out.len() + row.len() > TEXT_MAX {
            truncated = true;
            next = *no;
            break;
        }
        out.push_str(&row);
    }
    Ok(
        json!({"text": out, "start_line": first, "next_line": next, "total_lines": total, "truncated": truncated}),
    )
}

/// Replaces lines start..end (inclusive) with new text; end = start - 1 inserts.
pub fn edit_lines(workspace: &Path, data: &Path, a: &Value) -> Result<Value> {
    let mut opened = wsdir::open(workspace, a["path"].as_str().unwrap_or(""))?;
    let text = read_text(&mut opened)?;
    if let Some(want) = a["expected_sha256"].as_str() {
        ensure!(
            sha256_hex(text.as_bytes()) == want,
            "file changed since it was read (sha256 differs)"
        );
    }
    let crlf = text.contains("\r\n");
    let eol = if crlf { "\r\n" } else { "\n" };
    let ends_with_newline = text.ends_with('\n');
    let mut lines: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    if ends_with_newline {
        lines.pop();
    }
    let start = a["start_line"]
        .as_u64()
        .ok_or_else(|| anyhow!("start_line"))? as usize;
    let end = a["end_line"].as_u64().ok_or_else(|| anyhow!("end_line"))? as usize;
    ensure!(
        start >= 1 && start <= lines.len() + 1,
        "start_line is past the end of the file ({} lines)",
        lines.len()
    );
    ensure!(
        end + 1 >= start && end <= lines.len(),
        "end_line out of range ({} lines)",
        lines.len()
    );
    let new_text = a["new_text"].as_str().unwrap_or("");
    let mut replacement: Vec<String> = new_text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_owned())
        .collect();
    if new_text.ends_with('\n') || new_text.is_empty() {
        replacement.pop();
    }
    let mut result: Vec<String> = lines[..start - 1].iter().map(|s| s.to_string()).collect();
    result.extend(replacement);
    result.extend(lines[end..].iter().map(|s| s.to_string()));
    let mut body = result.join(eol);
    if ends_with_newline || (text.is_empty() && !body.is_empty()) {
        body.push_str(eol);
    }
    let (folder, name) = (opened.dir.try_clone()?, opened.name.clone());
    opened.file.seek(std::io::SeekFrom::Start(0))?;
    let backup_id = keep(workspace, data, opened)?;
    wsdir::replace(&folder, &name, &mut body.as_bytes())?;
    Ok(
        json!({"bytes_written": body.len(), "total_lines": result.len(), "sha256": sha256_hex(body.as_bytes()), "backup_id": backup_id}),
    )
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Width and height of a JPEG (SOF marker) or PNG (IHDR).
pub fn image_size(data: &[u8]) -> Option<(u64, u64)> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") && data.len() > 24 {
        let w = u32::from_be_bytes(data[16..20].try_into().ok()?) as u64;
        let h = u32::from_be_bytes(data[20..24].try_into().ok()?) as u64;
        return Some((w, h));
    }
    if !data.starts_with(&[0xff, 0xd8]) {
        return None;
    }
    let mut i = 2;
    while i + 9 < data.len() {
        if data[i] != 0xff {
            i += 1;
            continue;
        }
        let marker = data[i + 1];
        let len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
        if matches!(marker, 0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf) {
            let h = u16::from_be_bytes([data[i + 5], data[i + 6]]) as u64;
            let w = u16::from_be_bytes([data[i + 7], data[i + 8]]) as u64;
            return Some((w, h));
        }
        i += 2 + len;
    }
    None
}

/// An image file or one PDF page as a JPEG (max width 1600) for the AI to see.
pub async fn image_read(workspace: &Path, scratch: &Path, a: &Value) -> Result<Value> {
    let mut opened = wsdir::open(workspace, a["path"].as_str().unwrap_or(""))?;
    ensure!(opened.meta.len() <= 100 << 20, "file too large");
    let ext = opened
        .rel
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut raw = Vec::new();
    if ext != "pdf" {
        opened.file.read_to_end(&mut raw)?;
        opened.file.seek(std::io::SeekFrom::Start(0))?;
    }
    // The tools below take only a path: they get a private copy, not the workspace path.
    let file = wsdir::private_copy(&mut opened.file, scratch, &ext)?;
    let out = scratch.join(format!("image-{}-{}.jpg", std::process::id(), now_ms()));
    let mut cmd = if ext == "pdf" {
        ensure!(!cfg!(windows), "PDF pages are not available on Windows yet");
        let page = a["page"].as_u64().unwrap_or(1).to_string();
        let mut c = tokio::process::Command::new("pdftoppm");
        c.args([
            "-f",
            &page,
            "-l",
            &page,
            "-jpeg",
            "-scale-to",
            "1600",
            "-singlefile",
        ])
        .arg(&file.0)
        .arg(out.with_extension(""));
        c
    } else {
        if let Some((w, h)) = image_size(&raw) {
            if raw.len() <= 1800 * 1024 && w <= 1600 && h <= 4096 {
                let mime = if raw.starts_with(&[0xff, 0xd8]) {
                    "image/jpeg"
                } else {
                    "image/png"
                };
                return Ok(
                    json!({"_blob": base64(&raw), "meta": {"mime": mime, "width": w, "height": h}}),
                );
            }
        }
        let mut c = tokio::process::Command::new("ffmpeg");
        c.args(["-v", "error", "-y", "-i"])
            .arg(&file.0)
            .args([
                "-frames:v",
                "1",
                "-vf",
                "scale='min(1600,iw)':-2",
                "-q:v",
                "4",
                "-f",
                "image2",
                "-c:v",
                "mjpeg",
            ])
            .arg(&out);
        c
    };
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let status = tokio::time::timeout(std::time::Duration::from_secs(20), cmd.status())
        .await
        .map_err(|_| anyhow!("image conversion timed out"))?
        .map_err(|_| anyhow!("image tool missing (ffmpeg or pdftoppm)"))?;
    let result = fs::read(&out);
    let _ = fs::remove_file(&out);
    ensure!(status.success(), "could not open the image");
    let raw = result?;
    ensure!(
        !raw.is_empty() && raw.len() <= 2304 * 1024,
        "image too large"
    );
    let (w, h) = image_size(&raw).ok_or_else(|| anyhow!("image unreadable"))?;
    Ok(json!({"_blob": base64(&raw), "meta": {"mime": "image/jpeg", "width": w, "height": h}}))
}

/// Keeps one image the AI looked at (JPEG or PNG) for the owner; old recordings go after 7 days or past 300 MB.
pub fn keep_frame(dir: &Path, op: &str, raw: &[u8]) {
    let ext = if raw.starts_with(&[0xff, 0xd8]) {
        "jpg"
    } else if raw.starts_with(b"\x89PNG") {
        "png"
    } else {
        return;
    };
    if fs::create_dir_all(dir).is_err() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        if let Some(p) = dir.parent() {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
        }
    }
    let name = format!("{:013}-{}.{ext}", now_ms(), op.trim_start_matches("idc_"));
    let _ = fs::write(dir.join(name), raw);
    if let Some(root) = dir.parent() {
        prune_frames(root);
    }
}

fn prune_frames(root: &Path) {
    let Ok(rd) = fs::read_dir(root) else { return };
    let mut files: Vec<(u64, u64, PathBuf)> = Vec::new();
    for d in rd
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir())
    {
        let Ok(inner) = fs::read_dir(&d) else {
            continue;
        };
        for f in inner.filter_map(|e| e.ok()) {
            let p = f.path();
            let size = f.metadata().map(|m| m.len()).unwrap_or(0);
            let t = p
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.get(..13))
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            files.push((t, size, p));
        }
    }
    files.sort();
    let cutoff = now_ms().saturating_sub(7 * 86_400_000);
    let mut total: u64 = files.iter().map(|f| f.1).sum();
    for (t, size, p) in files {
        if t < cutoff || total > 300 << 20 {
            let _ = fs::remove_file(&p);
            total = total.saturating_sub(size);
        }
    }
}

pub fn batch_hash(commands: &Value) -> Result<String> {
    let list = commands.as_array().ok_or_else(|| anyhow!("commands"))?;
    ensure!(!list.is_empty() && list.len() <= 10, "commands");
    Ok(sha256_hex(
        format!("kassentra-batch-v1:{}", serde_json::to_string(list)?).as_bytes(),
    ))
}

pub fn marker_nonce() -> String {
    hex(&now_ms().to_be_bytes()[2..]) + &format!("{:x}", std::process::id())
}

/// Splits shell output at the end marker: (output before it, exit code, bytes up to the end of the marker line).
pub fn find_marker(text: &str, nonce: &str) -> Option<(String, i64, usize)> {
    let tag = format!("__IDC_{nonce}_");
    // cmd.exe echoes the typed line, so the first tag can be the command itself ("..._%errorlevel%"):
    // take the first tag that is followed by a number.
    let mut from = 0;
    let (at, digits, code) = loop {
        let at = from + text[from..].find(&tag)?;
        let digits: String = text[at + tag.len()..]
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '-')
            .collect();
        if let Ok(code) = digits.parse::<i64>() {
            break (at, digits, code);
        }
        from = at + tag.len();
    };
    let after = at + tag.len() + digits.len();
    let line_end = text[after..]
        .find('\n')
        .map(|i| after + i + 1)
        .unwrap_or(text.len());
    let mut before = text[..at].to_string();
    if before.ends_with('\n') {
        before.pop();
        if before.ends_with('\r') {
            before.pop();
        }
    }
    // C345: cmd.exe also prints its banner, the prompt and the typed line; the answer is what comes after that line.
    let echo = format!("{tag}%errorlevel%");
    if let Some(p) = before.find(&echo) {
        before = match before[p..].find('\n') {
            Some(i) => before[p + i + 1..].to_string(),
            None => String::new(),
        };
    }
    Some((before, code, line_end))
}

pub fn shorten(s: &str, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s.to_owned(), false);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_owned(), true)
}

pub fn ensure_text(v: &str) -> Result<()> {
    if v.contains('\0') {
        bail!("text with NUL");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        // Tests run in parallel threads of one process: a counter keeps their folders apart.
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let d =
            std::env::temp_dir().join(format!("idc-extra-{}-{}-{n}", std::process::id(), now_ms()));
        fs::create_dir_all(d.join("ws")).unwrap();
        fs::create_dir_all(d.join("data")).unwrap();
        d
    }

    #[test]
    fn lines_tail_grep_and_edit_with_backup() {
        let d = temp();
        let ws = d.join("ws");
        let data = d.join("data");
        fs::write(ws.join("a.txt"), "one\ntwo\nthree\nfour\n").unwrap();
        let r = read_lines(&ws, &json!({"path":"a.txt","tail":2})).unwrap();
        assert_eq!(r["text"], "3: three\n4: four\n");
        assert_eq!(r["total_lines"], 4);
        let g = read_lines(&ws, &json!({"path":"a.txt","grep":"T"})).unwrap();
        assert_eq!(g["text"], "2: two\n3: three\n");
        let p = read_lines(&ws, &json!({"path":"a.txt","start_line":2,"count":2})).unwrap();
        assert_eq!(p["text"], "2: two\n3: three\n");
        assert_eq!(p["next_line"], 4);
        assert_eq!(p["truncated"], true);
        let e = edit_lines(
            &ws,
            &data,
            &json!({"path":"a.txt","start_line":2,"end_line":3,"new_text":"TWO\n"}),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(ws.join("a.txt")).unwrap(),
            "one\nTWO\nfour\n"
        );
        assert_eq!(e["total_lines"], 3);
        let id = e["backup_id"].as_str().unwrap().to_owned();
        assert!(valid_id(&id));
        edit_lines(
            &ws,
            &data,
            &json!({"path":"a.txt","start_line":1,"end_line":0,"new_text":"zero"}),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(ws.join("a.txt")).unwrap(),
            "zero\none\nTWO\nfour\n"
        );
        let list = backup_list(&ws, &data, &json!({})).unwrap();
        assert_eq!(list["backups"].as_array().unwrap().len(), 2);
        restore(&ws, &data, &json!({"backup_id": id})).unwrap();
        assert_eq!(
            fs::read_to_string(ws.join("a.txt")).unwrap(),
            "one\ntwo\nthree\nfour\n"
        );
        assert!(edit_lines(
            &ws,
            &data,
            &json!({"path":"a.txt","start_line":9,"end_line":9,"new_text":""})
        )
        .is_err());
        assert!(edit_lines(&ws, &data, &json!({"path":"a.txt","start_line":1,"end_line":1,"new_text":"x","expected_sha256":"0".repeat(64)})).is_err());
        assert!(read_lines(&ws, &json!({"path":"../data/x"})).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn base64_png_size_and_marker() {
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(
            crate::bridge::decode(&base64(b"hello world")).unwrap(),
            b"hello world"
        );
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend_from_slice(&640u32.to_be_bytes());
        png.extend_from_slice(&480u32.to_be_bytes());
        png.extend_from_slice(&[0; 8]);
        assert_eq!(image_size(&png), Some((640, 480)));
        let (out, code, end) = find_marker("hello\n__IDC_ab_3\nnext", "ab").unwrap();
        assert_eq!((out.as_str(), code, end), ("hello", 3, 17));
        assert!(find_marker("hello", "ab").is_none());
        let echoed = "C:\\w>echo x & echo __IDC_ab_%errorlevel%\r\nx\r\n__IDC_ab_0\r\n\r\nC:\\w>";
        assert_eq!(find_marker(echoed, "ab").map(|m| m.1), Some(0));
        assert_eq!(find_marker(echoed, "ab").unwrap().0, "x");
        let first = "Microsoft Windows [Version 10]\r\n(c) Microsoft\r\n\r\nC:\\w>cd & echo __IDC_ab_%errorlevel%\nC:\\w\r\n__IDC_ab_0\r\n";
        assert_eq!(find_marker(first, "ab").unwrap().0, "C:\\w");
        assert_eq!(shorten("абв", 3), ("а".to_owned(), true));
    }

    #[tokio::test]
    async fn small_png_is_sent_as_it_is() {
        let d = temp();
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend_from_slice(&64u32.to_be_bytes());
        png.extend_from_slice(&48u32.to_be_bytes());
        png.extend_from_slice(&[0; 40]);
        fs::write(d.join("ws/red.png"), &png).unwrap();
        let out = image_read(&d.join("ws"), &d.join("data"), &json!({"path":"red.png"})).await;
        let out = out.expect("image_read");
        assert_eq!(out["meta"]["mime"], "image/png");
        assert_eq!(out["meta"]["width"], 64);
        let _ = fs::remove_dir_all(&d);
    }
}
