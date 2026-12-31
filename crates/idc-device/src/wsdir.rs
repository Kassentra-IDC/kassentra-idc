//! Workspace files through a held folder handle.
//!
//! The path is resolved once, relative to the open workspace folder, and never leaves it (cap-std:
//! openat2 RESOLVE_BENEATH on Linux). Every later step works with the open parent folder and a plain
//! file name, so a folder replaced in the meantime does not change where the data goes.
use anyhow::{anyhow, ensure, Result};
use cap_std::fs::{Dir, File, Metadata, OpenOptions};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

pub struct Opened {
    pub dir: Dir,
    pub name: OsString,
    pub file: File,
    pub meta: Metadata,
    /// The path inside the workspace with links resolved.
    pub rel: PathBuf,
}

fn root(workspace: &Path) -> Result<Dir> {
    Ok(Dir::open_ambient_dir(
        workspace,
        cap_std::ambient_authority(),
    )?)
}

fn plain(rel: &str) -> Result<&Path> {
    let path = Path::new(rel);
    ensure!(
        !rel.is_empty()
            && path
                .components()
                .all(|c| matches!(c, Component::Normal(_) | Component::CurDir)),
        "invalid file path"
    );
    Ok(path)
}

fn parent(root: &Dir, rel: &Path) -> Result<(Dir, OsString)> {
    let name = rel
        .file_name()
        .ok_or_else(|| anyhow!("invalid file path"))?
        .to_owned();
    let dir = match rel.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(p) => root.open_dir(p).map_err(|_| anyhow!("folder not found"))?,
        None => root.try_clone()?,
    };
    Ok((dir, name))
}

/// The last name is never followed and a pipe does not block the open.
fn last(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(target_os = "linux")]
    {
        use cap_std::fs::OpenOptionsExt;
        options.custom_flags(0o400000 | 0o4000); // O_NOFOLLOW | O_NONBLOCK
    }
    options
}

/// An existing regular file of the workspace, open for reading.
pub fn open(workspace: &Path, rel: &str) -> Result<Opened> {
    let root = root(workspace)?;
    let rel = root
        .canonicalize(plain(rel)?)
        .map_err(|_| anyhow!("file not found"))?;
    let (dir, name) = parent(&root, &rel)?;
    let file = dir
        .open_with(&name, last(OpenOptions::new().read(true)))
        .map_err(|_| anyhow!("invalid file path"))?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "invalid file path");
    Ok(Opened {
        dir,
        name,
        file,
        meta,
        rel,
    })
}

/// Where a file will be written: its folder exists, the name is free or a regular file (not a link).
pub fn target(workspace: &Path, rel: &str) -> Result<(Dir, OsString)> {
    let root = root(workspace)?;
    let (dir, name) = parent(&root, plain(rel)?)?;
    if let Ok(meta) = dir.symlink_metadata(&name) {
        ensure!(meta.is_file(), "not a regular file");
    }
    Ok((dir, name))
}

pub fn create_dirs(workspace: &Path, rel: &Path) -> Result<()> {
    root(workspace)?
        .create_dir_all(rel)
        .map_err(|_| anyhow!("invalid file path"))
}

fn random_name(prefix: &str) -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut text = String::from(prefix);
    for _ in 0..2 {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u32(std::process::id());
        text.push_str(&format!("{:016x}", h.finish()));
    }
    text
}

/// Puts new content in place of `name` in one step: a new file next to it, then a rename in the same folder.
pub fn replace(dir: &Dir, name: &OsString, from: &mut dyn Read) -> Result<u64> {
    let permissions = dir
        .symlink_metadata(name)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.permissions());
    let tmp = random_name(".idc-");
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        if permissions.is_some() {
            // Closed until it has the permissions of the file it replaces.
            use cap_std::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = dir.open_with(&tmp, &options)?;
        let n = std::io::copy(from, &mut file)?;
        if let Some(p) = permissions {
            file.set_permissions(p)?;
        }
        file.sync_all()?;
        drop(file);
        dir.rename(&tmp, dir, name)?;
        Ok(n)
    })();
    if result.is_err() {
        let _ = dir.remove_file(&tmp);
    }
    result
}

/// Adds data to the end of a file. A file with a second name (hard link) is refused:
/// the other name may be outside the workspace.
pub fn append(workspace: &Path, rel: &str, data: &[u8], max: u64) -> Result<u64> {
    let (dir, name) = target(workspace, rel)?;
    // On Windows a new file replaces the old one, so a second name of the old file is not touched.
    #[cfg(windows)]
    if let Ok(old) = open(workspace, rel) {
        let total = old.meta.len() + data.len() as u64;
        ensure!(total <= max, "file too large");
        replace(&dir, &name, &mut old.file.chain(data))?;
        return Ok(total);
    }
    let mut file = dir
        .open_with(&name, last(OpenOptions::new().create(true).append(true)))
        .map_err(|_| anyhow!("invalid file path"))?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && idc_core::pathguard::names_of(&file, &meta) == 1,
        "not a regular file"
    );
    let total = meta.len() + data.len() as u64;
    ensure!(total <= max, "file too large");
    file.write_all(data)?;
    file.flush()?;
    Ok(total)
}

/// A private copy for programs that only take a path; removed when dropped.
pub struct Copy(pub PathBuf);
impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
pub fn private_copy(from: &mut File, scratch: &Path, ext: &str) -> Result<Copy> {
    let mut name = random_name("copy-");
    if !ext.is_empty() && ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
        name.push('.');
        name.push_str(ext);
    }
    let copy = Copy(scratch.join(name));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    std::io::copy(from, &mut options.open(&copy.0)?)?;
    Ok(copy)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(random_name(&format!("idc-wsdir-{tag}-")));
        fs::create_dir_all(d.join("ws/sub")).unwrap();
        fs::create_dir_all(d.join("out")).unwrap();
        fs::write(d.join("ws/sub/a.txt"), "inside\n").unwrap();
        fs::write(d.join("out/a.txt"), "outside\n").unwrap();
        d
    }

    #[test]
    fn links_inside_work_and_links_outside_do_not() {
        let d = temp("links");
        let ws = d.join("ws");
        symlink("sub/a.txt", ws.join("near.txt")).unwrap();
        symlink(d.join("out/a.txt"), ws.join("far.txt")).unwrap();
        symlink(d.join("out"), ws.join("far")).unwrap();
        assert_eq!(open(&ws, "near.txt").unwrap().rel, Path::new("sub/a.txt"));
        for bad in ["far.txt", "far/a.txt", "../out/a.txt", "/etc/hostname", ""] {
            assert!(open(&ws, bad).is_err(), "{bad}");
            assert!(target(&ws, bad).is_err(), "{bad}");
        }
        fs::hard_link(d.join("out/a.txt"), ws.join("two.txt")).unwrap();
        assert!(append(&ws, "two.txt", b"x", 1 << 20).is_err());
        let (dir, name) = target(&ws, "two.txt").unwrap();
        replace(&dir, &name, &mut &b"new"[..]).unwrap();
        assert_eq!(
            fs::read_to_string(d.join("out/a.txt")).unwrap(),
            "outside\n"
        );
        assert_eq!(fs::read_to_string(ws.join("two.txt")).unwrap(), "new");
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn long_lines_are_cut_and_closed_files_stay_closed() {
        use std::os::unix::fs::PermissionsExt;
        let d = temp("lines");
        let (ws, data) = (d.join("ws"), d.join("state/data"));
        fs::create_dir_all(&data).unwrap();
        let max = crate::extra::TEXT_MAX;
        fs::write(ws.join("big"), format!("{}\nlast\n", "x".repeat(max * 3))).unwrap();
        let r = crate::extra::read_lines(&ws, &serde_json::json!({"path":"big"})).unwrap();
        assert_eq!(r["total_lines"], 2);
        assert!(r["text"].as_str().unwrap().ends_with("2: last\n"));
        let own = ws.join("own");
        fs::write(&own, "a\n").unwrap();
        fs::set_permissions(&own, fs::Permissions::from_mode(0o600)).unwrap();
        let edit = serde_json::json!({"path":"own","start_line":1,"end_line":1,"new_text":"b"});
        crate::extra::edit_lines(&ws, &data, &edit).unwrap();
        assert_eq!(
            fs::metadata(&own).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(d).unwrap();
    }

    /// A folder that is being replaced all the time never leads a read or a write outside.
    #[test]
    fn a_moving_folder_keeps_every_operation_inside() {
        let d = temp("moving");
        let (ws, data) = (d.join("ws"), d.join("state/data"));
        fs::create_dir_all(&data).unwrap();
        symlink(d.join("out"), ws.join("link")).unwrap();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let (s, w) = (stop.clone(), ws.clone());
        let t = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                for (a, b) in [
                    ("sub", "keep"),
                    ("link", "sub"),
                    ("sub", "link"),
                    ("keep", "sub"),
                ] {
                    fs::rename(w.join(a), w.join(b)).unwrap();
                }
            }
        });
        let mut done = 0;
        for i in 0..400 {
            if let Ok(r) = crate::extra::read_lines(&ws, &serde_json::json!({"path":"sub/a.txt"})) {
                assert!(!r["text"].as_str().unwrap().contains("outside"));
                done += 1;
            }
            let e = crate::extra::edit_lines(
                &ws,
                &data,
                &serde_json::json!({"path":"sub/a.txt","start_line":1,"end_line":1,"new_text":format!("edit {i}")}),
            );
            if let Some(id) = e
                .ok()
                .and_then(|e| e["backup_id"].as_str().map(str::to_owned))
            {
                let _ = crate::extra::restore(&ws, &data, &serde_json::json!({"backup_id": id}));
            }
            let _ = append(&ws, "sub/a.txt", b"more\n", 1 << 20);
        }
        stop.store(true, Ordering::Relaxed);
        t.join().unwrap();
        assert!(done > 0);
        assert_eq!(
            fs::read_to_string(d.join("out/a.txt")).unwrap(),
            "outside\n"
        );
        assert_eq!(fs::read_dir(d.join("out")).unwrap().count(), 1);
        fs::remove_dir_all(d).unwrap();
    }
}
