//! Локальная аварийная остановка. STOP хранит поколение выставленного
//! флага, STOP_GEN сохраняет последнее поколение и после resume.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::io::{Read, Write};

#[cfg(unix)]
use cap_std::fs::Dir;
#[cfg(unix)]
use idc_core::local_state;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy)]
pub struct StopState {
    pub stopped: bool,
    pub generation: u64,
    #[cfg(any(unix, windows))]
    saved_generation: u64,
}

#[derive(Default)]
struct Active {
    tokens: Vec<(String, CancellationToken)>,
    watching: bool,
    delivered: Option<u64>,
}

impl Active {
    fn cancel_all(&mut self) {
        for (_, token) in self.tokens.drain(..) {
            token.cancel();
        }
    }

    fn blocked(&self, state: StopState) -> bool {
        state.stopped || (self.watching && self.delivered != Some(state.generation))
    }
}

pub struct StopFlag {
    file: PathBuf,
    active: Mutex<Active>,
}

impl StopFlag {
    pub fn new(state_dir: impl AsRef<Path>) -> Self {
        Self {
            file: state_dir.as_ref().join("STOP"),
            active: Mutex::default(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.file
    }

    fn active(&self) -> MutexGuard<'_, Active> {
        self.active.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_stopped(&self) -> bool {
        let active = self.active();
        self.snapshot().map_or(true, |state| active.blocked(state))
    }

    pub fn register(&self, request_id: impl Into<String>, token: CancellationToken) -> bool {
        let mut active = self.active();
        if self.snapshot().map_or(true, |state| active.blocked(state)) {
            token.cancel();
            return false;
        }
        active.tokens.push((request_id.into(), token));
        true
    }

    pub fn unregister(&self, request_id: &str) {
        self.active().tokens.retain(|(id, _)| id != request_id);
    }

    pub fn cancel_all(&self) {
        self.active().cancel_all();
    }

    pub fn active_count(&self) -> usize {
        self.active().tokens.len()
    }

    /// Вызывается до приёма запросов. Уже снятая остановка на момент
    /// запуска агента не относится к сессиям нового процесса.
    pub fn start_watching(&self) -> Option<u64> {
        let mut active = self.active();
        active.watching = true;
        active.delivered = self
            .snapshot()
            .ok()
            .filter(|state| !state.stopped)
            .map(|state| state.generation);
        active.delivered
    }

    pub fn cancel_for_delivery(&self) {
        let mut active = self.active();
        active.delivered = None;
        active.cancel_all();
    }

    pub fn acknowledge_delivery(&self, generation: u64) {
        self.active().delivered = Some(generation);
    }

    #[cfg(unix)]
    fn locked_dir(&self) -> io::Result<(Dir, std::fs::File)> {
        let parent = self
            .file
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing STOP directory"))?;
        let dir = Dir::open_ambient_dir(parent, cap_std::ambient_authority())?;
        let lock = local_state::lock(&dir, OsStr::new("STOP.lock"))?;
        Ok((dir, lock))
    }

    #[cfg(unix)]
    pub fn snapshot(&self) -> io::Result<StopState> {
        let (dir, _lock) = self.locked_dir()?;
        read_state(&dir)
    }

    #[cfg(unix)]
    pub fn set(&self) -> io::Result<u64> {
        let mut active = self.active();
        let result = (|| {
            let (dir, _lock) = self.locked_dir()?;
            let state = read_state(&dir)?;
            let generation = state
                .generation
                .checked_add(1)
                .ok_or_else(|| invalid_state("STOP generation exhausted"))?;
            state.persist_pending_generation(&dir)?;
            // Сначала выставляем флаг. При сбое до публикации STOP_GEN
            // поколение остаётся доступно из STOP, а вызовы заблокированы.
            replace_generation(&dir, "STOP", generation)?;
            replace_generation(&dir, "STOP_GEN", generation)?;
            Ok(generation)
        })();
        active.cancel_all();
        result
    }

    #[cfg(unix)]
    pub fn clear(&self) -> io::Result<u64> {
        let (dir, _lock) = self.locked_dir()?;
        let state = read_state(&dir)?;
        if state.stopped {
            // После незавершённого set событие должно пережить удаление STOP.
            state.persist_pending_generation(&dir)?;
            dir.remove_file("STOP")?;
            sync_dir(&dir)?;
        }
        Ok(state.generation)
    }

    /// Windows (C206): те же файлы STOP/STOP_GEN и порядок записи, блокировка
    /// через файл-замок STOP.lock (idc_core::winlock).
    #[cfg(windows)]
    fn win_dir(&self) -> io::Result<(PathBuf, std::fs::File)> {
        let parent = self
            .file
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing STOP directory"))?
            .to_path_buf();
        std::fs::create_dir_all(&parent)?;
        let lock = idc_core::winlock::lock_exclusive(&parent.join("STOP.lock"))?;
        Ok((parent, lock))
    }

    #[cfg(windows)]
    pub fn snapshot(&self) -> io::Result<StopState> {
        let (dir, _lock) = self.win_dir()?;
        win::read_state(&dir)
    }

    #[cfg(windows)]
    pub fn set(&self) -> io::Result<u64> {
        let mut active = self.active();
        let result = (|| {
            let (dir, _lock) = self.win_dir()?;
            let state = win::read_state(&dir)?;
            let generation = state
                .generation
                .checked_add(1)
                .ok_or_else(|| win::invalid_state("STOP generation exhausted"))?;
            if state.generation != state.saved_generation {
                win::replace_generation(&dir, "STOP_GEN", state.generation)?;
            }
            win::replace_generation(&dir, "STOP", generation)?;
            win::replace_generation(&dir, "STOP_GEN", generation)?;
            Ok(generation)
        })();
        active.cancel_all();
        result
    }

    #[cfg(windows)]
    pub fn clear(&self) -> io::Result<u64> {
        let (dir, _lock) = self.win_dir()?;
        let state = win::read_state(&dir)?;
        if state.stopped {
            if state.generation != state.saved_generation {
                win::replace_generation(&dir, "STOP_GEN", state.generation)?;
            }
            std::fs::remove_file(dir.join("STOP"))?;
        }
        Ok(state.generation)
    }

    #[cfg(not(any(unix, windows)))]
    pub fn snapshot(&self) -> io::Result<StopState> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "STOP locking is not implemented on this platform",
        ))
    }

    #[cfg(not(any(unix, windows)))]
    pub fn set(&self) -> io::Result<u64> {
        self.snapshot().map(|s| s.generation)
    }

    #[cfg(not(any(unix, windows)))]
    pub fn clear(&self) -> io::Result<u64> {
        self.snapshot().map(|s| s.generation)
    }
}

#[cfg(unix)]
fn invalid_state(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(unix)]
fn read_generation(dir: &Dir, name: &str) -> io::Result<Option<u64>> {
    // Старые версии создавали эти файлы с правами по umask внутри state_dir.
    let file = match local_state::open_file(dir, OsStr::new(name), libc::O_RDONLY, false) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut text = String::new();
    file.take(65).read_to_string(&mut text)?;
    if text.len() > 64 {
        return Err(invalid_state("STOP state is too long"));
    }
    text.trim()
        .parse::<u64>()
        .ok()
        .filter(|&generation| generation > 0)
        .map(Some)
        .ok_or_else(|| invalid_state("invalid STOP generation"))
}

#[cfg(unix)]
fn read_state(dir: &Dir) -> io::Result<StopState> {
    let saved = read_generation(dir, "STOP_GEN")?.unwrap_or(0);
    let stopped = read_generation(dir, "STOP")?;
    if let Some(generation) = stopped {
        if generation != saved && saved.checked_add(1) != Some(generation) {
            return Err(invalid_state("inconsistent STOP generations"));
        }
    }
    Ok(StopState {
        stopped: stopped.is_some(),
        generation: stopped.unwrap_or(saved),
        saved_generation: saved,
    })
}

#[cfg(unix)]
impl StopState {
    fn persist_pending_generation(self, dir: &Dir) -> io::Result<()> {
        if self.generation != self.saved_generation {
            replace_generation(dir, "STOP_GEN", self.generation)?;
        }
        Ok(())
    }
}

#[cfg(unix)]
fn replace_generation(dir: &Dir, name: &str, generation: u64) -> io::Result<()> {
    let temporary = format!(".stop-{}.tmp", uuid::Uuid::new_v4());
    let mut file = local_state::open_file(
        dir,
        OsStr::new(&temporary),
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        true,
    )?;
    let result = (|| {
        write!(file, "{generation}")?;
        file.sync_all()?;
        dir.rename(&temporary, dir, name)?;
        sync_dir(dir)
    })();
    if result.is_err() {
        let _ = dir.remove_file(&temporary);
    }
    result
}

#[cfg(unix)]
fn sync_dir(dir: &Dir) -> io::Result<()> {
    dir.open(".")?.sync_all()
}

#[cfg(windows)]
mod win {
    use super::StopState;
    use std::io::{self, Read, Write};
    use std::path::Path;

    pub(super) fn invalid_state(message: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message)
    }

    fn read_generation(dir: &Path, name: &str) -> io::Result<Option<u64>> {
        let file = match std::fs::File::open(dir.join(name)) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut text = String::new();
        file.take(65).read_to_string(&mut text)?;
        if text.len() > 64 {
            return Err(invalid_state("STOP state is too long"));
        }
        text.trim()
            .parse::<u64>()
            .ok()
            .filter(|&generation| generation > 0)
            .map(Some)
            .ok_or_else(|| invalid_state("invalid STOP generation"))
    }

    pub(super) fn read_state(dir: &Path) -> io::Result<StopState> {
        let saved = read_generation(dir, "STOP_GEN")?.unwrap_or(0);
        let stopped = read_generation(dir, "STOP")?;
        if let Some(generation) = stopped {
            if generation != saved && saved.checked_add(1) != Some(generation) {
                return Err(invalid_state("inconsistent STOP generations"));
            }
        }
        Ok(StopState {
            stopped: stopped.is_some(),
            generation: stopped.unwrap_or(saved),
            saved_generation: saved,
        })
    }

    /// Запись во временный файл и замена: std::fs::rename на Windows заменяет существующий файл.
    pub(super) fn replace_generation(dir: &Path, name: &str, generation: u64) -> io::Result<()> {
        let temporary = dir.join(format!(".stop-{}.tmp", uuid::Uuid::new_v4()));
        let result = (|| {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            write!(file, "{generation}")?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&temporary, dir.join(name))
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }
}
