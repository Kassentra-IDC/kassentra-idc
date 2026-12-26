//! Spool-файл вывода: полный лог сессии с жёстким лимитом.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Общий лимит на суммарный объём spool-файлов всех сессий.
#[derive(Clone)]
pub struct SpoolQuota {
    used: Arc<AtomicU64>,
    max: u64,
}

impl SpoolQuota {
    pub fn new(max: u64) -> Self {
        Self {
            used: Arc::new(AtomicU64::new(0)),
            max,
        }
    }

    pub fn used(&self) -> u64 {
        self.used.load(Ordering::SeqCst)
    }

    pub fn max(&self) -> u64 {
        self.max
    }

    /// Резервирует не больше `n` байт; возвращает, сколько реально выдано.
    fn reserve(&self, n: u64) -> u64 {
        let mut cur = self.used.load(Ordering::SeqCst);
        loop {
            let grant = n.min(self.max.saturating_sub(cur));
            if grant == 0 {
                return 0;
            }
            match self
                .used
                .compare_exchange(cur, cur + grant, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return grant,
                Err(actual) => cur = actual,
            }
        }
    }

    fn release(&self, n: u64) {
        let mut cur = self.used.load(Ordering::SeqCst);
        loop {
            let next = cur.saturating_sub(n);
            match self
                .used
                .compare_exchange(cur, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

pub struct Spool {
    path: PathBuf,
    file: File,
    written: u64,
    max_bytes: u64,
    full: bool,
    quota: Option<SpoolQuota>,
    /// Сколько байт взято из общей квоты этим файлом.
    reserved: u64,
}

impl Spool {
    /// Создаёт spool-файл в каталоге `dir`; каталог создаётся с правами 0700.
    pub fn create(dir: &Path, name: &str, max_bytes: u64) -> io::Result<Spool> {
        Self::create_with_quota(dir, name, max_bytes, None)
    }

    /// Создаёт spool-файл с учётом общей квоты: при её исчерпании данные
    /// отбрасываются, а файл помечается заполненным.
    pub fn create_with_quota(
        dir: &Path,
        name: &str,
        max_bytes: u64,
        quota: Option<SpoolQuota>,
    ) -> io::Result<Spool> {
        create_private_dir(dir)?;
        let path = dir.join(name);
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&path)?;
        Ok(Self {
            path,
            file,
            written: 0,
            max_bytes,
            full: false,
            quota,
            reserved: 0,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn written(&self) -> u64 {
        self.written
    }

    pub fn is_full(&self) -> bool {
        self.full
    }

    /// Дописывает данные. Возвращает `false`, если лимит достигнут и часть данных отброшена.
    pub fn append(&mut self, data: &[u8]) -> io::Result<bool> {
        if self.full {
            return Ok(false);
        }
        let room = self.max_bytes.saturating_sub(self.written) as usize;
        let mut n = data.len().min(room);
        if let Some(quota) = &self.quota {
            let granted = quota.reserve(n as u64) as usize;
            n = n.min(granted);
        }
        if n > 0 {
            self.file.write_all(&data[..n])?;
            self.written += n as u64;
            self.reserved += n as u64;
        }
        if n < data.len() {
            // Данные отброшены: либо лимит файла, либо общая квота.
            self.full = true;
        }
        Ok(n == data.len())
    }

    /// Читает по абсолютному смещению. Если файл недоступен — пустой результат, а не ошибка.
    pub fn read_from(&self, offset: u64, max: usize) -> io::Result<Vec<u8>> {
        if offset >= self.written || max == 0 {
            return Ok(Vec::new());
        }
        let mut f = match File::open(&self.path) {
            Ok(f) => f,
            Err(_) => return Ok(Vec::new()),
        };
        if f.seek(SeekFrom::Start(offset)).is_err() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; max.min(64 * 1024)];
        while out.len() < max {
            let want = (max - out.len()).min(buf.len());
            match f.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        Ok(out)
    }

    /// Удаляет файл и возвращает занятый объём в общую квоту.
    pub fn remove(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        self.release_quota();
    }

    fn release_quota(&mut self) {
        if let Some(quota) = &self.quota {
            quota.release(self.reserved);
        }
        self.reserved = 0;
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        // Закрытие файла возвращает квоту: удалять файл при этом не обязательно.
        self.release_quota();
    }
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}
