//! Файлы локального состояния, открываемые относительно дескриптора каталога.

#![cfg(unix)]

use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use cap_std::fs::{Dir, MetadataExt as CapMetadataExt};

/// Открывает один обычный файл без перехода по симлинку. O_NONBLOCK
/// предотвращает зависание на FIFO до проверки типа открытого файла.
pub fn open_file(dir: &Dir, name: &OsStr, flags: libc::c_int, private: bool) -> io::Result<File> {
    if Path::new(name).file_name() != Some(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a file name",
        ));
    }
    let name = CString::new(name.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: имя завершено NUL, дескриптор каталога жив на время openat.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0o600 as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: успешный openat вернул новый принадлежащий нам дескриптор.
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata()?;
    // SAFETY: geteuid не принимает аргументов.
    let uid = unsafe { libc::geteuid() };
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != uid
        || meta.mode() & 0o022 != 0
        || (private && meta.mode() & 0o077 != 0)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe state file",
        ));
    }
    Ok(file)
}

/// Файл блокировки остаётся на месте. Ядро освобождает flock при закрытии
/// дескриптора, в том числе после аварийного завершения процесса.
pub fn lock(dir: &Dir, name: &OsStr) -> io::Result<File> {
    let meta = dir.dir_metadata()?;
    // SAFETY: geteuid не принимает аргументов.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe lock directory",
        ));
    }
    let file = open_file(dir, name, libc::O_RDWR | libc::O_CREAT, true)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        // SAFETY: дескриптор принадлежит открытому файлу.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(file);
        }
        let err = io::Error::last_os_error();
        if !matches!(
            err.kind(),
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
        ) {
            return Err(err);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "state lock is busy",
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
