//! Windows: межпроцессная блокировка без новых зависимостей и без `File::lock`
//! (он новее rust-version проекта). Файл-замок открывается с share_mode(0):
//! пока он открыт, другой процесс получает ERROR_SHARING_VIOLATION и ждёт.
#![cfg(windows)]

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

const ERROR_SHARING_VIOLATION: i32 = 32;
const ERROR_LOCK_VIOLATION: i32 = 33;

/// Держит исключительную блокировку, пока возвращённый файл не закрыт.
pub fn lock_exclusive(path: &Path) -> io::Result<File> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .share_mode(0)
            .open(path)
        {
            Ok(file) => return Ok(file),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
                ) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => return Err(e),
        }
    }
}
