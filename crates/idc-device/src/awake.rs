//! Keeps the machine awake while a shift is open. No power setting is changed: the
//! request belongs to this process and ends with the shift, STOP or a crash.

/// Windows: the request belongs to a thread, so a separate thread holds it.
#[cfg(windows)]
pub struct Awake {
    _open: std::sync::mpsc::Sender<()>,
}
#[cfg(windows)]
pub fn hold() -> Option<Awake> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetThreadExecutionState(flags: u32) -> u32;
    }
    const CONTINUOUS: u32 = 0x8000_0000;
    const SYSTEM_AND_DISPLAY: u32 = 0x3;
    let (open, closed) = std::sync::mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("idc-awake".into())
        .spawn(move || {
            // SAFETY: plain flags, the state of this thread only.
            unsafe { SetThreadExecutionState(CONTINUOUS | SYSTEM_AND_DISPLAY) };
            let _ = closed.recv();
            // SAFETY: as above, gives the usual power rules back.
            unsafe { SetThreadExecutionState(CONTINUOUS) };
        })
        .ok()?;
    Some(Awake { _open: open })
}

/// Linux: the inhibitor of the desktop runs as a child. A machine without a desktop
/// has no such program and needs none.
#[cfg(unix)]
pub struct Awake {
    task: tokio::task::JoinHandle<()>,
    group: std::sync::Arc<std::sync::atomic::AtomicI32>,
}
#[cfg(unix)]
pub fn hold() -> Option<Awake> {
    let kde = std::path::Path::new("/usr/bin/kde-inhibit");
    kde.is_file().then(|| {
        hold_with(
            kde,
            &["--power", "--screenSaver", "/usr/bin/sleep", "infinity"],
        )
    })
}
#[cfg(unix)]
fn hold_with(program: &std::path::Path, args: &[&str]) -> Awake {
    use std::{process::Stdio, sync::atomic::Ordering, time::Duration};
    let group = std::sync::Arc::new(std::sync::atomic::AtomicI32::new(0));
    let current = group.clone();
    let mut command = tokio::process::Command::new(program);
    command
        .args(args)
        // The service may start before the desktop: no window system is needed here.
        .env("QT_QPA_PLATFORM", "offscreen")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
            command.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={dir}/bus"));
        }
    }
    let task = tokio::spawn(async move {
        loop {
            if let Ok(mut child) = command.spawn() {
                current.store(child.id().unwrap_or(0) as i32, Ordering::SeqCst);
                let _ = child.wait().await;
                current.store(0, Ordering::SeqCst);
            }
            // The desktop is not up yet or was restarted.
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
    Awake { task, group }
}
#[cfg(unix)]
impl Drop for Awake {
    fn drop(&mut self) {
        unsafe extern "C" {
            fn kill(pid: i32, signal: i32) -> i32;
        }
        self.task.abort();
        let group = self.group.swap(0, std::sync::atomic::Ordering::SeqCst);
        if group > 1 {
            // SAFETY: SIGTERM to the process group created above for this child.
            unsafe { kill(-group, 15) };
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn the_request_ends_with_the_shift() {
        let file = std::env::temp_dir().join(format!("idc-awake-{}", std::process::id()));
        let script = format!("sleep 600 & echo $! > '{}'; wait", file.display());
        let awake = hold_with(std::path::Path::new("/bin/sh"), &["-c", &script]);
        let mut pid = String::new();
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            pid = std::fs::read_to_string(&file).unwrap_or_default();
            if pid.ends_with('\n') {
                break;
            }
        }
        let process = std::path::PathBuf::from(format!("/proc/{}", pid.trim()));
        assert!(!pid.trim().is_empty() && process.exists());
        drop(awake);
        for _ in 0..100 {
            let state = std::fs::read_to_string(process.join("stat")).unwrap_or_default();
            if !process.exists() || state.contains(") Z ") {
                let _ = std::fs::remove_file(&file);
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the inhibitor outlived the shift");
    }
}
