//! Unix: запуск в собственной группе и остановка через `killpg`.
//! На Linux лидер удерживает PGID до завершения фоновых участников группы.
//! Потомки вне группы и внезапная гибель агента остаются вне этой гарантии.
//! Windows: процесс создаётся приостановленным, помещается в Job Object
//! (KILL_ON_JOB_CLOSE) и только затем запускается, поэтому все его потомки
//! остаются в Job; остановка — TerminateJobObject.

use std::io;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use std::time::Duration;
#[cfg(any(unix, windows))]
use std::time::Instant;

pub struct ProcHandle {
    child: Child,
    #[cfg(unix)]
    pgid: i32,
    #[cfg(target_os = "linux")]
    exit_code: Option<i32>,
    #[cfg(windows)]
    job: std::os::windows::io::OwnedHandle,
    #[cfg(windows)]
    win_exit: Option<i32>,
}

impl ProcHandle {
    pub fn spawn(cmd: &mut Command) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            #[cfg(target_os = "linux")]
            mark_shell(cmd, std::env::var_os("IDC_DATA_DIR").as_deref());
            cmd.process_group(0);
            let child = cmd.spawn()?;
            let pgid = child.id() as i32;
            Ok(Self {
                child,
                pgid,
                #[cfg(target_os = "linux")]
                exit_code: None,
            })
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED};
            let job = win::new_job()?;
            cmd.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
            let mut child = cmd.spawn()?;
            let contained = win::assign(&job, child.as_raw_handle()).and_then(|_| {
                match win::resume_all(child.id())? {
                    0 => Err(io::Error::other("no suspended thread to resume")),
                    _ => Ok(()),
                }
            });
            if let Err(e) = contained {
                let _ = win::kill(&job);
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
            Ok(Self {
                child,
                job,
                win_exit: None,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = cmd;
            // Command::spawn запускает код до AssignProcessToJobObject. Дочерний
            // процесс успевает создать потомка вне Job, даже если assign успешен.
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "launch requires platform support for process-group containment at creation",
            ))
        }
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Забирает стандартные потоки запущенного процесса.
    pub fn take_stdio(&mut self) -> (Option<ChildStdin>, Option<ChildStdout>, Option<ChildStderr>) {
        (
            self.child.stdin.take(),
            self.child.stdout.take(),
            self.child.stderr.take(),
        )
    }

    pub fn try_exit(&mut self) -> io::Result<Option<i32>> {
        #[cfg(target_os = "linux")]
        {
            if self.exit_code.is_some() {
                return Ok(self.exit_code);
            }
            // WNOWAIT оставляет завершившегося лидера доступным для wait.
            // Пока он не собран, его PID/PGID не переиспользуется.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            loop {
                let status = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        self.child.id(),
                        &mut info,
                        libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                    )
                };
                if status == 0 {
                    break;
                }
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
            if unsafe { info.si_pid() } == 0 || self.group_alive() {
                return Ok(None);
            }
        }

        #[cfg(windows)]
        {
            if self.win_exit.is_some() {
                return Ok(self.win_exit);
            }
            let Some(status) = self.child.try_wait()? else {
                return Ok(None);
            };
            if win::active(&self.job)? > 0 {
                return Ok(None);
            }
            self.win_exit = Some(status.code().unwrap_or(-1));
            return Ok(self.win_exit);
        }
        #[allow(unreachable_code)]
        let code = self
            .child
            .try_wait()?
            .map(|status| status.code().unwrap_or(-1));
        #[cfg(target_os = "linux")]
        {
            self.exit_code = code;
        }
        Ok(code)
    }

    /// Остался ли в группе хотя бы один выполняющийся процесс.
    /// На Linux зомби исключаются по состоянию в `/proc`.
    #[cfg(unix)]
    fn group_alive(&self) -> bool {
        let rc = unsafe { libc::killpg(self.pgid, 0) };
        if rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            linux::any_running_in_pgid(self.pgid).unwrap_or(true)
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }

    #[cfg(unix)]
    fn signal_group(&self, signal: i32) -> io::Result<()> {
        if unsafe { libc::killpg(self.pgid, signal) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(err)
        }
    }

    #[cfg(unix)]
    fn wait_for_group(&mut self, timeout: Duration) -> io::Result<Option<i32>> {
        let start = Instant::now();
        loop {
            if let Some(code) = self.try_exit()? {
                #[cfg(target_os = "linux")]
                return Ok(Some(code));
                #[cfg(not(target_os = "linux"))]
                if !self.group_alive() {
                    return Ok(Some(code));
                }
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Ok(None);
            }
            std::thread::sleep(remaining.min(Duration::from_millis(25)));
        }
    }

    /// SIGTERM, затем SIGKILL. При таймауте сохраняет handle для повторной остановки.
    pub fn terminate(&mut self, grace: Duration) -> io::Result<Option<i32>> {
        #[cfg(unix)]
        {
            #[cfg(target_os = "linux")]
            if self.exit_code.is_some() {
                return Ok(self.exit_code);
            }
            self.signal_group(libc::SIGTERM)?;
            if let Some(code) = self.wait_for_group(grace)? {
                return Ok(Some(code));
            }
            self.signal_group(libc::SIGKILL)?;
            self.wait_for_group(Duration::from_secs(5))?
                .map(Some)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "process group did not stop")
                })
        }
        #[cfg(windows)]
        {
            // Мягкого сигнала для произвольного процесса нет: grace не используется.
            let _ = grace;
            if let Some(code) = self.try_exit()? {
                return Ok(Some(code));
            }
            win::kill(&self.job)?;
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(5) {
                if let Some(code) = self.try_exit()? {
                    return Ok(Some(code));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(io::Error::new(io::ErrorKind::TimedOut, "job did not stop"))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = grace;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "process-group stop is unavailable",
            ))
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    /// Есть ли в группе процессы в состоянии, отличном от зомби.
    /// `None` — `/proc` недоступен, вызывающий код решает сам.
    pub(super) fn any_running_in_pgid(pgid: i32) -> Option<bool> {
        let entries = std::fs::read_dir("/proc").ok()?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            let Some(rp) = stat.rfind(')') else { continue };
            let mut fields = stat[rp + 1..].split_whitespace();
            let state = fields.next();
            let pgrp = fields.nth(1).and_then(|n| n.parse::<i32>().ok());
            if pgrp == Some(pgid) && !matches!(state, Some("Z" | "X")) {
                return Some(true);
            }
        }
        Some(false)
    }
}

#[cfg(windows)]
mod win {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
        JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
        TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

    fn raw(h: &OwnedHandle) -> HANDLE {
        h.as_raw_handle() as HANDLE
    }

    pub fn new_job() -> io::Result<OwnedHandle> {
        let h = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = unsafe { OwnedHandle::from_raw_handle(h as RawHandle) };
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        use windows_sys::Win32::System::{
            JobObjects::{JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY},
            SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
        };
        let mut memory: MEMORYSTATUSEX = unsafe { zeroed() };
        memory.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if unsafe { GlobalMemoryStatusEx(&mut memory) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let (bytes, count) = idc_device::platform::job_limits(memory.ullTotalPhys);
        info.JobMemoryLimit = bytes;
        info.BasicLimitInformation.ActiveProcessLimit = count;
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_JOB_MEMORY;
        let ok = unsafe {
            SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    pub fn assign(job: &OwnedHandle, process: RawHandle) -> io::Result<()> {
        if unsafe { AssignProcessToJobObject(raw(job), process as HANDLE) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Возобновляет все потоки приостановленного процесса; возвращает их число.
    pub fn resume_all(pid: u32) -> io::Result<usize> {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return Err(io::Error::last_os_error());
        }
        let snap = unsafe { OwnedHandle::from_raw_handle(snap as RawHandle) };
        let mut te: THREADENTRY32 = unsafe { zeroed() };
        te.dwSize = size_of::<THREADENTRY32>() as u32;
        let mut n = 0;
        let mut more = unsafe { Thread32First(raw(&snap), &mut te) } != 0;
        while more {
            if te.th32OwnerProcessID == pid {
                let t = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, te.th32ThreadID) };
                if !t.is_null() {
                    if unsafe { ResumeThread(t) } != u32::MAX {
                        n += 1;
                    }
                    unsafe { CloseHandle(t) };
                }
            }
            more = unsafe { Thread32Next(raw(&snap), &mut te) } != 0;
        }
        Ok(n)
    }

    pub fn active(job: &OwnedHandle) -> io::Result<u32> {
        let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
        let ok = unsafe {
            QueryInformationJobObject(
                raw(job),
                JobObjectBasicAccountingInformation,
                &mut info as *mut _ as *mut core::ffi::c_void,
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info.ActiveProcesses)
    }

    pub fn kill(job: &OwnedHandle) -> io::Result<()> {
        if unsafe { TerminateJobObject(raw(job), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn mark_shell(cmd: &mut Command, data: Option<&std::ffi::OsStr>) {
    if let Some(data) = data {
        cmd.env("IDC_DATA_DIR", data).env("IDC_SHIFT_SHELL", "1");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn shift_shell_marker() {
    let mut cmd = Command::new("fixture");
    mark_shell(&mut cmd, Some(std::ffi::OsStr::new("/session")));
    assert!(cmd
        .get_envs()
        .any(|(k, v)| k == "IDC_SHIFT_SHELL" && v == Some(std::ffi::OsStr::new("1"))));
}
