//! Windows: programs started through WMI are not children of the shift and not in its job object.
//! While the access is open, every program that appears under the WMI host is remembered together
//! with everything it starts; when the access closes, all of it is ended.
use std::collections::HashMap;

pub struct Process {
    pub pid: u32,
    pub parent: u32,
    pub name: String,
}

/// The start time of a process: together with the number it names one process for good.
type Started = u64;

pub struct Seen {
    /// Under the WMI host before the access was opened: not ours.
    before: HashMap<u32, Started>,
    ours: HashMap<u32, Started>,
}

fn host(name: &str) -> bool {
    name.eq_ignore_ascii_case("WmiPrvSE.exe")
}

/// The direct children of the WMI host.
fn under_host(list: &[Process]) -> impl Iterator<Item = &Process> {
    list.iter()
        .filter(|p| !host(&p.name) && list.iter().any(|x| x.pid == p.parent && host(&x.name)))
}

impl Seen {
    pub fn first(list: &[Process], started: impl Fn(u32) -> Option<Started>) -> Self {
        let before = under_host(list)
            .filter_map(|p| Some((p.pid, started(p.pid)?)))
            .collect();
        Self {
            before,
            ours: HashMap::new(),
        }
    }
    /// Adds what has appeared since the last look, the programs those started included.
    pub fn look(&mut self, list: &[Process], started: impl Fn(u32) -> Option<Started>) {
        for p in under_host(list) {
            if let Some(at) = started(p.pid) {
                if self.before.get(&p.pid) != Some(&at) {
                    self.ours.insert(p.pid, at);
                }
            }
        }
        loop {
            let known = self.ours.len();
            for p in list.iter().filter(|p| p.pid != p.parent) {
                let Some(&parent_at) = self.ours.get(&p.parent) else {
                    continue;
                };
                // A number is used again after a process ends: a child is never older than its parent.
                if let Some(at) = started(p.pid).filter(|at| *at >= parent_at) {
                    self.ours.insert(p.pid, at);
                }
            }
            if self.ours.len() == known {
                return;
            }
        }
    }
}

#[cfg(windows)]
pub struct Watch {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<Seen>>,
}

#[cfg(windows)]
impl Watch {
    pub fn start() -> Self {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut seen = Seen::first(&sys::list(), sys::started);
        let flag = stop.clone();
        let thread = std::thread::Builder::new()
            .name("wmi-children".into())
            .spawn(move || {
                while !flag.load(std::sync::atomic::Ordering::Relaxed) {
                    std::thread::park_timeout(std::time::Duration::from_secs(2));
                    seen.look(&sys::list(), sys::started);
                }
                seen
            })
            .ok();
        Self { stop, thread }
    }
    /// Ends the remembered programs; returns how many.
    pub fn finish(mut self) -> usize {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let Some(thread) = self.thread.take() else {
            return 0;
        };
        thread.thread().unpark();
        let Ok(mut seen) = thread.join() else {
            return 0;
        };
        let mut ended = 0;
        // A program may start another one while the first is being ended: look again.
        for _ in 0..3 {
            let now = seen
                .ours
                .iter()
                .filter(|(pid, at)| sys::end(**pid, **at))
                .count();
            ended += now;
            if now == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
            seen.look(&sys::list(), sys::started);
        }
        ended
    }
}

/// An access that ends with an error does not leave the thread behind.
#[cfg(windows)]
impl Drop for Watch {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(windows)]
mod sys {
    use super::{Process, Started};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE},
        System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        },
        System::Threading::{
            GetProcessTimes, OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_TERMINATE,
        },
    };

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle was opened here and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    pub fn list() -> Vec<Process> {
        let mut out = Vec::new();
        // SAFETY: plain calls with a structure of the declared size; the handle is closed by Handle.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return out;
            }
            let snap = Handle(snap);
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut more = Process32FirstW(snap.0, &mut e);
            while more != 0 {
                let end = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(0);
                out.push(Process {
                    pid: e.th32ProcessID,
                    parent: e.th32ParentProcessID,
                    name: String::from_utf16_lossy(&e.szExeFile[..end]),
                });
                more = Process32NextW(snap.0, &mut e);
            }
        }
        out
    }

    /// Only processes this user may end are followed; services and administrators are not.
    fn open(pid: u32) -> Option<Handle> {
        let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;
        // SAFETY: no pointers; a null answer is checked.
        let h = unsafe { OpenProcess(access, 0, pid) };
        (!h.is_null()).then_some(Handle(h))
    }

    fn time(h: &Handle) -> Option<Started> {
        // SAFETY: FILETIME is two plain numbers; four live out-structures and an open handle.
        unsafe {
            let mut t: [FILETIME; 4] = std::mem::zeroed();
            let [made, a, b, c] = &mut t;
            let ok = GetProcessTimes(h.0, made, a, b, c) != 0;
            ok.then(|| (u64::from(made.dwHighDateTime) << 32) | u64::from(made.dwLowDateTime))
        }
    }

    pub fn started(pid: u32) -> Option<Started> {
        time(&open(pid)?)
    }

    pub fn end(pid: u32, at: Started) -> bool {
        let Some(h) = open(pid) else {
            return false;
        };
        // SAFETY: the handle is open and names the same process: its start time was checked.
        time(&h) == Some(at) && unsafe { TerminateProcess(h.0, 1) } != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn p(pid: u32, parent: u32, name: &str) -> Process {
        Process {
            pid,
            parent,
            name: name.into(),
        }
    }
    #[test]
    fn only_new_programs_under_the_wmi_host() {
        let at = |pid: u32| Some(u64::from(pid));
        let mut list = vec![
            p(1, 0, "explorer.exe"),
            p(2, 0, "WmiPrvSE.exe"),
            p(3, 2, "vendor.exe"),
            p(4, 1, "game.exe"),
        ];
        let mut seen = Seen::first(&list, at);
        list.extend([
            p(10, 2, "cmd.exe"),
            p(11, 10, "ping.exe"),
            p(12, 11, "x.exe"),
            p(13, 1, "chrome.exe"),
            p(14, 3, "vendor-child.exe"),
        ]);
        seen.look(&list, at);
        let mut ours: Vec<_> = seen.ours.keys().copied().collect();
        ours.sort_unstable();
        assert_eq!(ours, [10, 11, 12]);
        // The WMI host and the first program are gone, a new one under the second still counts.
        list.retain(|x| x.pid != 2 && x.pid != 10);
        list.push(p(15, 11, "late.exe"));
        // An older process whose parent number was used again is not a child.
        list.push(p(5, 12, "old.exe"));
        seen.look(&list, at);
        assert!(seen.ours.contains_key(&15) && !seen.ours.contains_key(&5));
        assert!(!seen.ours.contains_key(&13) && !seen.ours.contains_key(&14));
    }
}
