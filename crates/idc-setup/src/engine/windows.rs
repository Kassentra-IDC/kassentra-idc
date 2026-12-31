use super::*;
use std::{
    env,
    ffi::OsString,
    io::{Read, Seek, SeekFrom},
    os::windows::{ffi::OsStringExt, process::CommandExt},
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::*,
    System::{Diagnostics::ToolHelp::*, SystemInformation::GetSystemDirectoryW, Threading::*},
};
mod ssh;
pub use ssh::dispatch;
const AGENT: &str = "idc-agent.exe";
const SETUP: &str = "kassentra-idc-setup.exe";
/// The name used by the first versions; kept for a user who already has it.
const LEGACY_TASK: &str = "KassentraIDC";
/// The task name of this Windows user: the legacy one when it is theirs, else one that carries their SID,
/// so every user of a shared computer has their own task.
fn task_name() -> &'static str {
    static NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NAME.get_or_init(|| {
        let me = sid().unwrap_or_default();
        let legacy = output(
            cmd("schtasks.exe").args(["/Query", "/TN", LEGACY_TASK, "/XML"]),
            "schtasks /Query",
        )
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).contains(&me) || utf16_contains(&o.stdout, &me))
        .unwrap_or(false);
        if legacy || me.is_empty() {
            LEGACY_TASK.to_string()
        } else {
            format!("{LEGACY_TASK}-{me}")
        }
    })
}
fn utf16_contains(raw: &[u8], needle: &str) -> bool {
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units).contains(needle)
}
const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\KassentraIDC";
fn system() -> PathBuf {
    let mut buf = [0u16; 32768];
    // SAFETY: writable buffer with the specified capacity.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    assert!((1..buf.len()).contains(&n));
    OsString::from_wide(&buf[..n]).into()
}
fn cmd(exe: &str) -> Command {
    let mut c = Command::new(system().join(exe));
    // The modules of PowerShell 7 must not be offered to Windows PowerShell.
    c.creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .env_remove("PSModulePath");
    c
}
fn ok(step: &str, c: &mut Command) -> Result<()> {
    checked(c, step, Other).map(|_| ())
}
fn sid() -> Result<String> {
    let out = checked(
        cmd("whoami.exe").args(["/user", "/fo", "csv", "/nh"]),
        "whoami",
        Permission,
    )?;
    let text = String::from_utf8_lossy(&out.stdout);
    let id = text
        .trim()
        .rsplit(',')
        .next()
        .unwrap_or("")
        .trim_matches('"');
    if !id.starts_with("S-1-") || !id[2..].bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return Err(Permission.into());
    }
    Ok(id.into())
}
pub fn valid_key(p: &Plan) -> bool {
    p.app_public_key
        .as_ref()
        .is_none_or(|key| p.components.contains(&ComponentId::Ssh) && windows_common::key_ok(key))
}
pub fn installed(lib: &Path) -> bool {
    // Scripts of the old Python service may stay after an uninstall: they are not a service.
    lib.join(AGENT).is_file()
}
pub fn detect(d: &mut Detected) {
    d.os_name = "Windows".into();
    d.components.extend([
        download::component(&d.install_dir),
        Component {
            id: ComponentId::Ssh,
            required: false,
            size_bytes: None,
            source: Source::WindowsFeature,
            needs_admin: true,
            installed: system().join("OpenSSH/sshd.exe").is_file(),
        },
    ]);
}
pub async fn prepare(j: &Job, p: &Plan, tmp: &Path) -> Result<()> {
    if p.components.contains(&ComponentId::Adb) {
        download::adb(j, &tmp.join("adb")).await?
    }
    Ok(())
}
fn task(action: &str) -> Command {
    let mut c = cmd("schtasks.exe");
    c.args([action, "/TN", task_name()]);
    c
}
fn register(path: &Path) -> Result<()> {
    ok(
        "schtasks /Create",
        task("/Create").arg("/XML").arg(path).arg("/F"),
    )
}
/// The registered task as UTF-16 XML with a byte order mark; None when there is no task.
/// schtasks prints in the console code page and loses other alphabets in user names, so the text
/// comes from PowerShell as hexadecimal digits.
fn task_xml_raw() -> Result<Option<Vec<u8>>> {
    let out = output(task("/Query").arg("/XML"), "schtasks /Query")?;
    if !out.status.success() {
        return Ok(None);
    }
    let script = format!(
        "[BitConverter]::ToString([Text.Encoding]::Unicode.GetBytes((Export-ScheduledTask -TaskPath '\\' -TaskName '{}' -ErrorAction Stop)))",
        task_name()
    );
    let exact = output(
        cmd("WindowsPowerShell\\v1.0\\powershell.exe").args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &script,
        ]),
        "Export-ScheduledTask",
    );
    if let Some(units) = exact
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| windows_common::hex_bytes(&o.stdout))
    {
        return Ok(Some([&[0xff, 0xfe], units.as_slice()].concat()));
    }
    if !out.stdout.is_ascii() {
        return Err(Failure::from(Other).at("Не удалось прочитать задачу KassentraIDC"));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(Some(utf16(&text)))
}
fn current_task() -> Result<Option<String>> {
    Ok(task_xml_raw()?.and_then(|raw| windows_common::task_text(&raw)))
}
/// Registers the task unless the present one already starts this service.
fn ensure_task(j: &Job, path: &Path) -> Result<()> {
    let wanted = fs::read(path).map_err(|e| Failure::file(path, e))?;
    let dir = j.lib.to_str().ok_or(Disk)?;
    let present = current_task()?;
    let fits = present.as_deref().is_some_and(|now| {
        windows_common::task_text(&wanted).is_some_and(|text| {
            text.trim() == now.trim()
                || (windows_common::task_fits(&text, dir) && windows_common::task_fits(now, dir))
        })
    });
    if fits {
        j.log("Задача Планировщика подходит и оставлена без изменений");
        return Ok(());
    }
    register(path).map_err(|failure| match present {
        Some(_) => Failure::from(Permission).at(
            "schtasks /Create: задачу Kassentra IDC создал администратор, удалите её в Планировщике заданий",
        ),
        None => failure,
    })
}
fn running(exe: &Path) -> Result<bool> {
    // SAFETY: initialized structure sizes, owned snapshot and process handles, bounded buffers.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Err(Permission.into());
        }
        let mut e = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut more = Process32FirstW(snap, &mut e);
        let mut found = false;
        while more != 0 {
            let n = e
                .szExeFile
                .iter()
                .position(|&x| x == 0)
                .unwrap_or(e.szExeFile.len());
            if String::from_utf16_lossy(&e.szExeFile[..n]).eq_ignore_ascii_case(AGENT) {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, e.th32ProcessID);
                if !h.is_null() {
                    let mut path = vec![0u16; 32768];
                    let mut len = path.len() as u32;
                    let read = QueryFullProcessImageNameW(h, 0, path.as_mut_ptr(), &mut len);
                    CloseHandle(h);
                    if read != 0
                        && String::from_utf16_lossy(&path[..len as usize]).to_lowercase()
                            == exe.to_string_lossy().to_lowercase()
                    {
                        found = true;
                        break;
                    }
                }
            }
            more = Process32NextW(snap, &mut e);
        }
        CloseHandle(snap);
        Ok(found)
    }
}
fn stop(lib: &Path) -> Result<()> {
    let _ = output(&mut task("/End"), "schtasks /End")?;
    let start = Instant::now();
    while running(&lib.join(AGENT))? {
        if start.elapsed() > Duration::from_secs(30) {
            return Err(Failure::from(ServiceDidNotStart).at("Ожидание завершения idc-agent.exe"));
        }
        thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}
fn utf16(s: &str) -> Vec<u8> {
    std::iter::once(0xfeff)
        .chain(s.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect()
}
fn snapshot(j: &Job) -> Result<()> {
    let present = task_xml_raw()?;
    if present.is_none() && installed(&j.lib) {
        return Err(Failure::from(Permission).at("schtasks /Query"));
    }
    let prev = j.lib.join("previous");
    platform::private_dir_checked(&prev)?;
    for name in [AGENT, "VERSION", "task.xml", SETUP] {
        let src = j.lib.join(name);
        let dst = prev.join(name);
        if let Some(raw) = present.as_ref().filter(|_| name == "task.xml") {
            replace(&dst, raw)?
        } else if name != "task.xml" && src.is_file() {
            replace(&dst, &fs::read(&src).map_err(|e| Failure::file(&src, e))?)?
        } else {
            remove(dst)?
        }
    }
    Ok(())
}
pub fn install(j: &mut Job, tmp: &Path, _: bool) -> Result<()> {
    platform::private_dir_checked(&j.lib)?;
    let xml = tmp.join("new.xml");
    fs::write(
        &xml,
        utf16(&windows_common::task_xml(
            &sid()?,
            j.lib.to_str().ok_or(Disk)?,
        )),
    )?;
    snapshot(j)?;
    stop(&j.lib)?;
    j.changed = true;
    replace(&j.lib.join(AGENT), j.setup.payload)?;
    replace(&j.lib.join("VERSION"), env!("SETUP_VERSION").as_bytes())?;
    download::place_adb(j, tmp)?;
    ensure_task(j, &xml)
}
pub fn start(j: &Job, _: bool, verify: bool) -> Result<()> {
    let path = j.state.join("device.log");
    let mut pos = path.metadata().map_or(0, |m| m.len());
    checked(&mut task("/Run"), "schtasks /Run", ServiceDidNotStart)?;
    if !verify {
        return Ok(());
    }
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(45) {
        j.check()?;
        if let Ok(mut f) = fs::File::open(&path) {
            if f.metadata()?.len() < pos {
                pos = 0
            }
            f.seek(SeekFrom::Start(pos))?;
            let mut bytes = Vec::new();
            f.take(65536).read_to_end(&mut bytes)?;
            for line in bytes.split_inclusive(|&b| b == b'\n') {
                if !line.ends_with(b"\n") {
                    break;
                }
                pos += line.len() as u64;
                if String::from_utf8_lossy(line)
                    .split_whitespace()
                    .any(|s| matches!(s, "SHIFT_ACTIVE" | "WAIT_OWNER_GRANT"))
                {
                    return Ok(());
                }
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(Failure::from(ServiceDidNotStart)
        .at("За 45 с в device.log нет подтверждения запуска службы"))
}
fn registry(lib: &Path) -> Result<()> {
    let setup = lib.join(SETUP);
    for (name, val) in [
        ("DisplayName", "Kassentra IDC".to_owned()),
        (
            "DisplayVersion",
            fs::read_to_string(lib.join("VERSION")).unwrap_or_else(|_| "unknown".into()),
        ),
        ("Publisher", "Dr.Creos".into()),
        ("InstallLocation", lib.display().to_string()),
        ("DisplayIcon", setup.display().to_string()),
        (
            "UninstallString",
            format!("\"{}\" --uninstall", setup.display()),
        ),
    ] {
        ok(
            "reg add",
            cmd("reg.exe").args(["add", KEY, "/v", name, "/t", "REG_SZ", "/d", &val, "/f"]),
        )?;
    }
    Ok(())
}
fn deregister() -> Result<()> {
    if output(cmd("reg.exe").args(["query", KEY]), "reg query")?
        .status
        .success()
    {
        ok("reg delete", cmd("reg.exe").args(["delete", KEY, "/f"]))?
    }
    Ok(())
}
pub fn persist(j: &mut Job, _: &Plan, _: &Path) -> Result<()> {
    let exe = env::current_exe()?;
    if exe != j.lib.join(SETUP) {
        replace(&j.lib.join(SETUP), &fs::read(exe)?)?
    }
    registry(&j.lib)?;
    Ok(())
}
pub fn finish(j: &mut Job, p: &Plan, tmp: &Path) -> Result<()> {
    if p.components.contains(&ComponentId::Ssh) {
        if !valid_key(p) {
            return Err(Permission.into());
        }
        j.log("Настройка OpenSSH");
        if p.app_public_key.is_some() {
            j.log("SSH: вход по паролю Windows остаётся включён (настройка Windows)");
        }
        ssh::request(tmp, p.app_public_key.as_deref())?
    }
    Ok(())
}
pub fn rollback(j: &mut Job, _: &Path) -> Result<()> {
    let prev = j.lib.join("previous");
    if !prev.join("task.xml").is_file() {
        return Err(Failure::from(Other).at("Откат: отсутствует task.xml"));
    }
    stop(&j.lib)?;
    for name in [AGENT, "VERSION", SETUP] {
        let src = prev.join(name);
        let dst = j.lib.join(name);
        if dst == env::current_exe()? {
            continue;
        }
        if src.is_file() {
            replace(&dst, &fs::read(&src).map_err(|e| Failure::file(&src, e))?)?
        } else {
            remove(dst)?
        }
    }
    // The service must come back even when the task could not be replaced.
    let registered = ensure_task(j, &prev.join("task.xml"));
    ok("schtasks /Run", &mut task("/Run"))?;
    registered?;
    if j.lib.join(SETUP).is_file() {
        registry(&j.lib)
    } else {
        deregister()
    }
}
pub fn uninstall(j: &Job) -> Result<()> {
    stop(&j.lib)?;
    if output(&mut task("/Query"), "schtasks /Query")?
        .status
        .success()
    {
        if let Err(failure) = ok("schtasks /Delete", task("/Delete").arg("/F")) {
            // Nothing is removed yet: the service goes on working.
            let _ = output(&mut task("/Run"), "schtasks /Run");
            return Err(failure);
        }
    }
    deregister()?;
    for root in [j.lib.join("previous"), j.lib.clone()] {
        for name in [AGENT, "VERSION", SETUP] {
            let path = root.join(name);
            if path == env::current_exe()? {
                j.log("Удалите kassentra-idc-setup.exe после выхода.");
                continue;
            }
            remove(path)?;
        }
    }
    let prev = j.lib.join("previous");
    remove(prev.join("task.xml"))?;
    let _ = fs::remove_dir(prev);
    download::uninstall(j)?;
    Ok(())
}

/// Read-only checks of the real system: nothing is started, stopped or written.
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_the_current_user_and_task() {
        assert!(sid().unwrap().starts_with("S-1-5-"));
        assert!(!running(Path::new("C:\\missing\\idc-agent.exe")).unwrap());
        println!(
            "task={}",
            task_xml_raw().unwrap().map_or(0, |raw| raw.len())
        );
        let (_, _, lib) = platform::app_dirs();
        if let Some(xml) = current_task().unwrap() {
            println!(
                "fits={}",
                windows_common::task_fits(&xml, lib.to_str().unwrap())
            );
        }
        println!("running={}", running(&lib.join(AGENT)).unwrap());
    }
}
