use super::windows_common::{finish_key, publish_key, KeyChange};
use super::*;
use std::{
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    ptr,
};
use windows_sys::Win32::{
    Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT, System::Com::CoTaskMemFree, UI::Shell::*,
};

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

pub fn request(tmp: &Path, key: Option<&str>) -> Result<()> {
    let groups = checked(
        cmd("whoami.exe").args(["/groups", "/fo", "csv", "/nh"]),
        "whoami",
        Permission,
    )?;
    let admin = String::from_utf8_lossy(&groups.stdout).contains("\"S-1-5-32-544\"");
    let user = sid()?;
    let body = if admin && key.is_some() {
        format!("{}\n{}", user, key.unwrap_or_default())
    } else {
        "install".into()
    };
    // Bind the one bounded input to the path passed directly to ShellExecuteEx.
    let job = tmp.join(format!("{}.ssh-job", hash(body.as_bytes())));
    fs::File::create_new(&job)?.write_all(body.as_bytes())?;
    let local = if let Some(key) = key.filter(|_| !admin) {
        Some(authorize(
            &platform::home_dir().join(".ssh"),
            "authorized_keys",
            &user,
            key,
        )?)
    } else {
        None
    };
    let result = run_elevated(&job);
    finish_key(local, result)
}

fn run_elevated(job: &Path) -> Result<()> {
    let verb = wide("runas".as_ref());
    let exe = wide(env::current_exe()?.as_os_str());
    let args = wide(format!("--elevated-ssh \"{}\"", job.to_str().ok_or(Disk)?).as_ref());
    let cwd = wide(system().as_os_str());
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb.as_ptr(),
        lpFile: exe.as_ptr(),
        lpParameters: args.as_ptr(),
        lpDirectory: cwd.as_ptr(),
        ..Default::default()
    };
    // SAFETY: all strings remain live and NUL-terminated, process handle closed after wait.
    unsafe {
        if ShellExecuteExW(&mut info) == 0 {
            let code = GetLastError();
            return Err(if code == ERROR_CANCELLED {
                Failure::exit(
                    AdminRefused,
                    "Отказ в повышении прав UAC",
                    Some(code as i32),
                )
            } else {
                Failure::exit(Permission, "ShellExecuteExW", Some(code as i32))
            });
        }
        let mut code = 1;
        let done = WaitForSingleObject(info.hProcess, INFINITE) == WAIT_OBJECT_0
            && GetExitCodeProcess(info.hProcess, &mut code) != 0;
        let error = GetLastError();
        CloseHandle(info.hProcess);
        if !done {
            return Err(Failure::exit(
                Other,
                "Ожидание повышенного процесса",
                Some(error as i32),
            ));
        }
        if code != 0 {
            return Err(windows_common::ssh_failure(code));
        }
    }
    Ok(())
}

pub fn dispatch() {
    let args: Vec<_> = env::args_os().collect();
    if args.get(1).is_some_and(|s| s == "--elevated-ssh") {
        let result = if args.len() == 3 && !platform::ordinary_user() {
            elevated(Path::new(&args[2]))
        } else {
            Err(Permission.into())
        };
        std::process::exit(result.err().as_ref().map_or(0, windows_common::ssh_exit) as i32);
    }
}
fn program_data() -> Result<PathBuf> {
    let mut path = ptr::null_mut();
    // SAFETY: the shell allocates a NUL-terminated path on success.
    unsafe {
        let hr = SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, ptr::null_mut(), &mut path);
        if hr != 0 {
            return Err(Failure::exit(
                Permission,
                "Папка ProgramData",
                Some(hr & 65535),
            ));
        }
        let mut n = 0;
        while *path.add(n) != 0 {
            n += 1
        }
        let dir = OsString::from_wide(std::slice::from_raw_parts(path, n));
        CoTaskMemFree(path.cast());
        Ok(dir.into())
    }
}
fn plain(path: &Path) -> Result<()> {
    if path.symlink_metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Permission.into());
    }
    Ok(())
}
fn authorize(dir: &Path, name: &str, owner: &str, key: &str) -> Result<KeyChange> {
    if !windows_common::key_ok(key) {
        return Err(Permission.into());
    }
    let created = match fs::create_dir(dir) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e.into()),
    };
    let result = write_key(dir, name, owner, key, created);
    if created && result.is_err() {
        let _ = fs::remove_dir(dir);
    }
    result
}

fn write_key(
    dir: &Path,
    name: &str,
    owner: &str,
    key: &str,
    created_dir: bool,
) -> Result<KeyChange> {
    plain(dir)?;
    let file = dir.join(name);
    let existed = file.try_exists()?;
    let mut data = if existed {
        plain(&file)?;
        fs::read(&file)?
    } else {
        vec![]
    };
    if !data
        .split(|&b| b == b'\n')
        .any(|l| l.trim_ascii() == key.as_bytes())
    {
        if !data.is_empty() && !data.ends_with(b"\n") {
            data.push(b'\n')
        }
        data.extend_from_slice(key.as_bytes());
        data.push(b'\n');
    }
    let temp = dir.join(pairing::uuid4(&mut pairing::OsRandom).map_err(|_| Disk)?);
    let mut f = fs::File::create_new(&temp)?;
    let result = (|| {
        ok(
            "icacls",
            cmd("icacls.exe").arg(&temp).args([
                "/inheritance:r",
                "/grant:r",
                &format!("*{owner}:F"),
                "*S-1-5-18:F",
            ]),
        )?;
        if owner == "S-1-5-32-544" {
            ok(
                "icacls",
                cmd("icacls.exe")
                    .arg(&temp)
                    .args(["/setowner", "*S-1-5-32-544"]),
            )?;
        }
        f.write_all(&data)?;
        f.sync_all()?;
        drop(f);
        publish_key(&temp, file, existed, created_dir, data)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
fn elevated(job: &Path) -> Result<()> {
    if !matches!(job.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
        || !job.is_absolute()
        || job.extension() != Some("ssh-job".as_ref())
    {
        return Err(Permission.into());
    }
    plain(job)?;
    if !job.is_file() || job.metadata()?.len() >= 8500 {
        return Err(Permission.into());
    }
    let mut body = String::new();
    fs::File::open(job)?.take(8500).read_to_string(&mut body)?;
    if body.len() >= 8500
        || job.file_stem().and_then(|v| v.to_str()) != Some(&hash(body.as_bytes()))
    {
        return Err(Permission.into());
    }
    let key = if body == "install" {
        None
    } else {
        let (user, key) = body.split_once('\n').ok_or(Permission)?;
        if user != sid()? || !windows_common::key_ok(key) {
            return Err(Permission.into());
        }
        Some(key)
    };
    let change = key
        .map(|key| {
            authorize(
                &program_data()?.join("ssh"),
                "administrators_authorized_keys",
                "S-1-5-32-544",
                key,
            )
        })
        .transpose()?;
    let result = activate();
    finish_key(change, result)
}

// Only static code crosses the PowerShell boundary. Neither the job path nor
// the key is a command argument. Keep the undo state in the elevated process.
fn activate() -> Result<()> {
    const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$bin = [Environment]::SystemDirectory
$ssh = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ssh'
$name = 'OpenSSH-Server-In-TCP'
$cap = 'OpenSSH.Server~~~~0.0.1.0'
function Rule {
    # netsh used the display name, Windows servicing uses the internal name.
    $rules = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {
        $_.Name -eq $name -or $_.DisplayName -eq $name
    })
    if ($rules.Count -gt 1) { throw 'ambiguous rule' }
    $rules
}
function Undo($action) {
    try { & $action } catch { $script:failed = $true }
}
$stage = 1
try {
    $old = Rule
    if ($old) {
        $name = $old.Name
        $remote = ($old | Get-NetFirewallAddressFilter).RemoteAddress
        $port = $old | Get-NetFirewallPortFilter
        if (!$remote -or $old.Direction -ne 'Inbound' -or $old.Action -ne 'Allow' -or
            $port.Protocol -ne 'TCP' -or ($port.LocalPort -join ',') -ne '22') { throw 'rule' }
    }
    $svc = Get-Service | Where-Object Name -eq 'sshd'
    if ($svc) {
        if ($svc.Status -notin 'Running','Stopped') { throw 'busy' }
        $running = $svc.Status -eq 'Running'
        $mode = $svc.StartType
        if ($mode -notin 'Automatic','Manual','Disabled') { throw 'mode' }
    }
    if (!(Test-Path "$bin\OpenSSH\sshd.exe")) {
        if ($svc -or $old -or (Get-WindowsCapability -Online -Name $cap).State -ne 'NotPresent') { throw 'capability' }
        $stage = 2
        $installing = $true
        $added = Add-WindowsCapability -Online -Name $cap
        # Windows can create an enabled stock rule during servicing.
        if (Rule) { Disable-NetFirewallRule -Name $name }
        if ($added.RestartNeeded) { throw 'restart' }
    }
    if (!$installing -and !$svc) { throw 'missing service' }
    $stage = 3
    if (!(Test-Path -LiteralPath $ssh)) {
        New-Item -ItemType Directory -Path $ssh | Out-Null
        $madeDir = $true
    }
    if ((Get-Item -LiteralPath $ssh).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'reparse' }
    $config = Join-Path $ssh 'sshd_config'
    if (!(Test-Path -LiteralPath $config)) {
        [IO.File]::Copy("$bin\OpenSSH\sshd_config_default", $config, $false)
        $copied = $true
    }
    $missing = @()
    foreach ($type in 'rsa','ecdsa','ed25519') {
        $path = Join-Path $ssh "ssh_host_${type}_key"
        if (!(Test-Path -LiteralPath $path)) {
            if (Test-Path -LiteralPath "$path.pub") { throw 'orphan' }
            $missing += $path,"$path.pub"
        }
    }
    if ($missing.Count) {
        $generating = $true
        & "$bin\OpenSSH\ssh-keygen.exe" -A
        if ($LASTEXITCODE -ne 0) { throw 'keygen' }
    }
    & (Join-Path $bin 'OpenSSH\sshd.exe') -t
    if ($LASTEXITCODE -ne 0) { throw 'config' }

    $stage = 4
    if ($old -or ($installing -and (Rule))) {
        $changed = $true
        Set-NetFirewallRule -Name $name -RemoteAddress LocalSubnet -Profile Private,Domain -Enabled True
    }
    $stage = 5
    if ($mode -ne 'Automatic') {
        $configured = $true
        Set-Service sshd -StartupType Automatic
    }
    if (!$running) {
        $started = $true
        Start-Service sshd
        (Get-Service sshd).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    }
    if (!$changed) {
        $stage = 4
        New-NetFirewallRule -Name $name -DisplayName 'OpenSSH Server (sshd)' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 22 -RemoteAddress LocalSubnet -Profile Private,Domain -Enabled True
        $created = $true
    }
    if ((Get-Service sshd).Status -ne 'Running') { throw 'stopped' }
    exit 0
} catch {
    if ($created) { Undo { Remove-NetFirewallRule -Name $name } }
    if ($changed -and !$old) { Undo { Disable-NetFirewallRule -Name $name } }
    if ($started) { Undo { if ((Get-Service sshd).Status -ne 'Stopped') { Stop-Service sshd } } }
    if ($configured -and $svc) { Undo { Set-Service sshd -StartupType $mode } }
    if ($generating) {
        foreach ($path in $missing) { Undo { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force } } }
    }
    if ($copied) { Undo { Remove-Item -LiteralPath $config } }
    if ($madeDir) { Undo { [IO.Directory]::Delete($ssh) } }
    if ($installing) {
        Undo {
            if ((Get-WindowsCapability -Online -Name $cap).State -ne 'NotPresent') {
                if ((Remove-WindowsCapability -Online -Name $cap).RestartNeeded) { throw 'restart' }
            }
        }
        if (!$old) { Undo { if (Rule) { Remove-NetFirewallRule -Name $name } } }
    }
    if ($changed -and $old) {
        Undo { Set-NetFirewallRule -Name $name -RemoteAddress $remote -Profile $old.Profile -Enabled $old.Enabled }
    }
    if ($failed) { exit 6 }
    exit $stage
}
"#;
    let status = output(
        cmd(r"WindowsPowerShell\v1.0\powershell.exe")
            .current_dir(system())
            .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT]),
        "OpenSSH",
    )?
    .status;
    if status.success() {
        return Ok(());
    }
    let step = match status.code() {
        Some(2) => "dism",
        Some(3) => "sshd -t",
        Some(4) => "Брандмауэр SSH",
        Some(5) => "Служба sshd",
        Some(6) => "Откат SSH",
        _ => "OpenSSH",
    };
    Err(Failure::exit(Other, step, status.code()))
}
