use super::*;
const UNIT: &str = "kassentra-idc-device.service";
const SCRIPT: &str = include_str!("../../../../scripts/install-idc-device.sh");
pub fn valid_key(p: &Plan) -> bool {
    p.app_public_key.is_none()
}
pub fn installed(lib: &Path) -> bool {
    lib.join("idc-agent").is_file()
}
fn succeeds(cmd: &mut Command) -> bool {
    cmd.stdin(Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success())
}
pub fn detect(d: &mut Detected) {
    d.components.push(download::component(&d.install_dir));
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        d.blockers.push(Blocker::UnsupportedSystem)
    }
    if !succeeds(
        Command::new("python3").args(["-c", "import sys;sys.exit(sys.version_info < (3,9))"]),
    ) {
        d.blockers.push(Blocker::MissingPython)
    }
    if !succeeds(Command::new("systemctl").args(["--user", "show", "--property=Version"])) {
        d.blockers.push(Blocker::MissingSystemd)
    }
    d.os_name = fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("PRETTY_NAME=")
                    .map(|v| v.trim_matches('"').to_owned())
            })
        })
        .unwrap_or_else(|| "Linux".into());
}
pub async fn prepare(j: &Job, p: &Plan, tmp: &Path) -> Result<()> {
    if p.components.contains(&ComponentId::Adb) {
        download::adb(j, &tmp.join("adb")).await?;
    }
    let archive = tmp.join("device.tar.gz");
    fs::write(&archive, j.setup.payload)?;
    checked(
        Command::new("tar")
            .env_remove("TAR_OPTIONS")
            .arg("-xzf")
            .arg(archive)
            .arg("-C")
            .arg(tmp),
        "tar -xzf",
        Checksum,
    )?;
    Ok(())
}
pub(super) fn script_error(stderr: &str, code: Option<i32>) -> Failure {
    let mut step = "install.sh";
    for line in stderr.lines() {
        step = match line
            .split_ascii_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches(':')
        {
            "DEVICE_BUSY" => "install.sh: DEVICE_BUSY: открыта смена с запущенными задачами",
            "UPDATE_REJECTED" => "install.sh: UPDATE_REJECTED",
            "UPDATE_FAILED" => "install.sh: UPDATE_FAILED",
            "START_FAILED" => "install.sh: START_FAILED",
            "ROLLBACK_START_FAILED" => "install.sh: ROLLBACK_START_FAILED",
            "NO_PREVIOUS_VERSION" => "install.sh: NO_PREVIOUS_VERSION",
            _ => continue,
        };
    }
    Failure::exit(
        if step.contains("DEVICE_BUSY") {
            DeviceBusy
        } else if code == Some(4) {
            ServiceDidNotStart
        } else {
            Other
        },
        step,
        code,
    )
}
fn script(j: &mut Job, path: &Path, args: &[&str]) -> Result<()> {
    let out = output(Command::new("sh").arg(path).args(args), "install.sh")?;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        match line.split_ascii_whitespace().next() {
            Some("INSTALLED") => {
                j.changed = true;
                j.log("Файлы установлены")
            }
            Some("ROLLED_BACK") => {
                j.changed = false;
                j.rolled_back = true;
                j.log("Прежняя версия восстановлена")
            }
            Some("UPDATED") => j.log("Служба обновлена"),
            Some("ENABLED:") => j.log("Служба включена"),
            _ => {}
        }
    }
    if !out.status.success() {
        return Err(script_error(
            &String::from_utf8_lossy(&out.stderr),
            out.status.code(),
        ));
    }
    Ok(())
}
pub fn install(j: &mut Job, tmp: &Path, pending: bool) -> Result<()> {
    let dir = tmp.join("kassentra-idc-device");
    let args: &[&str] = if pending { &["--no-enable"] } else { &[] };
    platform::private_dir_checked(&j.lib)?;
    download::place_adb(j, tmp)?;
    script(j, &dir.join("install.sh"), args)?;
    j.changed = true;
    Ok(())
}
fn ctl(args: &[&str]) -> Result<()> {
    checked(
        Command::new("systemctl").arg("--user").args(args),
        &format!("systemctl --user {}", args[0]),
        ServiceDidNotStart,
    )?;
    Ok(())
}
pub fn start(_: &Job, pending: bool, verify: bool) -> Result<()> {
    if pending {
        ctl(&["enable", UNIT])?;
        ctl(&["restart", UNIT])?;
    }
    if verify {
        ctl(&["is-active", "--quiet", UNIT])?
    }
    Ok(())
}
const SETUP: &str = "kassentra-idc-setup";
const ICON: &str = "kassentra-idc.png";

pub(super) fn executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
fn desktop() -> PathBuf {
    platform::home_dir().join(".local/share/applications/kassentra-idc-setup.desktop")
}
fn launcher(lib: &Path) -> Result<()> {
    let base = lib
        .to_str()
        .filter(|s| !s.chars().any(char::is_control))
        .ok_or(Disk)?;
    let icon = base.replace('\\', r"\\");
    // Exec is decoded twice: desktop string escapes, then argument quoting.
    let exec = base
        .replace('\\', r"\\\\")
        .replace('"', r#"\\""#)
        .replace('$', r"\\$")
        .replace('`', r"\\`")
        .replace('%', "%%");
    let entry = format!(
        r#"[Desktop Entry]
Type=Application
Name=Kassentra IDC
Name[ru]=Kassentra IDC
Comment=Update, roll back or uninstall Kassentra IDC
Comment[ru]=Обновить, вернуть прежнюю версию или удалить Kassentra IDC
Icon={icon}/{ICON}
Exec="{exec}/{SETUP}"
Terminal=false
Categories=System;
"#
    );
    let path = desktop();
    fs::create_dir_all(path.parent().ok_or(Disk)?)?;
    replace(&path, entry.as_bytes())
}
pub fn persist(j: &mut Job, _: &Plan, _: &Path) -> Result<()> {
    let dest = j.lib.join(SETUP);
    let tmp = dest.with_extension(pairing::uuid4(&mut pairing::OsRandom).map_err(|_| Disk)?);
    let result = (|| {
        let mut out = fs::File::create_new(&tmp)?;
        io::copy(&mut fs::File::open("/proc/self/exe")?, &mut out)?;
        executable(&tmp)?;
        replace(&j.lib.join(ICON), crate::ui::theme::LOGO_PNG)?;
        launcher(&j.lib)?;
        fs::rename(&tmp, dest)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
pub fn finish(j: &mut Job, _: &Plan, _: &Path) -> Result<()> {
    let Ok(user) = output(Command::new("id").arg("-un"), "id") else {
        return Ok(());
    };
    let name = String::from_utf8_lossy(&user.stdout);
    let name = name.trim();
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Ok(());
    }
    if output(
        Command::new("loginctl").args(["show-user", name, "-p", "Linger", "--value"]),
        "loginctl",
    )
    .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() != "yes")
        && !succeeds(Command::new("loginctl").args(["enable-linger", name, "--no-ask-password"]))
    {
        j.log(&format!("Linger: sudo loginctl enable-linger {name}"));
    }
    Ok(())
}

pub fn rollback(j: &mut Job, tmp: &Path) -> Result<()> {
    let script_path = tmp.join("rollback.sh");
    fs::write(&script_path, SCRIPT)?;
    script(j, &script_path, &["--rollback"])?;
    if j.lib.join(SETUP).is_file() {
        launcher(&j.lib)?;
    }
    Ok(())
}
pub fn uninstall(j: &Job) -> Result<()> {
    let unit = platform::home_dir().join(".config/systemd/user").join(UNIT);
    if unit.try_exists()? {
        ctl(&["disable", "--now", UNIT])?;
        remove(unit)?;
        ctl(&["daemon-reload"])?
    }
    download::uninstall(j)?;
    remove(desktop())?;
    let files = SCRIPT
        .lines()
        .find_map(|l| l.strip_prefix("FILES=\"")?.strip_suffix('"'))
        .ok_or(Other)?;
    for root in [j.lib.clone(), j.lib.join("previous")] {
        if !root.try_exists()? {
            continue;
        }
        if root.symlink_metadata()?.file_type().is_symlink() {
            return Err(Permission.into());
        }
        for f in ["idc-agent", "VERSION", UNIT, SETUP, ICON] {
            remove(root.join(f))?
        }
        let scripts = root.join("scripts");
        if scripts.is_dir() && !scripts.is_symlink() {
            for name in files.split_whitespace() {
                remove(scripts.join(name))?
            }
            let _ = fs::remove_dir(scripts);
        }
        let _ = fs::remove_dir(root);
    }
    let _ = fs::remove_dir(&j.lib);
    Ok(())
}
