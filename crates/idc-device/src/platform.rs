//! Platform helpers (MiniMax). Mirrors scripts/idc_platform.py: app_dirs (config/state/lib),
//! agent_binary, is_private (Unix: owner uid + no group/other bits; Windows: kind only),
//! ordinary_user (not root / not elevated), private_dir creation.
//!
//! Linux keeps the original strict checks: owner uid and no group/other bits.
//! Windows has no uid or mode bits: privacy comes from the per-user ACL of the
//! profile folders (%LOCALAPPDATA%), so only the file kind is checked there, and
//! the service must not run elevated.

use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};

/// The two platforms of the device service.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Os {
    Linux,
    Windows,
}

impl Os {
    /// The platform this binary was built for.
    pub const fn current() -> Os {
        if cfg!(target_os = "windows") {
            Os::Windows
        } else {
            Os::Linux
        }
    }
}

/// Home directory of the current user (HOME on Unix, USERPROFILE on Windows).
pub fn home_dir() -> PathBuf {
    if Os::current() == Os::Windows {
        std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_default()
    } else {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default()
    }
}

/// %LOCALAPPDATA% of the current user, if it is set.
pub fn local_app_data() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
}

/// (config, state, lib) folders of the service.
pub fn app_dirs() -> (PathBuf, PathBuf, PathBuf) {
    app_dirs_for(Os::current(), &home_dir(), local_app_data().as_deref())
}

/// (config, state, lib) folders of the service for an explicit platform and home.
pub fn app_dirs_for(
    os: Os,
    home: &Path,
    local_app_data: Option<&Path>,
) -> (PathBuf, PathBuf, PathBuf) {
    match os {
        Os::Windows => {
            let base = local_app_data
                .map(Path::to_path_buf)
                .unwrap_or_else(|| home.join("AppData").join("Local"))
                .join("KassentraIDC");
            (base.join("config"), base.join("state"), base)
        }
        Os::Linux => (
            home.join(".config").join("kassentra-idc"),
            home.join(".local").join("state").join("kassentra-idc"),
            home.join(".local").join("lib").join("kassentra-idc"),
        ),
    }
}

/// Path of the Rust agent binary inside the lib folder.
pub fn agent_binary(lib: &Path) -> PathBuf {
    agent_binary_for(Os::current(), lib)
}

/// Path of the Rust agent binary inside the lib folder for an explicit platform.
pub fn agent_binary_for(os: Os, lib: &Path) -> PathBuf {
    match os {
        Os::Windows => lib.join("idc-agent.exe"),
        Os::Linux => lib.join("idc-agent"),
    }
}

/// True when a stat result is of the right kind and private to the current user.
///
/// The flag selects the expected kind: true for a directory, false for a regular file.
pub fn is_private(meta: &Metadata, dir: bool) -> bool {
    is_private_for(Os::current(), meta, dir)
}

/// True when a stat result is of the right kind and private to the current user
/// for an explicit platform.
pub fn is_private_for(os: Os, meta: &Metadata, dir: bool) -> bool {
    if dir {
        if !meta.is_dir() {
            return false;
        }
    } else if !meta.is_file() {
        return false;
    }
    match os {
        // Windows has no uid and no mode bits: the ACL of the profile folders decides.
        Os::Windows => true,
        Os::Linux => unix_private(meta),
    }
}

#[cfg(unix)]
fn unix_private(meta: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == current_uid() && meta.mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn unix_private(_meta: &Metadata) -> bool {
    false
}

/// Not root on Linux; not an elevated (administrator) process on Windows.
pub fn ordinary_user() -> bool {
    ordinary_user_for(Os::current())
}

/// Not root on Linux; not an elevated (administrator) process on Windows,
/// for an explicit platform.
pub fn ordinary_user_for(os: Os) -> bool {
    match os {
        Os::Linux => current_euid() != 0,
        Os::Windows => !windows_elevated(),
    }
}

// Match idc_platform.py without parsing localized whoami output.
#[cfg(windows)]
fn windows_elevated() -> bool {
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn IsUserAnAdmin() -> i32;
    }
    // SAFETY: no arguments, checks the effective token of this process.
    unsafe { IsUserAnAdmin() != 0 }
}

#[cfg(not(windows))]
fn windows_elevated() -> bool {
    false
}

/// Creates the directory (and its parents) private to the current user: 0700 on Unix.
pub fn private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        builder.mode(0o700);
        builder.create(path)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)?;
    }
    Ok(())
}

/// Creates the directory private to the current user and checks the result.
pub fn private_dir_checked(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    let fresh = !path.try_exists()?;
    private_dir(path)?;
    let meta = fs::symlink_metadata(path)?;
    if !is_private(&meta, true) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "directory is not private",
        ));
    }
    #[cfg(windows)]
    if matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("state" | "config")
    ) {
        windows_acl(path, fresh)?;
    }
    Ok(())
}

#[cfg(unix)]
extern "C" {
    fn getuid() -> u32;
    fn geteuid() -> u32;
}

/// The main group of the user.
#[cfg(unix)]
pub fn current_gid() -> u32 {
    unsafe extern "C" {
        fn getgid() -> u32;
    }
    // SAFETY: getgid takes no arguments and cannot fail.
    unsafe { getgid() }
}

/// Real uid of the process (Linux: the owner of the state files).
#[cfg(unix)]
pub fn current_uid() -> u32 {
    // SAFETY: getuid takes no arguments and cannot fail.
    unsafe { getuid() }
}

/// Effective uid of the process (0 means root).
#[cfg(unix)]
pub fn current_euid() -> u32 {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { geteuid() }
}

/// Real uid of the process (there is no uid on Windows).
#[cfg(not(unix))]
pub fn current_uid() -> u32 {
    u32::MAX
}

/// Effective uid of the process (there is no uid on Windows).
#[cfg(not(unix))]
pub fn current_euid() -> u32 {
    u32::MAX
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_app_dirs_follow_the_python_layout() {
        let home = Path::new("/home/user");
        let (config, state, lib) = app_dirs_for(Os::Linux, home, None);
        assert_eq!(config, Path::new("/home/user/.config/kassentra-idc"));
        assert_eq!(state, Path::new("/home/user/.local/state/kassentra-idc"));
        assert_eq!(lib, Path::new("/home/user/.local/lib/kassentra-idc"));
    }

    #[test]
    fn windows_app_dirs_use_local_app_data() {
        let home = Path::new("C:/Users/user");
        let (config, state, lib) = app_dirs_for(
            Os::Windows,
            home,
            Some(Path::new("C:/Users/user/AppData/Local")),
        );
        assert_eq!(
            config,
            Path::new("C:/Users/user/AppData/Local/KassentraIDC/config")
        );
        assert_eq!(
            state,
            Path::new("C:/Users/user/AppData/Local/KassentraIDC/state")
        );
        assert_eq!(lib, Path::new("C:/Users/user/AppData/Local/KassentraIDC"));
    }

    #[test]
    fn windows_app_dirs_fall_back_to_the_profile() {
        let home = Path::new("C:/Users/user");
        let (_, _, lib) = app_dirs_for(Os::Windows, home, None);
        assert_eq!(lib, Path::new("C:/Users/user/AppData/Local/KassentraIDC"));
    }

    #[test]
    fn agent_binary_depends_on_the_platform() {
        assert_eq!(
            agent_binary_for(Os::Linux, Path::new("/lib")),
            Path::new("/lib/idc-agent")
        );
        assert_eq!(
            agent_binary_for(Os::Windows, Path::new("C:/lib")),
            Path::new("C:/lib/idc-agent.exe")
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_dir_is_0700_on_unix() {
        if Os::current() != Os::Linux {
            return;
        }
        let dir = std::env::temp_dir().join("idc-platform-private-dir-test");
        let _ = fs::remove_dir_all(&dir);
        private_dir(&dir).expect("private dir");
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&dir).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "mode {mode:o}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn ordinary_user_is_not_root_here() {
        if Os::current() != Os::Linux {
            return;
        }
        assert_eq!(ordinary_user(), current_euid() != 0);
    }
}

#[test]
fn windows_access_limits() {
    assert_eq!(job_limits(4096), (3072, 2048));
    assert!(!shared_write("S-1-5-32-545", 0x1200a9));
    for sid in ["S-1-1-0", "S-1-5-11", "S-1-5-32-545"] {
        assert!(shared_write(sid, 2));
    }
}

#[cfg(any(test, windows))]
pub fn job_limits(total: u64) -> (usize, u32) {
    (usize::try_from(total / 4 * 3).unwrap_or(usize::MAX), 2048)
}
#[cfg(any(test, windows))]
fn shared_write(sid: &str, rights: u32) -> bool {
    matches!(sid, "S-1-1-0" | "S-1-5-11" | "S-1-5-32-545") && rights & 0x500d0156 != 0
}

#[cfg(windows)]
pub fn check_acl(path: &Path) -> io::Result<()> {
    windows_acl(path, false)
}
#[cfg(windows)]
fn windows_acl(path: &Path, initialize: bool) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    let script = r#"
$ErrorActionPreference='Stop'
$p=$env:IDC_ACL_PATH
if($env:IDC_ACL_INIT -eq '1'){
 $acl=New-Object System.Security.AccessControl.DirectorySecurity
 $acl.SetAccessRuleProtection($true,$false)
 foreach($id in @([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18','S-1-5-32-544')){
  $sid=[System.Security.Principal.SecurityIdentifier]::new($id)
  $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
 }
 Set-Acl -LiteralPath $p -AclObject $acl
}
$a=Get-Acl -LiteralPath $p
if($a.Sddl -notmatch 'D:' -or $a.Sddl -match 'NO_ACCESS_CONTROL'){exit 1}
foreach($r in $a.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])){
 if($r.AccessControlType -eq 'Allow' -and !($r.PropagationFlags -band 2)){
  Write-Output ($r.IdentityReference.Value+' '+[int]$r.FileSystemRights)
 }
}
"#;
    let out =
        std::process::Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            // Started from PowerShell 7 this variable points to its modules, and Get-Acl of Windows PowerShell does not load.
            .env_remove("PSModulePath")
            .env("IDC_ACL_PATH", path)
            .env("IDC_ACL_INIT", if initialize { "1" } else { "0" })
            .creation_flags(0x08000000)
            .output()?;
    if !out.status.success()
        || String::from_utf8_lossy(&out.stdout).lines().any(|line| {
            line.split_once(' ').is_none_or(|(sid, n)| {
                n.parse::<i32>()
                    .map_or(true, |mask| shared_write(sid, mask as u32))
            })
        })
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{}: other users may change this folder. Allow writing only to yourself, SYSTEM and Administrators.", path.display())));
    }
    Ok(())
}

pub fn protected_dirs() -> Vec<PathBuf> {
    let (config, state, lib) = app_dirs();
    let home = home_dir();
    let mut dirs = vec![config, state, lib];
    for base in [".config", ".local/share", ".local/lib"] {
        dirs.push(home.join(base).join("kassentra-idc-server"));
    }
    if cfg!(windows) {
        let local = local_app_data().unwrap_or_else(|| home.join("AppData/Local"));
        for base in [local, home.join("AppData/Roaming")] {
            dirs.push(base.join("KassentraIDCServer"));
            dirs.push(base.join("kassentra-idc-server"));
        }
    }
    dirs
}
