//! Platform: the folders of the service, the privacy checks and the ordinary user.

use idc_device::platform::{agent_binary, app_dirs, app_dirs_for, ordinary_user, Os};

#[cfg(unix)]
use idc_device::platform::{is_private, private_dir};

#[test]
fn the_folders_of_the_service_follow_the_platform() {
    let (config, state, lib) = app_dirs();
    match Os::current() {
        Os::Linux => {
            assert!(config.ends_with(".config/kassentra-idc"), "{config:?}");
            assert!(state.ends_with(".local/state/kassentra-idc"), "{state:?}");
            assert!(lib.ends_with(".local/lib/kassentra-idc"), "{lib:?}");
        }
        Os::Windows => {
            assert!(config.ends_with("KassentraIDC/config"), "{config:?}");
            assert!(state.ends_with("KassentraIDC/state"), "{state:?}");
            assert!(lib.ends_with("KassentraIDC"), "{lib:?}");
        }
    }
    assert!(config.is_absolute());
    assert!(state.is_absolute());
    assert!(lib.is_absolute());
}

#[test]
fn the_agent_binary_is_in_the_lib_folder() {
    let lib = std::env::temp_dir().join("lib");
    let binary = agent_binary(&lib);
    assert_eq!(binary.parent().unwrap(), lib.as_path());
    match Os::current() {
        Os::Linux => assert!(binary.ends_with("idc-agent")),
        Os::Windows => assert!(binary.ends_with("idc-agent.exe")),
    }
}

#[cfg(unix)]
#[test]
fn a_private_file_has_no_group_or_other_bits() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join("idc-platform-privacy");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("state.json");
    fs::write(&file, b"{}").expect("write");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(is_private(&fs::metadata(&file).expect("metadata"), false));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).expect("chmod");
    assert!(!is_private(&fs::metadata(&file).expect("metadata"), false));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o604)).expect("chmod");
    assert!(!is_private(&fs::metadata(&file).expect("metadata"), false));
    // The kind is checked as well.
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(!is_private(&fs::metadata(&file).expect("metadata"), true));
    fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn a_private_directory_is_0700() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join("idc-platform-dir");
    let _ = fs::remove_dir_all(&dir);
    private_dir(&dir).expect("private dir");
    let mode = fs::metadata(&dir).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "mode {mode:o}");
    assert!(is_private(&fs::metadata(&dir).expect("metadata"), true));
    // The parents are created too.
    let nested = dir.join("a").join("b");
    private_dir(&nested).expect("nested private dir");
    assert!(is_private(&fs::metadata(&nested).expect("metadata"), true));
    fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)] // the Windows builder of GitHub is an administrator
#[test]
fn the_service_runs_as_an_ordinary_user() {
    // The build of this test is not root: the check must pass.
    assert!(ordinary_user(), "the service must not run as root");
}

#[test]
fn the_windows_layout_is_stable() {
    let home = std::path::Path::new("C:/Users/user");
    let (config, state, lib) = app_dirs_for(
        Os::Windows,
        home,
        Some(std::path::Path::new("C:/Users/user/AppData/Local")),
    );
    assert_eq!(
        config,
        std::path::Path::new("C:/Users/user/AppData/Local/KassentraIDC/config")
    );
    assert_eq!(
        state,
        std::path::Path::new("C:/Users/user/AppData/Local/KassentraIDC/state")
    );
    assert_eq!(
        lib,
        std::path::Path::new("C:/Users/user/AppData/Local/KassentraIDC")
    );
}
