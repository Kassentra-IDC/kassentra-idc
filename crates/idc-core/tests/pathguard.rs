use std::path::PathBuf;

use idc_core::error::IdcError;
use idc_core::pathguard::Guard;

fn guard(root: &std::path::Path, allow_symlinks: bool) -> Guard {
    Guard::open(&[root.to_path_buf()], allow_symlinks).unwrap()
}

fn open_opts() -> cap_std::fs::OpenOptions {
    let mut o = cap_std::fs::OpenOptions::new();
    o.read(true);
    o
}

#[test]
fn allows_file_inside_root() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("a.txt"), "hi").unwrap();
    let g = guard(root.path(), false);
    let (idx, rel) = g
        .locate(&format!("{}/a.txt", root.path().display()))
        .unwrap();
    let (_f, meta) = g.open_file(idx, &rel, &open_opts()).unwrap();
    assert!(meta.is_file());
}

#[test]
fn denies_path_outside_root() {
    let root = tempfile::tempdir().unwrap();
    let g = guard(root.path(), false);
    let err = g
        .locate(if cfg!(windows) {
            r"C:\Windows\win.ini"
        } else {
            "/etc/passwd"
        })
        .unwrap_err();
    assert_eq!(err.code(), "path_denied");
}

#[test]
fn denies_parent_traversal() {
    let root = tempfile::tempdir().unwrap();
    let g = guard(root.path(), false);
    let err = g
        .locate(&format!("{}/../x", root.path().display()))
        .unwrap_err();
    assert_eq!(err.code(), "invalid_args");
}

#[test]
fn denies_relative_path() {
    let root = tempfile::tempdir().unwrap();
    let g = guard(root.path(), false);
    assert_eq!(g.locate("a.txt").unwrap_err().code(), "invalid_args");
}

#[test]
fn denies_empty_path() {
    let root = tempfile::tempdir().unwrap();
    let g = guard(root.path(), false);
    assert_eq!(g.locate("   ").unwrap_err().code(), "invalid_args");
}

#[test]
fn denies_symlink_escape() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), "x").unwrap();
    let link = root.path().join("link");
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(outside.path(), &link);
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_dir(outside.path(), &link);
    if made.is_err() {
        eprintln!("симлинки недоступны, тест пропущен");
        return;
    }
    let g = guard(root.path(), true);
    let (idx, rel) = g
        .locate(&format!("{}/link/secret.txt", root.path().display()))
        .unwrap();
    let err = g.open_file(idx, &rel, &open_opts()).unwrap_err();
    assert_eq!(err.code(), "path_denied");
}

#[test]
fn denies_dangling_symlink_escape() {
    // Симлинк внутри корня указывает на несуществующую цель вне корня.
    // Старый pathguard такой путь разрешал и запись уходила за пределы корня.
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("missing-dir");
    let link = root.path().join("link");
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&target, &link);
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_dir(&target, &link);
    if made.is_err() {
        eprintln!("симлинки недоступны, тест пропущен");
        return;
    }
    let g = guard(root.path(), true);
    let (idx, rel) = g
        .locate(&format!("{}/link/evil.txt", root.path().display()))
        .unwrap();
    let mut o = cap_std::fs::OpenOptions::new();
    o.write(true).create(true);
    let err = g.open_file(idx, &rel, &o).unwrap_err();
    assert_eq!(err.code(), "path_denied");
    assert!(!target.exists(), "файл не должен быть создан вне корня");
}

#[test]
fn restricted_profile_denies_symlink_even_inside_root() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("real")).unwrap();
    std::fs::write(root.path().join("real/a.txt"), "hi").unwrap();
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(root.path().join("real"), root.path().join("link"));
    #[cfg(windows)]
    let made =
        std::os::windows::fs::symlink_dir(root.path().join("real"), root.path().join("link"));
    if made.is_err() {
        eprintln!("симлинки недоступны, тест пропущен");
        return;
    }
    let g = guard(root.path(), false);
    let (idx, rel) = g
        .locate(&format!("{}/link/a.txt", root.path().display()))
        .unwrap();
    let err = g.open_file(idx, &rel, &open_opts()).unwrap_err();
    assert_eq!(err.code(), "path_denied");
}

#[test]
fn trusted_profile_follows_relative_symlink_inside_root() {
    // Доверенный профиль: относительный симлинк внутри корня проходит.
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("real")).unwrap();
    std::fs::write(root.path().join("real/a.txt"), "hi").unwrap();
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink("real", root.path().join("link"));
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_dir("real", root.path().join("link"));
    if made.is_err() {
        eprintln!("симлинки недоступны, тест пропущен");
        return;
    }
    let g = guard(root.path(), true);
    let (idx, rel) = g
        .locate(&format!("{}/link/a.txt", root.path().display()))
        .unwrap();
    let (_f, meta) = g.open_file(idx, &rel, &open_opts()).unwrap();
    assert!(meta.is_file());
}

#[test]
fn absolute_symlink_is_denied_even_in_trusted_profile() {
    // RESOLVE_BENEATH отклоняет абсолютные симлинки, даже если цель внутри корня:
    // это осознанное ограничение — путь через такой симлинк возвращает path_denied.
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("real")).unwrap();
    std::fs::write(root.path().join("real/a.txt"), "hi").unwrap();
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(root.path().join("real"), root.path().join("link"));
    #[cfg(windows)]
    let made =
        std::os::windows::fs::symlink_dir(root.path().join("real"), root.path().join("link"));
    if made.is_err() {
        eprintln!("симлинки недоступны, тест пропущен");
        return;
    }
    let g = guard(root.path(), true);
    let (idx, rel) = g
        .locate(&format!("{}/link/a.txt", root.path().display()))
        .unwrap();
    let err = g.open_file(idx, &rel, &open_opts()).unwrap_err();
    assert_eq!(err.code(), "path_denied");
}

#[test]
fn denies_special_file() {
    #[cfg(unix)]
    {
        let root = tempfile::tempdir().unwrap();
        let fifo = root.path().join("pipe");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
        if rc != 0 {
            eprintln!("mkfifo недоступен, тест пропущен");
            return;
        }
        let g = guard(root.path(), false);
        let (idx, rel) = g.locate(&fifo.to_string_lossy()).unwrap();
        let err = g.open_file(idx, &rel, &open_opts()).unwrap_err();
        assert_eq!(err.code(), "unsupported");
    }
}

#[test]
fn open_dir_works_and_denies_symlink_escape() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("sub")).unwrap();
    let g = guard(root.path(), false);
    let (idx, rel) = g.locate(&format!("{}/sub", root.path().display())).unwrap();
    let dir = g.open_dir(idx, &rel).unwrap();
    assert!(dir.entries().unwrap().next().is_none());

    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(outside.path(), root.path().join("link"));
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_dir(outside.path(), root.path().join("link"));
    if made.is_err() {
        eprintln!("симлинки недоступны, тест пропущен");
        return;
    }
    for allow in [false, true] {
        let g = guard(root.path(), allow);
        let (idx, rel) = g
            .locate(&format!("{}/link", root.path().display()))
            .unwrap();
        let err = g.open_dir(idx, &rel).unwrap_err();
        assert_eq!(err.code(), "path_denied", "allow_symlinks={allow}");
    }
}

/// A junction is made without administrator rights.
#[cfg(windows)]
#[test]
fn a_junction_is_denied_in_the_restricted_profile() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), "x").unwrap();
    let link = root.path().join("jn");
    let made = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&link)
        .arg(outside.path())
        .output()
        .unwrap();
    assert!(made.status.success());
    let g = guard(root.path(), false);
    let locate = |rel: &str| {
        g.locate(&format!("{}\\{rel}", root.path().display()))
            .unwrap()
    };
    let (idx, rel) = locate("jn");
    assert_eq!(g.open_dir(idx, &rel).unwrap_err().code(), "path_denied");
    assert_eq!(g.metadata(idx, &rel).unwrap_err().code(), "path_denied");
    let (idx, rel) = locate("jn\\secret.txt");
    let err = g.open_file(idx, &rel, &open_opts()).unwrap_err();
    assert_eq!(err.code(), "path_denied");
}

#[test]
fn concurrent_swap_never_escapes() {
    // Каталог внутри корня подменяется симлинком наружу, пока идёт открытие.
    // Допустимы только два исхода: успех внутри корня или ошибка.
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), "x").unwrap();
    let inner = root.path().join("inner");
    std::fs::create_dir(&inner).unwrap();
    std::fs::write(inner.join("f.txt"), "ok").unwrap();

    let g = guard(root.path(), true);
    let candidate = format!("{}/inner/f.txt", root.path().display());

    for _ in 0..200 {
        let (idx, rel) = match g.locate(&candidate) {
            Ok(v) => v,
            Err(_) => continue,
        };
        match g.open_file(idx, &rel, &open_opts()) {
            Ok((mut f, _)) => {
                use std::io::Read;
                let mut s = String::new();
                f.read_to_string(&mut s).unwrap();
                assert_eq!(s, "ok", "чтение ушло за пределы корня");
            }
            Err(e) => assert_eq!(e.code(), "path_denied"),
        }
        let _ = std::fs::remove_dir_all(&inner);
        std::fs::create_dir(&inner).unwrap();
        std::fs::write(inner.join("f.txt"), "ok").unwrap();
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(outside.path(), root.path().join("swap"));
            let _ = std::fs::rename(root.path().join("swap"), &inner);
        }
        let _ = std::fs::remove_dir_all(&inner);
        std::fs::create_dir(&inner).unwrap();
        std::fs::write(inner.join("f.txt"), "ok").unwrap();
    }
}

#[test]
fn restricted_profile_never_follows_swapped_symlink() {
    // Ограниченный профиль: каталог подменён симлинком наружу до открытия.
    // Ни при каком исходе содержимое вне корня прочитано быть не может.
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("f.txt"), "secret").unwrap();
    let inner = root.path().join("inner");
    std::fs::create_dir(&inner).unwrap();
    std::fs::write(inner.join("f.txt"), "ok").unwrap();

    let g = guard(root.path(), false);
    let candidate = format!("{}/inner/f.txt", root.path().display());

    // Каталог на месте: чтение внутри корня.
    let (idx, rel) = g.locate(&candidate).unwrap();
    let (mut f, _) = g.open_file(idx, &rel, &open_opts()).unwrap();
    let mut s = String::new();
    use std::io::Read;
    f.read_to_string(&mut s).unwrap();
    assert_eq!(s, "ok");

    // Подмена на симлинк наружу: только отказ, секрет не читается.
    #[cfg(unix)]
    {
        std::fs::remove_dir_all(&inner).unwrap();
        std::os::unix::fs::symlink(outside.path(), &inner).unwrap();
    }
    #[cfg(windows)]
    {
        std::fs::remove_dir_all(&inner).unwrap();
        std::os::windows::fs::symlink_dir(outside.path(), &inner).unwrap();
    }
    let (idx, rel) = g.locate(&candidate).unwrap();
    let err = g.open_file(idx, &rel, &open_opts()).unwrap_err();
    assert_eq!(err.code(), "path_denied");
}

#[test]
fn open_dir_on_root_itself() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("a.txt"), "hi").unwrap();
    for allow in [false, true] {
        let g = guard(root.path(), allow);
        let (idx, rel) = g.locate(&root.path().display().to_string()).unwrap();
        assert_eq!(rel, PathBuf::from("."));
        let dir = g.open_dir(idx, &rel).unwrap();
        let names: Vec<_> = dir
            .entries()
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(names.len(), 1, "allow_symlinks={allow}: {names:?}");
    }
}

#[test]
fn open_parent_returns_parent_dir_and_name() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("sub")).unwrap();
    std::fs::write(root.path().join("sub/a.txt"), "hi").unwrap();
    for allow in [false, true] {
        let g = guard(root.path(), allow);
        let (idx, rel) = g
            .locate(&format!("{}/sub/a.txt", root.path().display()))
            .unwrap();
        let (parent, name) = g.open_parent(idx, &rel).unwrap();
        assert_eq!(name, std::ffi::OsString::from("a.txt"));
        let mut f = parent.open_with(&name, &open_opts()).unwrap();
        use std::io::Read;
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        assert_eq!(s, "hi", "allow_symlinks={allow}");
    }
}

#[test]
fn metadata_reports_file_and_directory() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("sub")).unwrap();
    std::fs::write(root.path().join("a.txt"), "hi").unwrap();
    for allow in [false, true] {
        let g = guard(root.path(), allow);
        let (idx, rel) = g
            .locate(&format!("{}/a.txt", root.path().display()))
            .unwrap();
        assert!(g.metadata(idx, &rel).unwrap().is_file());
        let (idx, rel) = g.locate(&format!("{}/sub", root.path().display())).unwrap();
        assert!(g.metadata(idx, &rel).unwrap().is_dir());
        let (idx, rel) = g.locate(&root.path().display().to_string()).unwrap();
        assert!(
            g.metadata(idx, &rel).unwrap().is_dir(),
            "allow_symlinks={allow}"
        );
    }
}

#[test]
fn restricted_metadata_denies_symlink() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), "x").unwrap();
    #[cfg(unix)]
    let made =
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), root.path().join("link"));
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(
        outside.path().join("secret.txt"),
        root.path().join("link"),
    );
    if made.is_err() {
        eprintln!("симлинки недоступны, тест пропущен");
        return;
    }
    let g = guard(root.path(), false);
    let (idx, rel) = g
        .locate(&format!("{}/link", root.path().display()))
        .unwrap();
    assert_eq!(g.metadata(idx, &rel).unwrap_err().code(), "path_denied");
}

#[test]
fn guard_requires_at_least_one_root() {
    let err = match Guard::open(&[] as &[PathBuf], false) {
        Ok(_) => panic!("ожидалась ошибка при пустом списке корней"),
        Err(e) => e,
    };
    assert!(matches!(err, IdcError::InvalidArgs(_)), "{err}");
}

/// Точка монтирования внутри корня: `/proc` — отдельная файловая система.
#[test]
#[cfg(target_os = "linux")]
fn crossing_mount_point_is_denied() {
    for allow_symlinks in [false, true] {
        let g = Guard::open(&[PathBuf::from("/")], allow_symlinks).unwrap();
        let (idx, rel) = g.locate("/proc/self/status").unwrap();
        let err = g.open_file(idx, &rel, &open_opts()).unwrap_err();
        assert_eq!(err.code(), "path_denied", "allow_symlinks={allow_symlinks}");
    }
}

/// Каталог состояния агента закрыт и напрямую, и через симлинк внутри корня.
#[test]
#[cfg(target_os = "linux")]
fn protected_directory_is_denied_directly_and_through_symlink() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::write(state.join("audit.jsonl"), "secret").unwrap();

    // Доверенный профиль: симлинки разрешены, поэтому защита проверяется по
    // реально открытому дескриптору.
    let g = Guard::open_with_denied(
        &[root.path().to_path_buf()],
        true,
        std::slice::from_ref(&state),
    )
    .unwrap();

    let err = g
        .locate(&format!("{}/state/audit.jsonl", root.path().display()))
        .unwrap_err();
    assert_eq!(err.code(), "path_denied");

    std::os::unix::fs::symlink(&state, root.path().join("link")).unwrap();
    let err = g
        .locate(&format!("{}/link/audit.jsonl", root.path().display()))
        .unwrap_err();
    assert_eq!(err.code(), "path_denied");
    let err = g
        .open_file(0, std::path::Path::new("state/audit.jsonl"), &open_opts())
        .unwrap_err();
    assert_eq!(err.code(), "path_denied");
}

/// Жёсткая ссылка внутри корня на файл вне корня: в ограниченном профиле чтение
/// запрещено, в доверенном — разрешено (риск описан в SECURITY.md).
#[test]
#[cfg(unix)]
fn hard_linked_file_is_denied_in_restricted_profile() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("secret.txt");
    std::fs::write(&outside_file, "secret").unwrap();
    let link = root.path().join("link.txt");
    std::fs::hard_link(&outside_file, &link).unwrap();

    let g = guard(root.path(), false);
    let (idx, rel) = g.locate(&link.to_string_lossy()).unwrap();
    let err = g.open_file(idx, &rel, &open_opts()).unwrap_err();
    assert_eq!(err.code(), "path_denied");

    let g = guard(root.path(), true);
    let (idx, rel) = g.locate(&link.to_string_lossy()).unwrap();
    assert!(g.open_file(idx, &rel, &open_opts()).is_ok());
}

#[cfg(unix)]
#[test]
fn owned_folder_alias() {
    let root = tempfile::tempdir().unwrap();
    let private = root.path().join("state");
    std::fs::create_dir(&private).unwrap();
    std::os::unix::fs::symlink("state", root.path().join("alias")).unwrap();
    let g = Guard::open_with_denied(&[root.path().into()], true, &[private]).unwrap();
    for path in ["state", "alias", "alias/new/file"] {
        let result = g.locate(root.path().join(path).to_str().unwrap());
        assert!(result.unwrap_err().to_string().contains("Kassentra IDC"));
    }
}
