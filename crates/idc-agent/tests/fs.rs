use idc_agent::ctx::{Limits, ToolCtx};
use idc_agent::tools::default_registry;
use idc_core::pathguard::Guard;
use serde_json::json;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

fn ctx(root: &std::path::Path) -> ToolCtx {
    ToolCtx {
        guard: Arc::new(Guard::open(&[root.to_path_buf()], false).unwrap()),
        sessions: Arc::new(idc_agent::proc::SessionStore::with_spool_dir(
            64,
            32 * 1024 * 1024,
            std::env::temp_dir().join("idc-test-spool"),
        )),
        limits: Limits::default(),
        device_id: "dev".into(),
        client_id: "cli".into(),
        profile: "restricted".into(),
    }
}

async fn call(
    name: &str,
    args: serde_json::Value,
    c: &ToolCtx,
) -> Result<serde_json::Value, String> {
    let reg = default_registry();
    let tool = reg.get(name).ok_or_else(|| "unknown tool".to_string())?;
    tool.call(&args, c, CancellationToken::new())
        .await
        .map_err(|e| e.to_string())
}

#[tokio::test]
async fn read_text_is_paginated_and_capped() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("a.txt");
    std::fs::write(
        &p,
        (1..=5000)
            .map(|i| format!("line {i}\n"))
            .collect::<String>(),
    )
    .unwrap();
    let c = ctx(dir.path());
    let out = call(
        "idc_read_file",
        json!({"path": p.to_str().unwrap(), "offset": 1, "limit": 10}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(out["start_line"], 1);
    assert_eq!(out["next_line"], 11);
    assert_eq!(out["truncated"], true);
    let content = out["content"].as_str().unwrap();
    assert_eq!(content.lines().count(), 10);
}

#[tokio::test]
async fn read_base64_returns_hash_and_offsets() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("b.bin");
    std::fs::write(&p, vec![0u8, 1, 2, 3, 4, 5]).unwrap();
    let c = ctx(dir.path());
    let out = call(
        "idc_read_file",
        json!({"path": p.to_str().unwrap(), "encoding": "base64", "offset_bytes": 2, "max_bytes": 2, "with_hash": true}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(out["total_bytes"], 6);
    assert_eq!(out["next_offset"], 4);
    assert_eq!(out["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(out["data"], "AgM="); // байты 2 и 3
}

#[tokio::test]
async fn write_detects_conflict_by_hash() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("c.txt");
    std::fs::write(&p, "one").unwrap();
    let c = ctx(dir.path());
    let err = call(
        "idc_write_file",
        json!({"path": p.to_str().unwrap(), "content": "two", "expected_sha256": "0".repeat(64)}),
        &c,
    )
    .await
    .unwrap_err();
    assert!(err.starts_with("conflict:"), "{err}");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "one");
}

#[tokio::test]
async fn write_is_atomic_and_leaves_no_temp_files() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("d.txt");
    let c = ctx(dir.path());
    call(
        "idc_write_file",
        json!({"path": p.to_str().unwrap(), "content": "hello"}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "hello");
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(names.len(), 1, "остались временные файлы: {names:?}");
}

#[tokio::test]
async fn binary_file_requires_base64() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("e.bin");
    std::fs::write(&p, [0u8, 1, 2]).unwrap();
    let c = ctx(dir.path());
    let err = call("idc_read_file", json!({"path": p.to_str().unwrap()}), &c)
        .await
        .unwrap_err();
    assert!(err.starts_with("invalid_args:"), "{err}");
}

#[tokio::test]
async fn wrong_argument_type_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("f.txt");
    std::fs::write(&p, "x").unwrap();
    let c = ctx(dir.path());
    let err = call(
        "idc_read_file",
        json!({"path": p.to_str().unwrap(), "limit": "10"}),
        &c,
    )
    .await
    .unwrap_err();
    assert!(err.starts_with("invalid_args:"), "{err}");
}

#[tokio::test]
async fn search_respects_time_and_scan_limits_and_cancel() {
    let dir = tempfile::tempdir().unwrap();
    for i in 0..50 {
        std::fs::write(dir.path().join(format!("f{i}.txt")), "needle").unwrap();
    }
    let c = ctx(dir.path());
    let out = call(
        "idc_search",
        json!({"path": dir.path().to_str().unwrap(), "pattern": "needle", "max_results": 10}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(out["truncated"], true);

    let cancel = CancellationToken::new();
    cancel.cancel();
    let reg = default_registry();
    let tool = reg.get("idc_search").unwrap();
    let err = tool
        .call(
            &json!({"path": dir.path().to_str().unwrap(), "pattern": "needle"}),
            &c,
            cancel,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().starts_with("cancelled:"), "{err}");
}

#[tokio::test]
async fn move_refuses_to_overwrite_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.txt");
    let b = dir.path().join("b.txt");
    std::fs::write(&a, "a").unwrap();
    std::fs::write(&b, "b").unwrap();
    let c = ctx(dir.path());
    let err = call(
        "idc_move",
        json!({"from": a.to_str().unwrap(), "to": b.to_str().unwrap()}),
        &c,
    )
    .await
    .unwrap_err();
    assert!(err.starts_with("conflict:"), "{err}");
    assert_eq!(std::fs::read_to_string(&b).unwrap(), "b");
}

#[tokio::test]
async fn move_renames_and_can_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.txt");
    let b = dir.path().join("b.txt");
    std::fs::write(&a, "a").unwrap();
    let c = ctx(dir.path());
    call(
        "idc_move",
        json!({"from": a.to_str().unwrap(), "to": b.to_str().unwrap()}),
        &c,
    )
    .await
    .unwrap();
    assert!(!a.exists());
    assert_eq!(std::fs::read_to_string(&b).unwrap(), "a");

    std::fs::write(&a, "new").unwrap();
    call(
        "idc_move",
        json!({"from": a.to_str().unwrap(), "to": b.to_str().unwrap(), "overwrite": true}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read_to_string(&b).unwrap(), "new");
}

#[tokio::test]
async fn path_outside_roots_is_denied() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let outside = if cfg!(windows) {
        r"C:\Windows\win.ini"
    } else {
        "/etc/passwd"
    };
    let err = call("idc_read_file", json!({"path": outside}), &c)
        .await
        .unwrap_err();
    assert!(err.starts_with("path_denied:"), "{err}");
}

#[tokio::test]
async fn read_beyond_end_returns_empty() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("g.txt");
    std::fs::write(&p, "one\ntwo\n").unwrap();
    let c = ctx(dir.path());
    let out = call(
        "idc_read_file",
        json!({"path": p.to_str().unwrap(), "offset": 100}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(out["content"], "");
    assert_eq!(out["truncated"], false);
}

#[tokio::test]
async fn write_creates_directories_on_request() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("x/y/z.txt");
    let c = ctx(dir.path());
    let err = call(
        "idc_write_file",
        json!({"path": p.to_str().unwrap(), "content": "hi"}),
        &c,
    )
    .await
    .unwrap_err();
    assert!(
        err.starts_with("not_found:") || err.starts_with("io:"),
        "{err}"
    );
    call(
        "idc_write_file",
        json!({"path": p.to_str().unwrap(), "content": "hi", "create_dirs": true}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "hi");
}

#[tokio::test]
async fn edit_requires_expected_number_of_replacements() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("h.txt");
    std::fs::write(&p, "a b a").unwrap();
    let c = ctx(dir.path());
    let err = call(
        "idc_edit_file",
        json!({"path": p.to_str().unwrap(), "old_string": "a", "new_string": "c"}),
        &c,
    )
    .await
    .unwrap_err();
    assert!(err.starts_with("invalid_args:"), "{err}");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "a b a");

    let out = call(
        "idc_edit_file",
        json!({"path": p.to_str().unwrap(), "old_string": "b", "new_string": "c"}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(out["replacements"], 1);
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "a c a");
}

#[tokio::test]
async fn list_dir_respects_depth_and_max_entries() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
    std::fs::write(dir.path().join("a/b/deep.txt"), "x").unwrap();
    std::fs::write(dir.path().join("top.txt"), "x").unwrap();
    let c = ctx(dir.path());
    let out = call(
        "idc_list_dir",
        json!({"path": dir.path().to_str().unwrap(), "depth": 1}),
        &c,
    )
    .await
    .unwrap();
    let names: Vec<String> = out["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"top.txt".to_string()), "{names:?}");
    assert!(!names.iter().any(|n| n.contains("deep.txt")), "{names:?}");

    let out = call(
        "idc_list_dir",
        json!({"path": dir.path().to_str().unwrap(), "depth": 3, "max_entries": 1}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(out["truncated"], true);
}

#[tokio::test]
async fn search_by_filename_and_content() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("alpha.txt"), "hello world").unwrap();
    std::fs::write(dir.path().join("beta.log"), "nothing here").unwrap();
    let c = ctx(dir.path());
    let out = call(
        "idc_search",
        json!({"path": dir.path().to_str().unwrap(), "pattern": r"\.txt$", "mode": "filename"}),
        &c,
    )
    .await
    .unwrap();
    let results = out["results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "{out}");
    assert!(results[0]["path"].as_str().unwrap().ends_with("alpha.txt"));

    let out = call(
        "idc_search",
        json!({"path": dir.path().to_str().unwrap(), "pattern": "hello"}),
        &c,
    )
    .await
    .unwrap();
    let results = out["results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "{out}");
    assert_eq!(results[0]["line"], 1);
}

#[tokio::test]
async fn file_info_reports_size_and_hash() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("i.txt");
    std::fs::write(&p, "abc").unwrap();
    let c = ctx(dir.path());
    let out = call(
        "idc_file_info",
        json!({"path": p.to_str().unwrap(), "with_hash": true}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(out["size"], 3);
    assert_eq!(out["is_dir"], false);
    assert_eq!(out["sha256"].as_str().unwrap().len(), 64);

    let out = call(
        "idc_file_info",
        json!({"path": dir.path().to_str().unwrap()}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(out["is_dir"], true);
}

#[tokio::test]
async fn unknown_argument_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("j.txt");
    std::fs::write(&p, "x").unwrap();
    let c = ctx(dir.path());
    let err = call(
        "idc_read_file",
        json!({"path": p.to_str().unwrap(), "bogus": 1}),
        &c,
    )
    .await
    .unwrap_err();
    assert!(err.starts_with("invalid_args:"), "{err}");
}

fn trusted_ctx(root: &std::path::Path) -> ToolCtx {
    ToolCtx {
        guard: Arc::new(Guard::open(&[root.to_path_buf()], true).unwrap()),
        sessions: Arc::new(idc_agent::proc::SessionStore::with_spool_dir(
            64,
            32 * 1024 * 1024,
            std::env::temp_dir().join("idc-test-spool"),
        )),
        limits: Limits::default(),
        device_id: "dev".into(),
        client_id: "cli".into(),
        profile: "trusted".into(),
    }
}

/// Специальные файлы не читаются как обычные: FIFO и сокет отклоняются.
#[cfg(unix)]
#[tokio::test]
async fn special_files_are_not_read_as_regular_files() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());

    let fifo = dir.path().join("pipe");
    let cstr = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(cstr.as_ptr(), 0o600) }, 0);
    let err = call("idc_read_file", json!({"path": fifo.to_str().unwrap()}), &c)
        .await
        .unwrap_err();
    assert!(err.starts_with("unsupported:"), "{err}");

    // Сокет нельзя открыть как файл: ядро отвечает ENXIO, и это тоже отказ.
    let sock = dir.path().join("sock");
    // Для проверки ENXIO достаточно узла сокета без слушающего процесса.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::{ffi::OsStrExt, fs::FileTypeExt};
        let path = std::ffi::CString::new(sock.as_os_str().as_bytes()).unwrap();
        // SAFETY: path — действительная C-строка в каталоге теста.
        assert_eq!(
            unsafe { libc::mknod(path.as_ptr(), libc::S_IFSOCK | 0o600, 0) },
            0
        );
        assert!(sock.metadata().unwrap().file_type().is_socket());
    }
    #[cfg(not(target_os = "linux"))]
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let err = call("idc_read_file", json!({"path": sock.to_str().unwrap()}), &c)
        .await
        .unwrap_err();
    assert!(
        err.starts_with("unsupported:") || err.starts_with("path_denied:"),
        "{err}"
    );
}

/// Запись через жёсткую ссылку не меняет файл вне корня: заменяется элемент каталога.
#[cfg(unix)]
#[tokio::test]
async fn writing_through_hard_link_does_not_change_the_other_link() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("secret.txt");
    std::fs::write(&outside_file, "original").unwrap();
    let link = root.path().join("link.txt");
    std::fs::hard_link(&outside_file, &link).unwrap();

    let c = trusted_ctx(root.path());
    call(
        "idc_write_file",
        json!({"path": link.to_str().unwrap(), "content": "new"}),
        &c,
    )
    .await
    .unwrap();

    assert_eq!(std::fs::read_to_string(&outside_file).unwrap(), "original");
    assert_eq!(std::fs::read_to_string(&link).unwrap(), "new");
}

/// Параллельные записи одного пути не перемежаются: содержимое целиком совпадает
/// с одной из записей, временных файлов не остаётся.
#[tokio::test]
async fn concurrent_writes_to_one_path_stay_consistent() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("c.txt");
    let c = Arc::new(ctx(dir.path()));
    let payloads: Vec<String> = (0..16).map(|i| format!("{i}").repeat(10_000)).collect();

    let mut handles = Vec::new();
    for content in payloads.clone() {
        let c2 = c.clone();
        let p2 = p.clone();
        handles.push(tokio::spawn(async move {
            call(
                "idc_write_file",
                json!({"path": p2.to_str().unwrap(), "content": content}),
                &c2,
            )
            .await
            .unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let text = std::fs::read_to_string(&p).unwrap();
    assert!(payloads.iter().any(|e| e == &text), "содержимое смешано");
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(names.len(), 1, "остались временные файлы: {names:?}");
}

/// Клиент не может поднять пределы поиска выше настроенных.
#[tokio::test]
async fn search_limits_cannot_be_raised_by_the_client() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("big.txt");
    std::fs::write(&p, "needle\n".repeat(1000)).unwrap();
    let mut c = ctx(dir.path());
    c.limits.search_max_file_bytes = 16;
    c.limits.search_max_scan_bytes = 16;
    // Запрос пытается поднять пределы в тысячу раз.
    let out = call(
        "idc_search",
        json!({
            "path": dir.path().to_str().unwrap(),
            "pattern": "needle",
            "max_file_bytes": 10_000_000u64,
            "max_scan_bytes": 10_000_000u64
        }),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(
        out["results"].as_array().unwrap().len(),
        0,
        "поиск прочитал файл сверх предела"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn replacement_preserves_private_and_executable_modes() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    for (name, mode) in [("private", 0o600), ("executable", 0o751)] {
        let path = dir.path().join(name);
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        call(
            "idc_write_file",
            json!({"path": path, "content": "new"}),
            &c,
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            mode
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn new_file_is_private() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let path = dir.path().join("new");
    call(
        "idc_write_file",
        json!({"path": path, "content": "new"}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o077,
        0
    );
}

#[tokio::test]
async fn failed_replacement_cleans_up_staged_file() {
    let dir = tempfile::tempdir().unwrap();
    let c = ctx(dir.path());
    let target = dir.path().join("directory");
    std::fs::create_dir(&target).unwrap();
    let err = call(
        "idc_write_file",
        json!({"path": target, "content": "new"}),
        &c,
    )
    .await
    .unwrap_err();
    assert!(err.starts_with("io:"), "{err}");
    assert!(target.is_dir());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn move_does_not_replace_a_dangling_destination_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    std::fs::write(&source, "source").unwrap();
    std::os::unix::fs::symlink("missing", &dest).unwrap();
    let err = call(
        "idc_move",
        json!({"from": source, "to": dest}),
        &trusted_ctx(dir.path()),
    )
    .await
    .unwrap_err();
    assert!(err.starts_with("conflict:"), "{err}");
    assert_eq!(std::fs::read_to_string(source).unwrap(), "source");
    assert_eq!(
        std::fs::read_link(dest).unwrap(),
        std::path::Path::new("missing")
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn edit_in_another_process_reads_under_the_directory_lock() {
    use std::fs::{self, File};
    use std::os::fd::AsRawFd;
    use std::process::Command;
    use std::time::{Duration, Instant};

    const FIXTURE: &str = "IDC_TEST_EDIT_ROOT";
    const TEST: &str = "edit_in_another_process_reads_under_the_directory_lock";
    if let Some(root) = std::env::var_os(FIXTURE) {
        let root = std::path::PathBuf::from(root);
        call(
            "idc_edit_file",
            json!({"path": root.join("alias/file"), "old_string": "before", "new_string": "edited"}),
            &trusted_ctx(&root),
        )
        .await
        .unwrap();
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir(root.join("real")).unwrap();
    std::os::unix::fs::symlink("real", root.join("alias")).unwrap();
    let file = root.join("real/file");
    fs::write(&file, "initial").unwrap();
    let directory = File::open(root.join("real")).unwrap();
    assert_eq!(
        unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) },
        0
    );
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST])
        .env(FIXTURE, root)
        .spawn()
        .unwrap();

    // Wait until the child blocks in flock or demonstrably exits before it locks.
    let tasks = format!("/proc/{}/task", child.id());
    let deadline = Instant::now() + Duration::from_secs(5);
    let waiting = loop {
        if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
            break false;
        }
        if fs::read_dir(&tasks)
            .into_iter()
            .flatten()
            .flatten()
            .any(|task| {
                fs::read_to_string(task.path().join("wchan"))
                    .is_ok_and(|name| name.trim() == "hrtimer_nanosleep")
            })
        {
            break true;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    fs::write(&file, "parallel write: before").unwrap();
    drop(directory);
    if !waiting {
        let _ = child.kill();
    }
    let status = child.wait().unwrap();
    assert!(waiting && status.success(), "{status}");
    assert_eq!(fs::read_to_string(file).unwrap(), "parallel write: edited");
}

#[tokio::test]
async fn cancelled_mutations_leave_the_fixture_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("file");
    let dest = dir.path().join("dest");
    std::fs::write(&source, "before").unwrap();
    let c = ctx(dir.path());
    let reg = default_registry();
    let cancel = CancellationToken::new();
    cancel.cancel();
    for (name, args) in [
        (
            "idc_write_file",
            json!({"path": source, "content": "after"}),
        ),
        (
            "idc_edit_file",
            json!({"path": source, "old_string": "before", "new_string": "after"}),
        ),
        ("idc_move", json!({"from": source, "to": dest})),
    ] {
        let result = reg.get(name).unwrap().call(&args, &c, cancel.clone()).await;
        assert_eq!(result.unwrap_err().code(), "cancelled", "{name}");
    }
    assert_eq!(std::fs::read_to_string(source).unwrap(), "before");
    assert!(!dest.exists());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn cancelling_a_waiting_write_leaves_the_file_intact() {
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, "before").unwrap();
    let parent = std::fs::File::open(dir.path()).unwrap();
    assert_eq!(unsafe { libc::flock(parent.as_raw_fd(), libc::LOCK_EX) }, 0);

    let c = ctx(dir.path());
    let reg = default_registry();
    let tool = reg.get("idc_write_file").unwrap();
    let cancel = CancellationToken::new();
    let args = json!({"path": file, "content": "after"});
    let write = tool.call(&args, &c, cancel.clone());
    tokio::pin!(write);
    tokio::select! {
        result = &mut write => panic!("write did not wait for the lock: {result:?}"),
        _ = tokio::time::sleep(Duration::from_millis(50)) => cancel.cancel(),
    }

    let result = tokio::time::timeout(Duration::from_secs(2), write).await;
    drop(parent);
    assert_eq!(result.unwrap().unwrap_err().code(), "cancelled");
    assert_eq!(std::fs::read_to_string(file).unwrap(), "before");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[tokio::test]
async fn bounded_text_page() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("text");
    std::fs::write(&file, "x".repeat(1000000)).unwrap();
    let mut c = ctx(dir.path());
    c.limits.read_bytes = 16;
    let result = call("idc_read_file", json!({"path":file}), &c)
        .await
        .unwrap();
    assert_eq!(result["truncated"], true);
    assert!(result["content"].as_str().unwrap().len() <= 16);
}

#[tokio::test]
async fn bounded_search() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = ctx(dir.path());
    c.limits.search_timeout_ms = 0;
    let result = call(
        "idc_search",
        json!({"path":dir.path(),"pattern":"x","timeout_ms":60000}),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(result["truncated_reason"], "timeout");
}

#[tokio::test]
async fn bounded_scan_in_one_directory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("text"), "x\n".repeat(500000)).unwrap();
    let mut c = ctx(dir.path());
    c.limits.search_max_file_bytes = 2000000;
    for (args, reason) in [
        (json!({"timeout_ms":1}), "timeout"),
        (json!({"max_scan_bytes":10}), "max_scan_bytes"),
    ] {
        let mut query = json!({"path":dir.path(),"pattern":"missing"});
        query
            .as_object_mut()
            .unwrap()
            .extend(args.as_object().unwrap().clone());
        let result = call("idc_search", query, &c).await.unwrap();
        assert_eq!(result["truncated_reason"], reason);
        if reason == "max_scan_bytes" {
            assert!(result["scanned_bytes"].as_u64().unwrap() <= 11);
        }
    }
}

#[tokio::test]
async fn bounded_state_access() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("parent");
    let state = parent.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let file = state.join("file");
    std::fs::write(&file, "old").unwrap();
    let mut c = ctx(dir.path());
    let cfg = idc_agent::config::Config {
        roots: vec![dir.path().into()],
        ..Default::default()
    };
    for trusted in [false, true] {
        c.guard = Arc::new(
            Guard::open_with_denied(&cfg.roots, trusted, std::slice::from_ref(&state)).unwrap(),
        );
        assert!(call("idc_read_file", json!({"path":file}), &c)
            .await
            .is_err());
        assert!(
            call("idc_write_file", json!({"path":file,"content":"new"}), &c)
                .await
                .is_err()
        );
        for path in [&file, &parent] {
            assert!(call(
                "idc_move",
                json!({"from":path,"to":dir.path().join("other")}),
                &c
            )
            .await
            .is_err());
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "old");
    }
    cfg.validate(&state, &state).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn protected_parent_keeps_its_name_in_trusted_profile() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let state = base.join("parent/state");
    std::fs::create_dir_all(&state).unwrap();
    std::os::unix::fs::symlink("base", dir.path().join("alias")).unwrap();
    let mut c = ctx(dir.path());
    c.guard = Arc::new(
        Guard::open_with_denied(&[dir.path().into()], true, std::slice::from_ref(&state)).unwrap(),
    );
    let result = call(
        "idc_move",
        json!({"from":dir.path().join("alias/parent"),"to":dir.path().join("other")}),
        &c,
    )
    .await;
    assert!(result.is_err());
    assert!(state.is_dir());
}

#[tokio::test]
async fn private_tree_is_skipped_and_cannot_be_moved() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("parent/state");
    std::fs::create_dir_all(&state).unwrap();
    let file = state.join("hidden");
    std::fs::write(&file, "hidden").unwrap();
    let visible = dir.path().join("visible");
    std::fs::write(&visible, "visible").unwrap();
    for trusted in [false, true] {
        let mut c = ctx(dir.path());
        c.guard = Arc::new(
            Guard::open_with_denied(&[dir.path().into()], trusted, std::slice::from_ref(&state))
                .unwrap(),
        );
        for mode in ["filename", "content"] {
            let out = call(
                "idc_search",
                json!({"path":dir.path(),"pattern":"hidden|visible","mode":mode}),
                &c,
            )
            .await
            .unwrap();
            assert_eq!(out["results"].as_array().unwrap().len(), 1);
        }
        for (op, args) in [
            ("idc_file_info", json!({"path":file})),
            ("idc_read_file", json!({"path":file})),
            ("idc_write_file", json!({"path":file,"content":"changed"})),
            (
                "idc_edit_file",
                json!({"path":file,"old_string":"hidden","new_string":"changed"}),
            ),
            ("idc_move", json!({"from":file,"to":visible})),
            ("idc_move", json!({"from":visible,"to":state.join("new")})),
            ("idc_move", json!({"from":state.parent(),"to":visible})),
            ("idc_move", json!({"from":visible,"to":state.parent()})),
        ] {
            let error = call(op, args, &c).await.unwrap_err();
            assert!(error.contains("Kassentra IDC"), "{op} {error}");
        }
    }
}
