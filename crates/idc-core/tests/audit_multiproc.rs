//! R7: межпроцессная запись в журнал аудита.
//!
//! Несколько независимых процессов дописывают события в общий журнал.
//! Проверяется, что строки не разрываются между процессами (запись идёт одним
//! вызовом) и что ротация не портит журнал. Тесты выполняются без root и
//! без установки агента: используются только временные каталоги.

use std::path::PathBuf;
use std::process::Command;

use idc_core::audit::{AuditEvent, AuditMeta, AuditWriter, Phase};

fn event(request_id: &str) -> AuditEvent {
    AuditEvent {
        ts: "2026-12-12T00:00:00.000Z".to_string(),
        phase: Phase::Result,
        request_id: request_id.to_string(),
        device_id: "dev".to_string(),
        client_id: "cli".to_string(),
        tool: "idc_write_file".to_string(),
        risk: "write".to_string(),
        decision: "allow".to_string(),
        profile: "trusted".to_string(),
        meta: AuditMeta::default(),
        status: "ok".to_string(),
        duration_ms: 1,
        error_code: None,
        error_message: None,
        full_text: None,
    }
}

/// Роль дочернего процесса: запись начинается после общего сигнала.
#[test]
fn audit_child_writer() {
    let Ok(path) = std::env::var("IDC_AUDIT_CHILD_PATH") else {
        return;
    };
    let path = PathBuf::from(path);
    let id = std::env::var("IDC_AUDIT_CHILD_ID").unwrap();
    let count: usize = std::env::var("IDC_AUDIT_CHILD_COUNT")
        .unwrap()
        .parse()
        .unwrap();
    let max: u64 = std::env::var("IDC_AUDIT_CHILD_MAX")
        .unwrap()
        .parse()
        .unwrap();
    std::fs::write(path.with_extension(format!("ready-{id}")), "").unwrap();
    wait_for(|| path.with_extension("go").exists());
    let writer = AuditWriter::new(path, vec![], max);
    for i in 0..count {
        writer.append(&event(&format!("{id}-{i:02}"))).unwrap();
    }
}

fn wait_for(mut ready: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !ready() {
        assert!(
            std::time::Instant::now() < deadline,
            "истекло время ожидания"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn spawn_writer(path: &std::path::Path, id: usize, count: usize, max: u64) -> std::process::Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["audit_child_writer", "--exact"])
        .env("IDC_AUDIT_CHILD_PATH", path)
        .env("IDC_AUDIT_CHILD_ID", id.to_string())
        .env("IDC_AUDIT_CHILD_COUNT", count.to_string())
        .env("IDC_AUDIT_CHILD_MAX", max.to_string())
        .spawn()
        .unwrap()
}

#[test]
fn concurrent_rotation_preserves_every_event() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let mut expected = std::collections::BTreeMap::new();
    // 100 одинаковых по размеру строк. При пороге в 60 строк обе части
    // непусты, а вторая ротация не нужна.
    let size = serde_json::to_vec(&event("0-00")).unwrap().len() as u64 + 1;
    let mut writers: Vec<_> = (0..4)
        .map(|id| spawn_writer(&path, id, 25, 60 * size))
        .collect();
    for id in 0..4 {
        wait_for(|| path.with_extension(format!("ready-{id}")).exists());
        for i in 0..25 {
            let id = format!("{id}-{i:02}");
            expected.insert(id.clone(), serde_json::to_value(event(&id)).unwrap());
        }
    }
    std::fs::write(path.with_extension("go"), "").unwrap();
    for writer in &mut writers {
        assert!(writer.wait().unwrap().success());
    }
    let archive = std::fs::read_to_string(path.with_extension("jsonl.1")).unwrap();
    let current = std::fs::read_to_string(path).unwrap();
    assert_eq!(archive.lines().count(), 60);
    assert_eq!(current.lines().count(), 40);
    for line in archive.lines().chain(current.lines()) {
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        let id = value["request_id"].as_str().unwrap();
        assert_eq!(Some(value.clone()), expected.remove(id), "событие {id}");
    }
    assert!(expected.is_empty(), "события потеряны");
}

#[cfg(unix)]
#[test]
fn audit_rejects_external_symlinks() {
    use std::os::unix::fs::symlink;
    for name in ["audit.jsonl", "audit.jsonl.lock"] {
        for target_exists in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let journal = dir.path().join("journal");
            std::fs::create_dir(&journal).unwrap();
            let outside = dir.path().join("outside");
            if target_exists {
                std::fs::write(&outside, "sentinel").unwrap();
            }
            symlink(&outside, journal.join(name)).unwrap();
            let writer = AuditWriter::new(journal.join("audit.jsonl"), vec![], u64::MAX);
            assert!(
                writer.append(&event("blocked")).is_err(),
                "симлинк принят: {name}"
            );
            if target_exists {
                assert_eq!(std::fs::read_to_string(&outside).unwrap(), "sentinel");
            } else {
                assert!(!outside.exists(), "создан файл за пределами журнала");
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn audit_lock_holder() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let Some(path) = std::env::var_os("IDC_AUDIT_TEST_LOCK") else {
        return;
    };
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) }, 0);
    println!("locked");
    let _ = std::io::stdin().read_line(&mut String::new());
}

#[cfg(unix)]
#[test]
fn append_waits_for_lock_and_recovers_after_holder_is_killed() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let lock = dir.path().join("audit.jsonl.lock");
    let mut holder = Command::new(std::env::current_exe().unwrap())
        .args(["audit_lock_holder", "--exact", "--nocapture"])
        .env("IDC_AUDIT_TEST_LOCK", &lock)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let locked = BufReader::new(holder.stdout.take().unwrap())
        .lines()
        .any(|line| line.unwrap() == "locked");
    assert!(locked);
    let mut writer = spawn_writer(&path, 0, 2, 1);
    wait_for(|| path.with_extension("ready-0").exists());
    std::fs::write(path.with_extension("go"), "").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(150);
    while !path.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let wrote_while_locked = path.exists();
    holder.kill().unwrap();
    assert!(!holder.wait().unwrap().success());
    assert!(writer.wait().unwrap().success());
    assert!(!wrote_while_locked, "append записал при занятом lock");
    assert!(
        path.with_extension("jsonl.1").exists(),
        "ротация после SIGKILL"
    );
}

#[cfg(unix)]
#[test]
fn audit_open_rejects_parent_replaced_with_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let parent = data.join("nested");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::create_dir(&outside).unwrap();
    let root = idc_core::pathguard::Guard::open(&[data], false).unwrap();
    let writer = AuditWriter::within(root, "nested/audit.jsonl".into(), vec![], 1024);
    writer.append(&event("before")).unwrap();
    std::fs::rename(&parent, parent.with_extension("old")).unwrap();
    std::os::unix::fs::symlink(&outside, &parent).unwrap();
    assert!(writer.append(&event("after")).is_err());
    assert_eq!(std::fs::read_dir(outside).unwrap().count(), 0);
}
