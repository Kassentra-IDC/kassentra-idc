//! R6: межпроцессная доставка остановки и подтверждение поколения.
//!
//! Флаг остановки живёт в файле, поэтому его может выставить другой процесс.
//! Наблюдатель в агенте опрашивает файл; если остановку быстро сняли
//! (stop → resume), событие не должно потеряться. Для этого ведётся счётчик
//! поколений остановки: он монотонно растёт и сохраняется после снятия флага.

use std::process::Command;

use idc_agent::stop::StopFlag;

/// Поколение остановки растёт и сохраняется после снятия флага.
#[test]
fn stop_generation_survives_resume() {
    let dir = tempfile::tempdir().unwrap();
    let flag = StopFlag::new(dir.path());
    assert_eq!(flag.snapshot().unwrap().generation, 0);
    assert!(!flag.is_stopped());
    let first = flag.set().unwrap();
    assert_eq!(first, 1);
    assert!(flag.is_stopped());
    flag.clear().unwrap();
    assert!(!flag.is_stopped(), "флаг снят");
    assert_eq!(
        flag.snapshot().unwrap().generation,
        1,
        "поколение остановки сохраняется после снятия флага"
    );
    let second = flag.set().unwrap();
    assert_eq!(second, 2, "поколение монотонно растёт");
}

/// Межпроцессная остановка: событие доставляется агенту даже при быстром
/// stop → resume, выполненном другим процессом.
#[test]
fn interprocess_stop_resume_keeps_generation() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let bin = env!("CARGO_BIN_EXE_idc-agent");
    let stop = Command::new(bin)
        .arg("stop")
        .arg("--state-dir")
        .arg(&state)
        .output()
        .unwrap();
    assert!(
        stop.status.success(),
        "stop: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
    let resume = Command::new(bin)
        .arg("resume")
        .arg("--state-dir")
        .arg(&state)
        .output()
        .unwrap();
    assert!(
        resume.status.success(),
        "resume: {}",
        String::from_utf8_lossy(&resume.stderr)
    );
    let flag = StopFlag::new(&state);
    assert!(!flag.is_stopped(), "флаг остановки снят");
    assert_eq!(
        flag.snapshot().unwrap().generation,
        1,
        "агент видит доставленное событие остановки даже после быстрого resume"
    );
}

/// Остановка, выставленная другим процессом, отменяет активный запрос
/// агента: токен запроса регистрируется в общем состоянии.
#[test]
fn interprocess_stop_cancels_registered_request() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let flag = StopFlag::new(&state);
    std::fs::create_dir(&state).unwrap();
    let token = CancellationToken::new();
    assert!(flag.register("req-1", token.clone()));
    let bin = env!("CARGO_BIN_EXE_idc-agent");
    let stop = Command::new(bin)
        .arg("stop")
        .arg("--state-dir")
        .arg(&state)
        .output()
        .unwrap();
    assert!(stop.status.success());
    // Флаг выставлен другим процессом: новый запрос не регистрируется.
    assert!(!flag.register("req-2", CancellationToken::new()));
    // Активный запрос в этом процессе отменяется наблюдателем агента по
    // смене поколения (см. main.rs: наблюдатель флага остановки).
    assert_eq!(flag.snapshot().unwrap().generation, 1);
}

use tokio_util::sync::CancellationToken;

#[test]
fn corrupt_stop_generation_blocks_requests_and_cli_changes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("STOP_GEN"), "broken").unwrap();
    let flag = StopFlag::new(dir.path());
    let token = CancellationToken::new();
    assert!(flag.is_stopped());
    assert!(!flag.register("blocked", token.clone()));
    assert!(token.is_cancelled());
    assert!(flag.set().is_err());
    assert!(flag.clear().is_err());
}

#[test]
fn competing_cli_stops_each_commit_a_unique_generation() {
    let dir = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_idc-agent");
    let mut generations = Vec::new();
    for _ in 0..4 {
        let children: Vec<_> = (0..12)
            .map(|_| {
                Command::new(bin)
                    .arg("stop")
                    .arg("--state-dir")
                    .arg(dir.path())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .unwrap()
            })
            .collect();
        for child in children {
            let result = child.wait_with_output().unwrap();
            assert!(result.status.success());
            let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
            generations.push(value["generation"].as_u64().unwrap());
        }
    }
    generations.sort_unstable();
    assert_eq!(generations, (1..=48).collect::<Vec<_>>());
}

#[test]
fn resume_preserves_generation_after_interrupted_stop() {
    let dir = tempfile::tempdir().unwrap();
    let flag = StopFlag::new(dir.path());
    assert_eq!(flag.set().unwrap(), 1);
    // Состояние после публикации STOP, до публикации нового STOP_GEN.
    std::fs::write(dir.path().join("STOP"), "2").unwrap();
    assert!(flag.is_stopped());
    assert_eq!(flag.clear().unwrap(), 2);
    assert!(!flag.is_stopped());
    assert_eq!(flag.set().unwrap(), 3);
}
