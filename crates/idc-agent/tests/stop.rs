use std::sync::Arc;

use idc_agent::stop::StopFlag;
use tokio_util::sync::CancellationToken;

#[test]
fn set_and_clear_toggle_flag_and_file() {
    let dir = tempfile::tempdir().unwrap();
    let stop = StopFlag::new(dir.path());
    assert!(!stop.is_stopped());
    stop.set().unwrap();
    assert!(stop.is_stopped());
    assert!(dir.path().join("STOP").exists());
    stop.clear().unwrap();
    assert!(!stop.is_stopped());
    assert!(!dir.path().join("STOP").exists());
}

#[test]
fn flag_file_is_visible_to_another_instance() {
    let dir = tempfile::tempdir().unwrap();
    let a = StopFlag::new(dir.path());
    a.set().unwrap();
    let b = StopFlag::new(dir.path());
    assert!(
        b.is_stopped(),
        "файл STOP должен останавливать и новый экземпляр"
    );
    b.clear().unwrap();
    assert!(!a.is_stopped());
}

#[test]
fn cancel_all_cancels_registered_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let stop = StopFlag::new(dir.path());
    let t1 = CancellationToken::new();
    let t2 = CancellationToken::new();
    stop.register("req-1", t1.clone());
    stop.register("req-2", t2.clone());
    stop.cancel_all();
    assert!(t1.is_cancelled());
    assert!(t2.is_cancelled());
}

#[test]
fn unregister_removes_only_its_request() {
    let dir = tempfile::tempdir().unwrap();
    let stop = StopFlag::new(dir.path());
    let t1 = CancellationToken::new();
    let t2 = CancellationToken::new();
    stop.register("req-1", t1.clone());
    stop.register("req-2", t2.clone());
    stop.unregister("req-1");
    stop.cancel_all();
    assert!(!t1.is_cancelled());
    assert!(t2.is_cancelled());
}

#[test]
fn set_cancels_inflight_requests() {
    let dir = tempfile::tempdir().unwrap();
    let stop = Arc::new(StopFlag::new(dir.path()));
    let t = CancellationToken::new();
    stop.register("req-1", t.clone());
    stop.set().unwrap();
    assert!(t.is_cancelled());
}

#[test]
fn register_after_set_reports_false_and_cancels_token() {
    let dir = tempfile::tempdir().unwrap();
    let stop = StopFlag::new(dir.path());
    stop.set().unwrap();
    let t = CancellationToken::new();
    assert!(
        !stop.register("req-1", t.clone()),
        "после установки флага регистрация должна отклоняться"
    );
    assert!(t.is_cancelled(), "токен должен быть отменён сразу");
}

/// Гонка «регистрация запроса — установка флага»: при любом порядке токен
/// обязан оказаться отменённым. Проверяется многократно в разных потоках.
#[test]
fn concurrent_register_and_set_never_leaves_a_live_token() {
    let dir = tempfile::tempdir().unwrap();
    let stop = Arc::new(StopFlag::new(dir.path()));
    for i in 0..300 {
        let s1 = stop.clone();
        let s2 = stop.clone();
        let t = CancellationToken::new();
        let t2 = t.clone();
        let h = std::thread::spawn(move || {
            s1.register(format!("req-{i}"), t2);
        });
        let g = std::thread::spawn(move || {
            let _ = s2.set();
        });
        h.join().unwrap();
        g.join().unwrap();
        assert!(
            t.is_cancelled(),
            "итерация {i}: токен остался живым после установки флага"
        );
        stop.clear().unwrap();
    }
}

#[test]
fn active_count_tracks_registrations() {
    let dir = tempfile::tempdir().unwrap();
    let stop = StopFlag::new(dir.path());
    let t = CancellationToken::new();
    assert!(stop.register("req-1", t));
    assert_eq!(stop.active_count(), 1);
    stop.unregister("req-1");
    assert_eq!(stop.active_count(), 0);
}
