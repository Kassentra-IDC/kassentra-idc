#![cfg(target_os = "linux")]
//! The desktop helper against a fake session: the programs of the KDE session
//! are replaced by scripts, so the screenshot, the windows and the clipboard
//! are checked without a screen.

use idc_device::desktop_linux::{Desktop, GuiEnv, Tools};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("idc-desktop-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).expect("script");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("mode");
    path
}

/// The programs of the session and the file they log their calls into.
struct Fake {
    tools: Tools,
    log: PathBuf,
    shots: PathBuf,
}

fn fake(dir: &Path) -> Fake {
    let log = dir.join("calls.log");
    let log_path = log.to_string_lossy().to_string();
    let spectacle = script(
        dir,
        "spectacle",
        "#!/bin/sh\nwhile [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then shift; printf 'PNG-DATA' > \"$1\"; exit 0; fi; shift; done\nexit 1\n",
    );
    let ffprobe = script(
        dir,
        "ffprobe",
        "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in *.png) echo '1920,1080'; exit 0;; *.jpg) echo '1280,720'; exit 0;; esac; done\nexit 1\n",
    );
    let ffmpeg = script(
        dir,
        "ffmpeg",
        "#!/bin/sh\nfor a in \"$@\"; do last=\"$a\"; done\nprintf 'JPEG-DATA' > \"$last\"\n",
    );
    let busctl = script(
        dir,
        "busctl",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log_path}'\ncase \"$7\" in\n Match) printf '%s' '{{\"type\":\"a(ss)\",\"data\":[[\"{{04334360-c28a-4460-97a1-4558dc3c8569}}\",\"Kate\"]]}}' ;;\n getWindowInfo) printf '%s' '{{\"type\":\"a{{sv}}\",\"data\":[{{\"pid\":{{\"type\":\"i\",\"data\":42}},\"caption\":{{\"type\":\"s\",\"data\":\"Kate\"}},\"resourceClass\":{{\"type\":\"s\",\"data\":\"kate\"}},\"type\":{{\"type\":\"i\",\"data\":0}},\"x\":{{\"type\":\"i\",\"data\":246}},\"y\":{{\"type\":\"i\",\"data\":74}},\"width\":{{\"type\":\"i\",\"data\":929}},\"height\":{{\"type\":\"i\",\"data\":601}},\"minimized\":{{\"type\":\"b\",\"data\":false}},\"fullscreen\":{{\"type\":\"b\",\"data\":false}}}}]}}' ;;\n getClipboardContents) printf '%s' '{{\"type\":\"s\",\"data\":\"hi\"}}' ;;\n GetActive) printf '%s' '{{\"type\":\"b\",\"data\":false}}' ;;\n *) : ;;\nesac\n"
        ),
    );
    Fake {
        tools: Tools {
            spectacle,
            ffprobe,
            ffmpeg,
            busctl,
            kscreen_doctor: None,
        },
        log,
        shots: dir.join("shots"),
    }
}

fn desktop(_dir: &Path, fake: &Fake) -> Desktop {
    let env = GuiEnv::from_pairs([
        ("WAYLAND_DISPLAY", "wayland-0"),
        ("XDG_RUNTIME_DIR", "/run/user/1000"),
    ]);
    Desktop::new(env, fake.tools.clone(), &fake.shots)
}

#[test]
fn the_screenshot_is_scaled_and_the_files_are_removed() {
    let dir = scratch("shot");
    let fake = fake(&dir);
    let mut helper = desktop(&dir, &fake);
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let shot = runtime
        .block_on(async { helper.screenshot().await })
        .expect("screenshot");
    assert_eq!(shot.width, 1280);
    assert_eq!(shot.height, 720);
    assert_eq!(shot.original_width, 1920);
    assert_eq!(shot.original_height, 1080);
    assert_eq!(shot.jpeg, b"JPEG-DATA");
    assert_eq!(shot.meta()["mime"], serde_json::json!("image/jpeg"));
    assert_eq!(shot.meta()["width"], serde_json::json!(1280));
    // The screen of the helper is the one of the image.
    assert_eq!(helper.screen(), Some(shot.screen()));
    // Nothing is left in the private folder of the screenshots.
    let left: Vec<_> = fs::read_dir(&fake.shots)
        .expect("shots")
        .flatten()
        .map(|entry| entry.file_name())
        .collect();
    assert!(left.is_empty(), "{left:?} must be empty");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_windows_and_the_clipboard_come_from_the_session_bus() {
    let dir = scratch("bus");
    let fake = fake(&dir);
    let helper = desktop(&dir, &fake);
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    runtime.block_on(async {
        let list = helper.window_list().await.expect("windows");
        assert_eq!(list["screen"]["outputs"], serde_json::json!(null));
        assert_eq!(list["windows"][0]["title"], serde_json::json!("Kate"));
        assert_eq!(list["windows"][0]["app"], serde_json::json!("kate"));
        assert_eq!(list["windows"][0]["pid"], serde_json::json!(42));
        assert_eq!(
            list["windows"][0]["id"],
            serde_json::json!("{04334360-c28a-4460-97a1-4558dc3c8569}")
        );

        helper
            .window_activate("{04334360-c28a-4460-97a1-4558dc3c8569}")
            .await
            .expect("activate");
        assert!(helper.window_activate("x; rm -rf /").await.is_err());

        let clip = helper.clipboard_get().await.expect("clipboard");
        assert_eq!(clip["text"], serde_json::json!("hi"));
        assert_eq!(clip["truncated"], serde_json::json!(false));

        helper.clipboard_set("Привет $(id)").await.expect("set");
        assert!(helper.clipboard_set(&"x".repeat(10001)).await.is_err());

        // The screen is not locked, so the AI may act.
        assert!(!helper.locked().await);
        assert!(helper.guard(None).await.is_none());
    });
    let calls = fs::read_to_string(&fake.log).expect("log");
    assert!(
        calls.contains(
            "--user --json=short call org.kde.KWin /WindowsRunner org.kde.krunner1 Match s "
        ),
        "{calls}"
    );
    assert!(
        calls.contains("org.kde.KWin /KWin org.kde.KWin getWindowInfo s {04334360-c28a-4460-97a1-4558dc3c8569}"),
        "{calls}"
    );
    assert!(
        calls.contains("org.kde.KWin /WindowsRunner org.kde.krunner1 Run ss 0_{04334360-c28a-4460-97a1-4558dc3c8569} "),
        "{calls}"
    );
    assert!(
        calls.contains("org.kde.klipper /klipper org.kde.klipper.klipper getClipboardContents"),
        "{calls}"
    );
    assert!(
        calls.contains(
            "org.kde.klipper /klipper org.kde.klipper.klipper setClipboardContents s Привет $(id)"
        ),
        "{calls}"
    );
    assert!(
        calls.contains(
            "org.freedesktop.ScreenSaver /ScreenSaver org.freedesktop.ScreenSaver GetActive"
        ),
        "{calls}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_session_of_the_user_is_not_found_in_a_headless_machine() {
    // Without a compositor the helper says so instead of guessing.
    let dir = scratch("headless");
    let env = GuiEnv::from_pairs([("XDG_RUNTIME_DIR", "/run/user/1000")]);
    assert!(!env.is_graphical());
    let _ = fs::remove_dir_all(&dir);
}
