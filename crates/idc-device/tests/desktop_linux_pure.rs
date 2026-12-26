#![cfg(target_os = "linux")]
//! The desktop helper: the pure parts of the Linux/KDE port.
//!
//! The argument shapes, the command lines of the virtual device, the key
//! layout, the coordinates, the D-Bus replies and the guard are checked
//! without a screen and without a session.
//!
//! The file is gated like the session test: the module is a part of the
//! Linux device service. The gate can be dropped when `lib.rs` publishes the
//! module on every system (the module itself answers "not supported"
//! everywhere outside of Linux).

use idc_device::desktop_linux::{
    action_from_args, clip_get_value, extract_uuid, guard_verdict, image_rect, is_window_uuid,
    key_code, key_codes, key_spec_allowed, normalize, parse_match_pairs, parse_window_info,
    py_round, screen_summary, text_allowed, to_uinput_coord, uinput_argv, variant_data,
    window_list_value, window_row, Action, Button, Paused, Screen, HUMAN_PAUSE_S,
};
use serde_json::json;

const SCREEN: Screen = Screen {
    original_width: 1920,
    original_height: 1080,
    width: 1280,
    height: 720,
};

#[test]
fn the_key_layout_is_the_one_of_the_python_helper() {
    assert_eq!(key_code("q"), Some(16));
    assert_eq!(key_code("p"), Some(25));
    assert_eq!(key_code("a"), Some(30));
    assert_eq!(key_code("l"), Some(38));
    assert_eq!(key_code("z"), Some(44));
    assert_eq!(key_code("m"), Some(50));
    assert_eq!(key_code("1"), Some(2));
    assert_eq!(key_code("9"), Some(10));
    assert_eq!(key_code("0"), Some(11));
    assert_eq!(key_code("esc"), Some(1));
    assert_eq!(key_code("enter"), Some(28));
    assert_eq!(key_code("space"), Some(57));
    assert_eq!(key_code("delete"), Some(111));
    assert_eq!(key_code("up"), Some(103));
    assert_eq!(key_code("f1"), Some(59));
    assert_eq!(key_code("f10"), Some(68));
    assert_eq!(key_code("f11"), Some(87));
    assert_eq!(key_code("f12"), Some(88));
    assert_eq!(key_code("ctrl"), Some(29));
    assert_eq!(key_code("shift"), Some(42));
    assert_eq!(key_code("alt"), Some(56));
    assert_eq!(key_code("super"), Some(125));
    assert_eq!(key_code("nope"), None);
    assert_eq!(key_code("f13"), None);
    assert_eq!(key_code(""), None);
}

#[test]
fn the_key_combinations_follow_the_python_rules() {
    assert_eq!(key_codes("ctrl+shift+t").unwrap(), vec![29, 42, 20]);
    assert_eq!(key_codes("enter").unwrap(), vec![28]);
    assert_eq!(key_codes("CTRL+V").unwrap(), vec![29, 47]);
    assert_eq!(
        key_codes("ctrl+shift+alt+super").unwrap(),
        vec![29, 42, 56, 125]
    );
    assert_eq!(
        key_codes("ctrl+shift+alt+super+a").unwrap_err().to_string(),
        "key combination denied"
    );
    assert_eq!(
        key_codes("t+ctrl").unwrap_err().to_string(),
        "key combination denied"
    );
    assert_eq!(
        key_codes("ctrl+nope").unwrap_err().to_string(),
        "key combination denied"
    );
    assert_eq!(
        key_codes("").unwrap_err().to_string(),
        "key combination denied"
    );
}

#[test]
fn the_key_specifications_of_the_protocol_are_checked() {
    for spec in [
        "a",
        "7",
        "esc",
        "enter",
        "backspace",
        "tab",
        "space",
        "delete",
        "up",
        "down",
        "left",
        "right",
        "home",
        "end",
        "pageup",
        "pagedown",
        "insert",
        "print",
        "f1",
        "f10",
        "f12",
        "ctrl",
        "shift",
        "alt",
        "super",
        "ctrl+alt+t",
        "ctrl+shift+alt+super",
    ] {
        assert!(key_spec_allowed(spec), "{spec} must be allowed");
    }
    for spec in [
        "",
        "A",
        "Z",
        "ctrl+alt+delete; rm",
        "ctrl+alt+t extra",
        "f13",
        "ctrl+shift+alt+super+a",
        "ctrl+shift+alt+super+super+a",
        "ctrl+nope",
    ] {
        assert!(!key_spec_allowed(spec), "{spec} must be denied");
    }
}

#[test]
fn the_text_is_checked_before_it_is_typed() {
    assert!(text_allowed("hello", 100));
    assert!(text_allowed("Привет, мир", 100));
    assert!(!text_allowed("", 100));
    assert!(!text_allowed("x".repeat(101).as_str(), 100));
    assert!(!text_allowed("a\u{0}b", 100));
    assert!(!text_allowed("a\u{200b}b", 100));
    assert!(text_allowed("a\nb", 100));
}

#[test]
fn the_coordinates_of_the_screenshot_map_to_the_device() {
    // The values of the Python test: a click in the middle of a 1280x720 image.
    assert_eq!(to_uinput_coord(640, 1280), 16396);
    assert_eq!(to_uinput_coord(360, 720), 16406);
    assert_eq!(to_uinput_coord(0, 1280), 0);
    assert_eq!(to_uinput_coord(1279, 1280), 32767);
    assert_eq!(to_uinput_coord(1279, 720), 32767);
    // A coordinate outside of the image is clamped, not wrapped.
    assert_eq!(to_uinput_coord(-10, 1280), 0);
    assert_eq!(to_uinput_coord(5000, 1280), 32767);
    assert_eq!(normalize(0).unwrap(), 0);
    assert_eq!(normalize(32767).unwrap(), 32767);
    assert_eq!(
        normalize(-1).unwrap_err().to_string(),
        "coordinate out of range"
    );
    assert_eq!(
        normalize(32768).unwrap_err().to_string(),
        "coordinate out of range"
    );
}

#[test]
fn the_python_rounding_is_half_to_even() {
    assert_eq!(py_round(0.5), 0);
    assert_eq!(py_round(1.5), 2);
    assert_eq!(py_round(2.5), 2);
    assert_eq!(py_round(-0.5), 0);
    assert_eq!(py_round(-1.5), -2);
    assert_eq!(py_round(2.675), 3);
}

#[test]
fn the_command_lines_of_the_device_are_the_python_ones() {
    let click = Action::Click {
        x: 16396,
        y: 16406,
        button: Button::Left,
    };
    assert_eq!(
        uinput_argv(&click).unwrap(),
        vec!["click", "16396", "16406"]
    );
    let right = Action::Click {
        x: 0,
        y: 0,
        button: Button::Right,
    };
    assert_eq!(
        uinput_argv(&right).unwrap(),
        vec!["click", "0", "0", "right"]
    );
    let scroll = Action::Scroll {
        x: 32767,
        y: 32767,
        amount: -3,
    };
    assert_eq!(
        uinput_argv(&scroll).unwrap(),
        vec!["scroll", "32767", "32767", "-3"]
    );
    let drag = Action::Drag {
        x: 0,
        y: 0,
        x2: 32767,
        y2: 32767,
    };
    assert_eq!(
        uinput_argv(&drag).unwrap(),
        vec!["drag", "0", "0", "32767", "32767"]
    );
    let keys = Action::Keys {
        spec: "ctrl+alt+t".to_string(),
    };
    assert_eq!(uinput_argv(&keys).unwrap(), vec!["keys", "ctrl+alt+t"]);
    let move_ = Action::Move { x: 5, y: 6 };
    assert_eq!(uinput_argv(&move_).unwrap(), vec!["move", "5", "6"]);
    let double = Action::Double { x: 1, y: 2 };
    assert_eq!(uinput_argv(&double).unwrap(), vec!["double", "1", "2"]);
}

#[test]
fn the_arguments_become_the_actions_of_the_python_helper() {
    let click = action_from_args(
        &json!({"action": "click", "x": 640, "y": 360}),
        Some(SCREEN),
    )
    .unwrap();
    assert_eq!(
        uinput_argv(&click).unwrap(),
        vec!["click", "16396", "16406"]
    );

    let right = action_from_args(
        &json!({"action": "right_click", "x": 0, "y": 0}),
        Some(SCREEN),
    )
    .unwrap();
    assert_eq!(
        uinput_argv(&right).unwrap(),
        vec!["click", "0", "0", "right"]
    );

    let scroll = action_from_args(
        &json!({"action": "scroll", "x": 1279, "y": 719, "amount": -3}),
        Some(SCREEN),
    )
    .unwrap();
    assert_eq!(
        uinput_argv(&scroll).unwrap(),
        vec!["scroll", "32767", "32767", "-3"]
    );

    let drag = action_from_args(
        &json!({"action": "drag", "x": 0, "y": 0, "x2": 1279, "y2": 719}),
        Some(SCREEN),
    )
    .unwrap();
    assert_eq!(
        uinput_argv(&drag).unwrap(),
        vec!["drag", "0", "0", "32767", "32767"]
    );

    let keys = action_from_args(&json!({"action": "keys", "keys": "ctrl+alt+t"}), None).unwrap();
    assert_eq!(uinput_argv(&keys).unwrap(), vec!["keys", "ctrl+alt+t"]);

    let text = action_from_args(&json!({"action": "text", "text": "Привет, мир"}), None).unwrap();
    assert_eq!(
        text,
        Action::Text {
            text: "Привет, мир".to_string()
        }
    );
}

#[test]
fn the_arguments_without_a_screenshot_are_denied() {
    let error = action_from_args(&json!({"action": "click", "x": 10, "y": 10}), None)
        .unwrap_err()
        .to_string();
    assert_eq!(
        error,
        "IDC_NEED_SCREENSHOT: take idc_screen_screenshot first (coordinates are image pixels)"
    );
    for bad in [
        json!({"action": "click", "x": 9000, "y": 10}),
        json!({"action": "scroll", "x": 10, "y": 10, "amount": 0}),
        json!({"action": "scroll", "x": 10, "y": 10, "amount": 40}),
        json!({"action": "keys", "keys": "ctrl+alt+delete; rm"}),
        json!({"action": "keys", "keys": "ctrl+alt+t extra"}),
        json!({"action": "text", "text": ""}),
        json!({"action": "text", "text": "x".repeat(1001)}),
        json!({"action": "nope", "x": 1, "y": 1}),
        json!({"x": 1, "y": 1}),
    ] {
        assert!(
            action_from_args(&bad, Some(SCREEN)).is_err(),
            "{bad} must be denied"
        );
    }
}

#[test]
fn the_guard_pauses_on_a_locked_screen_and_while_the_owner_works() {
    assert_eq!(guard_verdict(true, None), Some(Paused::Locked));
    assert_eq!(guard_verdict(false, None), None);
    let now = std::time::Duration::from_secs(1);
    assert_eq!(guard_verdict(false, Some(now)), Some(Paused::OwnerActive));
    let old = std::time::Duration::from_secs(HUMAN_PAUSE_S + 1);
    assert_eq!(guard_verdict(false, Some(old)), None);
    // A locked screen wins over the owner.
    assert_eq!(guard_verdict(true, Some(old)), Some(Paused::Locked));
}

#[test]
fn the_window_uuids_are_checked() {
    let id = "{04334360-c28a-4460-97a1-4558dc3c8569}";
    assert!(is_window_uuid(id));
    assert_eq!(extract_uuid(id), Some(id.to_string()));
    assert_eq!(
        extract_uuid("window {04334360-c28a-4460-97a1-4558dc3c8569} of Kate"),
        Some(id.to_string())
    );
    for bad in [
        "",
        "x; rm -rf /",
        "{04334360-c28a-4460-97a1-4558dc3c8569",
        "{04334360-c28a-4460-97a1-4558dc3c8569x}",
        "{04334360-c28a-4460-97a1-4558dc3c856}",
        "{04334360-C28A-4460-97a1-4558dc3c8569}",
        "{04334360-c28a-4460-97a1-4558dc3c8569-extra}",
    ] {
        assert!(!is_window_uuid(bad), "{bad} must be denied");
        assert_eq!(extract_uuid(bad), None);
    }
}

#[test]
fn the_window_list_is_built_from_the_kwin_replies() {
    let matches = json!([
        ["{04334360-c28a-4460-97a1-4558dc3c8569}", "Kate"],
        ["{04334360-c28a-4460-97a1-4558dc3c8570}", "Konsole"]
    ]);
    let pairs = parse_match_pairs(&matches);
    assert_eq!(pairs.len(), 2);
    assert_eq!(pairs[0].1, "Kate");

    let info = parse_window_info(&json!({
        "pid": {"type": "i", "data": 42},
        "caption": {"type": "s", "data": "Kate"},
        "resourceClass": {"type": "s", "data": "kate"},
        "type": {"type": "i", "data": 0},
        "x": {"type": "i", "data": 246},
        "y": {"type": "i", "data": 74},
        "width": {"type": "i", "data": 929},
        "height": {"type": "i", "data": 601},
        "minimized": {"type": "b", "data": false},
        "fullscreen": {"type": "b", "data": false}
    }));
    assert_eq!(info.pid, Some(42));
    assert_eq!(info.caption.as_deref(), Some("Kate"));
    assert_eq!(info.window_type, Some(0));

    let row = window_row(&pairs[0], &info).unwrap();
    assert_eq!(row.id, "{04334360-c28a-4460-97a1-4558dc3c8569}");
    assert_eq!(row.title, "Kate");
    assert_eq!(row.app, "kate");
    assert_eq!((row.x, row.y, row.width, row.height), (246, 74, 929, 601));
    assert!(!row.minimized);
    assert!(!row.fullscreen);

    // A dialog or any other type is not listed.
    let mut dialog = info.clone();
    dialog.window_type = Some(5);
    assert!(window_row(&pairs[0], &dialog).is_none());

    // The value of a D-Bus variant is its data.
    assert_eq!(
        variant_data(&json!({"type": "s", "data": "Kate"})),
        json!("Kate")
    );
    assert_eq!(
        variant_data(&json!({"type": "b", "data": false})),
        json!(false)
    );

    let value = window_list_value(json!({"outputs": 1}), &[row]);
    assert_eq!(value["windows"][0]["title"], json!("Kate"));
    assert_eq!(
        value["windows"][0]["id"],
        json!("{04334360-c28a-4460-97a1-4558dc3c8569}")
    );
}

#[test]
fn the_screen_summary_follows_kscreen_doctor() {
    let value = screen_summary(
        r#"{"outputs":[{"enabled":true,"scale":1.5,"currentModeId":"1",
            "modes":[{"id":"1","size":{"width":1920,"height":1080}}]},
            {"enabled":false,"scale":1,"currentModeId":"2",
            "modes":[{"id":"2","size":{"width":800,"height":600}}]}]}"#,
    );
    assert_eq!(value["outputs"], json!(1));
    assert_eq!(value["physical_width"], json!(1920));
    assert_eq!(value["physical_height"], json!(1080));
    assert_eq!(value["scale"], json!(1.5));
    assert_eq!(value["logical_width"], json!(1280));
    assert_eq!(value["logical_height"], json!(720));

    // A broken or empty reply gives null, like the Python helper.
    assert_eq!(screen_summary("not json")["outputs"], json!(null));
    assert_eq!(screen_summary(r#"{"outputs":[]}"#)["outputs"], json!(null));
    assert_eq!(
        screen_summary(r#"{"outputs":[{"enabled":false}]}"#)["outputs"],
        json!(null)
    );
}

#[test]
fn the_windows_are_mapped_to_the_pixels_of_the_screenshot() {
    // The values of the Python test: a window of a 1422x800 logical screen
    // on a 1280x720 screenshot.
    assert_eq!(
        image_rect([246, 74, 929, 601], 1422, 800, 1280, 720),
        [221, 67, 836, 541]
    );
}

#[test]
fn the_clipboard_is_cut_at_the_limit() {
    let value = clip_get_value("hi");
    assert_eq!(value, json!({"text": "hi", "truncated": false}));
    let long = "x".repeat(20000);
    let value = clip_get_value(&long);
    assert_eq!(value["text"].as_str().unwrap().chars().count(), 16384);
    assert_eq!(value["truncated"], json!(true));
}
