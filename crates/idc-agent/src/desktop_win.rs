//! Native Windows desktop: screen capture and input without PowerShell.
//!
//! The PowerShell capture and the `Add-Type user32` input path were blocked by Windows
//! Defender (AMSI: "This script contains malicious content"). The capture and the input
//! therefore live in the agent itself: GDI for the capture
//! (GetDC(NULL)/CreateCompatibleDC/BitBlt/GetDIBits) and SendInput for the input.
//!
//! The module has two layers:
//! - platform-independent logic (the IDCRGB1 format, the scaling, the key parsing, the
//!   state file) is compiled and tested on every OS;
//! - the Windows API calls live in `#[cfg(windows)]`.
//!
//! The raw format of the capture is IDCRGB1: a header line with the sizes and the
//! origin of the virtual screen, then the RGB rows from top to bottom.

use std::path::{Path, PathBuf};

/// Magic of the raw screenshot format.
pub const IDCRGB1_MAGIC: &[u8] = b"IDCRGB1";
/// Human input newer than this (ms) pauses the AI.
pub const PAUSE_LIMIT_MS: u32 = 10000;
/// Exit code of the agent when the owner is using the computer.
pub const PAUSE_EXIT_CODE: i32 = 3;
/// The refusal line (stderr) of the agent when the owner is using the computer.
pub const PAUSE_MESSAGE: &str = "IDC_PAUSED: owner is using the computer";
/// Default width of the screenshot.
pub const DEFAULT_MAX_WIDTH: u32 = 1280;
/// Maximum length of the text typed by the agent.
pub const MAX_TEXT: usize = 1000;
/// Name of the state file with the time of the last input of the agent itself.
pub const LAST_INPUT_FILE: &str = "desktop-input.json";
/// Exit code of the agent when the command failed.
pub const FAIL_EXIT_CODE: i32 = 2;
/// Exit code of the agent when Windows dropped the synthetic input.
pub const DROPPED_EXIT_CODE: i32 = 4;
/// The refusal line (stderr) of the agent when Windows dropped the synthetic input.
pub const DROPPED_MESSAGE: &str = "IDC_INPUT_DROPPED: Windows dropped the synthetic input";
/// Exit code of the agent when the keyboard would go to another window.
pub const FOCUS_EXIT_CODE: i32 = 4;
/// The prefix of the refusal when the keyboard would go to another window.
pub const FOCUS_MESSAGE: &str = "IDC_FOCUS_FAILED";
/// The number of the UTF-16 units in one SendInput batch of the text.
/// The queue of the input of Windows has one place per key: a burst of the characters
/// replaces them with the last one, and the window sees a repeated character instead of
/// the text. The characters are therefore sent one after another.
pub const TEXT_BATCH_UNITS: usize = 12;
/// The pause between the characters of the text (ms).
pub const TEXT_CHAR_PAUSE_MS: u64 = 20;
/// The pause between the batches of the text (ms).
pub const TEXT_BATCH_PAUSE_MS: u64 = 30;
/// The pause after the line break of the text (ms).
/// The window needs a moment to lay out the new line: the next burst of the events finds
/// the queue of the keyboard busy, and the events of one key are replaced by the last one.
pub const TEXT_BREAK_PAUSE_MS: u64 = 250;
/// The pause after a key combination (ms): the release of the modifier must be processed.
pub const KEY_PAUSE_MS: u64 = 50;

/// Metadata of a screenshot: the size of the image, the size and the origin of the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShotMeta {
    /// Width of the written image.
    pub width: u32,
    /// Height of the written image.
    pub height: u32,
    /// Width of the captured virtual screen.
    pub src_width: u32,
    /// Height of the captured virtual screen.
    pub src_height: u32,
    /// X of the virtual screen in the coordinates of the desktop.
    pub origin_x: i32,
    /// Y of the virtual screen in the coordinates of the desktop.
    pub origin_y: i32,
}

/// Failure of a desktop command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopError {
    /// The owner is using the computer: the agent refuses to act.
    Paused,
    WindowNotFound,
    /// A codec or file error must not trigger a retry at a smaller width.
    Conversion(String),
    /// The command failed.
    Failed(String),
    /// Windows accepted the events but did not apply them. The payload is the JSON line
    /// with the diagnostics: the reason must reach the AI, not the silent "ok".
    Dropped(String),
    /// The keyboard would go to another window: the text is not sent at all.
    /// The payload is the JSON line with the diagnostics.
    Focus(String),
}

impl DesktopError {
    /// The line for stderr.
    pub fn message(&self) -> String {
        match self {
            DesktopError::WindowNotFound => "window not found".into(),
            DesktopError::Paused => PAUSE_MESSAGE.to_string(),
            DesktopError::Conversion(message) | DesktopError::Failed(message) => {
                if message.starts_with("IDC_") {
                    message.clone()
                } else {
                    format!("IDC_DESKTOP_FAILED {message}")
                }
            }
            DesktopError::Dropped(_) => DROPPED_MESSAGE.to_string(),
            DesktopError::Focus(message) => {
                if message.starts_with("IDC_") {
                    message.clone()
                } else {
                    format!("{FOCUS_MESSAGE}: {message}")
                }
            }
        }
    }

    /// The exit code of the agent.
    pub fn code(&self) -> i32 {
        match self {
            DesktopError::WindowNotFound | DesktopError::Conversion(_) => 1,
            DesktopError::Paused => PAUSE_EXIT_CODE,
            DesktopError::Failed(_) => FAIL_EXIT_CODE,
            DesktopError::Dropped(_) => DROPPED_EXIT_CODE,
            DesktopError::Focus(_) => FOCUS_EXIT_CODE,
        }
    }

    /// The JSON line with the diagnostics (stdout) of a dropped input.
    pub fn diag_json(&self) -> Option<&str> {
        match self {
            DesktopError::Dropped(payload) | DesktopError::Focus(payload) => Some(payload.as_str()),
            _ => None,
        }
    }
}

/// The text of the refusal on a system without the Windows desktop.
pub fn unsupported_message() -> String {
    format!(
        "IDC_DESKTOP_UNSUPPORTED: the desktop subcommand works on Windows only (this build: {})",
        std::env::consts::OS
    )
}

/// Pack the pixels and the metadata into the IDCRGB1 format.
pub fn encode_idcrgb1(meta: &ShotMeta, rgb: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rgb.len() + 64);
    out.extend_from_slice(IDCRGB1_MAGIC);
    out.push(b'\n');
    out.extend_from_slice(
        format!(
            "{} {} {} {} {} {}\n",
            meta.width, meta.height, meta.src_width, meta.src_height, meta.origin_x, meta.origin_y
        )
        .as_bytes(),
    );
    out.extend_from_slice(rgb);
    out
}

/// Read the IDCRGB1 format: the metadata and the raw RGB rows.
pub fn parse_idcrgb1(data: &[u8]) -> Result<(ShotMeta, Vec<u8>), String> {
    let head_end = data
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or_else(|| "IDCRGB1: no header".to_string())?;
    if &data[..head_end] != IDCRGB1_MAGIC {
        return Err("IDCRGB1: bad magic".to_string());
    }
    let rest = &data[head_end + 1..];
    let line_end = rest
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or_else(|| "IDCRGB1: no header line".to_string())?;
    let header = std::str::from_utf8(&rest[..line_end]).map_err(|_| "IDCRGB1: bad header")?;
    let numbers: Vec<i64> = header
        .split_whitespace()
        .map(|value| {
            value
                .parse::<i64>()
                .map_err(|_| format!("IDCRGB1: bad number: {value}"))
        })
        .collect::<Result<_, _>>()?;
    if numbers.len() != 6 {
        return Err("IDCRGB1: bad header".to_string());
    }
    let meta = ShotMeta {
        width: numbers[0] as u32,
        height: numbers[1] as u32,
        src_width: numbers[2] as u32,
        src_height: numbers[3] as u32,
        origin_x: numbers[4] as i32,
        origin_y: numbers[5] as i32,
    };
    let pixels = rest[line_end + 1..].to_vec();
    let expected = (meta.width as usize) * (meta.height as usize) * 3;
    if pixels.len() != expected {
        return Err(format!(
            "IDCRGB1: {} bytes of pixels, expected {expected}",
            pixels.len()
        ));
    }
    Ok((meta, pixels))
}

/// Scale the RGB image with the average of the source block of every target pixel.
pub fn scale_rgb(source: &[u8], src_w: u32, src_h: u32, dst_w: u32, dst_h: u32) -> Vec<u8> {
    let mut out = vec![0u8; (dst_w as usize) * (dst_h as usize) * 3];
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
        return out;
    }
    for dy in 0..dst_h {
        let y0 = dy as u64 * src_h as u64 / dst_h as u64;
        let y1 = ((dy as u64 + 1) * src_h as u64)
            .div_ceil(dst_h as u64)
            .min(src_h as u64)
            .max(y0 + 1);
        for dx in 0..dst_w {
            let x0 = dx as u64 * src_w as u64 / dst_w as u64;
            let x1 = ((dx as u64 + 1) * src_w as u64)
                .div_ceil(dst_w as u64)
                .min(src_w as u64)
                .max(x0 + 1);
            let mut sum = [0u64; 3];
            let mut count = 0u64;
            for y in y0..y1 {
                let row = (y as usize) * (src_w as usize) * 3;
                for x in x0..x1 {
                    let index = row + (x as usize) * 3;
                    sum[0] += source[index] as u64;
                    sum[1] += source[index + 1] as u64;
                    sum[2] += source[index + 2] as u64;
                    count += 1;
                }
            }
            let index = (dy as usize) * (dst_w as usize) * 3 + (dx as usize) * 3;
            for channel in 0..3 {
                out[index + channel] = ((sum[channel] + count / 2) / count) as u8;
            }
        }
    }
    out
}

/// A modifier key of a key combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Modifier {
    Ctrl,
    Shift,
    Alt,
    Super,
}

/// A key with its own name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedKey {
    Enter,
    Tab,
    Escape,
    Backspace,
    Delete,
    Insert,
    PrintScreen,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Function(u8),
}

/// The key of a key combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseKey {
    /// A letter, a digit or a space.
    Char(char),
    /// A key with its own name.
    Named(NamedKey),
}

/// A parsed key combination: the modifiers and the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySpec {
    pub modifiers: Vec<Modifier>,
    pub key: BaseKey,
}

/// Parse a key combination: "ctrl+c", "alt+tab", "F5", "Enter", "Escape".
pub fn parse_key(spec: &str) -> Result<KeySpec, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("empty key".to_string());
    }
    let parts: Vec<&str> = spec.split('+').map(|part| part.trim()).collect();
    if parts.iter().any(|part| part.is_empty()) {
        return Err(format!("unsupported key: {spec}"));
    }
    let base = parts[parts.len() - 1].to_ascii_lowercase();
    let mut modifiers = Vec::new();
    for part in &parts[..parts.len() - 1] {
        modifiers.push(match part.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => Modifier::Ctrl,
            "shift" => Modifier::Shift,
            "alt" => Modifier::Alt,
            "super" | "win" | "meta" => Modifier::Super,
            other => return Err(format!("unsupported modifier: {other}")),
        });
    }
    let key = if let Some(named) = named_key(&base) {
        BaseKey::Named(named)
    } else {
        let mut chars = base.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) if c.is_ascii_alphanumeric() || c == ' ' => BaseKey::Char(c),
            _ => return Err(format!("unsupported key: {spec}")),
        }
    };
    Ok(KeySpec { modifiers, key })
}

/// The name of a key without a virtual key code.
fn named_key(name: &str) -> Option<NamedKey> {
    Some(match name {
        "enter" | "return" => NamedKey::Enter,
        "tab" => NamedKey::Tab,
        "esc" | "escape" => NamedKey::Escape,
        "backspace" => NamedKey::Backspace,
        "delete" | "del" => NamedKey::Delete,
        "insert" | "ins" => NamedKey::Insert,
        "print" | "printscreen" | "prtsc" => NamedKey::PrintScreen,
        "up" => NamedKey::Up,
        "down" => NamedKey::Down,
        "left" => NamedKey::Left,
        "right" => NamedKey::Right,
        "home" => NamedKey::Home,
        "end" => NamedKey::End,
        "pageup" => NamedKey::PageUp,
        "pagedown" => NamedKey::PageDown,
        _ => {
            let digits = name.strip_prefix('f')?;
            let number: u8 = digits.parse().ok()?;
            if (1..=12).contains(&number) {
                NamedKey::Function(number)
            } else {
                return None;
            }
        }
    })
}

/// The action of an input command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputAction {
    Move,
    Click,
    DoubleClick,
    RightClick,
    Scroll,
    Drag,
    Text,
    Key,
}

impl InputAction {
    /// The name of the action in the CLI.
    pub fn parse(name: &str) -> Result<Self, String> {
        Ok(match name.trim().to_ascii_lowercase().as_str() {
            "move" => InputAction::Move,
            "click" | "left_click" => InputAction::Click,
            "double_click" | "double" => InputAction::DoubleClick,
            "right_click" | "right" => InputAction::RightClick,
            "scroll" | "wheel" => InputAction::Scroll,
            "drag" => InputAction::Drag,
            "text" | "type" => InputAction::Text,
            "key" | "keys" => InputAction::Key,
            other => return Err(format!("unknown action: {other}")),
        })
    }
}

/// The arguments of an input command (from the CLI).
#[derive(Debug, Clone, Default)]
pub struct InputArgs {
    pub action: String,
    pub x: Option<i32>,
    pub y: Option<i32>,
    pub x2: Option<i32>,
    pub y2: Option<i32>,
    pub amount: Option<i32>,
    pub text: Option<String>,
    pub text_file: Option<PathBuf>,
    pub key: Option<String>,
}

/// A checked input command.
#[derive(Debug, Clone)]
pub struct InputPlan {
    pub action: InputAction,
    pub x: i32,
    pub y: i32,
    pub x2: i32,
    pub y2: i32,
    pub amount: i32,
    pub text: String,
    pub key: Option<KeySpec>,
}

/// Check the arguments of an input command.
pub fn plan_input(args: &InputArgs) -> Result<InputPlan, String> {
    let action = InputAction::parse(&args.action)?;
    let mut plan = InputPlan {
        action,
        x: 0,
        y: 0,
        x2: 0,
        y2: 0,
        amount: 0,
        text: String::new(),
        key: None,
    };
    match action {
        InputAction::Move
        | InputAction::Click
        | InputAction::DoubleClick
        | InputAction::RightClick => {
            plan.x = args.x.ok_or("--x is required")?;
            plan.y = args.y.ok_or("--y is required")?;
        }
        InputAction::Scroll => {
            plan.x = args.x.ok_or("--x is required")?;
            plan.y = args.y.ok_or("--y is required")?;
            plan.amount = args.amount.ok_or("--amount is required")?;
            if !(-20..=20).contains(&plan.amount) {
                return Err("--amount must be between -20 and 20".to_string());
            }
        }
        InputAction::Drag => {
            plan.x = args.x.ok_or("--x is required")?;
            plan.y = args.y.ok_or("--y is required")?;
            plan.x2 = args.x2.ok_or("--x2 is required")?;
            plan.y2 = args.y2.ok_or("--y2 is required")?;
        }
        InputAction::Text => {
            plan.text = match (&args.text, &args.text_file) {
                (Some(_), Some(_)) => return Err("use --text or --text-file, not both".to_string()),
                (Some(text), None) => text.clone(),
                (None, Some(path)) => std::fs::read_to_string(path)
                    .map_err(|error| format!("cannot read {}: {error}", path.display()))?,
                (None, None) => return Err("--text or --text-file is required".to_string()),
            };
            if plan.text.chars().count() > MAX_TEXT {
                return Err("text too long".to_string());
            }
        }
        InputAction::Key => {
            let spec = args.key.as_deref().ok_or("--key is required")?;
            plan.key = Some(parse_key(spec)?);
        }
    }
    Ok(plan)
}

/// The state directory of the agent (the same rule as in the CLI).
/// On Windows without IDC_STATE_DIR it is %LOCALAPPDATA%\KassentraIDC\state.
pub fn state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("IDC_STATE_DIR") {
        return PathBuf::from(dir);
    }
    if let Some(dir) = std::env::var_os("IDC_DATA_DIR") {
        return PathBuf::from(dir).join("state");
    }
    #[cfg(windows)]
    {
        dirs::data_local_dir()
            .map(|dir| dir.join("KassentraIDC").join("state"))
            .unwrap_or_else(|| std::env::temp_dir().join("KassentraIDC").join("state"))
    }
    #[cfg(not(windows))]
    {
        dirs::data_dir()
            .map(|dir| dir.join("idc").join("state"))
            .unwrap_or_else(|| std::env::temp_dir().join("idc").join("state"))
    }
}

/// The tick of the last input of the agent itself and the value of GetLastInputInfo.
pub type LastInput = (u32, u32);

/// Is the owner at the keyboard? The input of the agent itself does not count.
///
/// The owner counts only if the last input of the system is NEWER than the last input of the
/// agent (from the state file) and newer than now - PAUSE_LIMIT_MS. Without the state file
/// every human input of the last 10 s pauses the agent.
pub fn owner_is_present_now(now: u32, last_input: u32, own: Option<LastInput>) -> bool {
    let future = |tick| now.wrapping_sub(tick) >= 0x8000_0000;
    if future(last_input) || own.is_some_and(|(tick, input)| future(tick) || future(input)) {
        return true;
    }
    if now.wrapping_sub(last_input) >= PAUSE_LIMIT_MS {
        return false;
    }
    match own {
        Some((_tick, own_input)) => {
            // The tick counter wraps every 49 days: a difference below half of the range
            // means "newer", a difference above it means "older".
            last_input != own_input && last_input.wrapping_sub(own_input) < 0x8000_0000
        }
        None => true,
    }
}

/// Windows did not apply the synthetic input: the last input of the system did not change and
/// the cursor did not move. The mouse actions move the cursor, the text and the keys do not.
pub fn input_was_dropped(
    last_input_before: u32,
    last_input_after: u32,
    cursor_before: Option<(i32, i32)>,
    cursor_after: Option<(i32, i32)>,
    mouse: bool,
) -> bool {
    if last_input_after != last_input_before {
        // The system saw the input: it was applied.
        return false;
    }
    if !mouse {
        // The text and the keys do not move the cursor: the tick of the system is the proof.
        return true;
    }
    // The mouse action: the cursor must have moved.
    match (cursor_before, cursor_after) {
        (Some(before), Some(after)) => before == after,
        _ => true,
    }
}

/// The absolute position of a point of the virtual screen (0..65535).
/// The formula of the absolute mouse events: (x - origin) * 65535 / (size - 1).
pub fn normalize_absolute(
    x: i32,
    y: i32,
    origin_x: i32,
    origin_y: i32,
    width: i32,
    height: i32,
) -> (i32, i32) {
    let span_x = (width - 1).max(1) as i64;
    let span_y = (height - 1).max(1) as i64;
    let normalized_x = ((x - origin_x) as i64 * 65535 / span_x).clamp(0, 65535) as i32;
    let normalized_y = ((y - origin_y) as i64 * 65535 / span_y).clamp(0, 65535) as i32;
    (normalized_x, normalized_y)
}

/// The diagnostics of one input command: the "diag" field of the JSON.
/// They answer the question "where did the synthetic input go": the process and the window
/// in front, the integrity levels, the window station and the desktops, the tick of the
/// system and the position of the cursor before and after SendInput.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InputDiag {
    /// The pid of the agent.
    pub self_pid: u32,
    /// The full path of the agent.
    pub self_process: String,
    /// The integrity level of the agent.
    pub self_integrity: String,
    /// The session of the agent (0 is the session of the services).
    pub self_session: u32,
    /// The session of the console (the session of the owner).
    pub console_session: u32,
    /// The window station of the agent (WinSta0 is the interactive one).
    pub window_station: String,
    /// The name of the input desktop (OpenInputDesktop).
    pub input_desktop: String,
    /// The name of the desktop of the thread (GetThreadDesktop).
    pub thread_desktop: String,
    /// Was the input desktop opened at all?
    pub input_desktop_opened: bool,
    /// Was the thread attached to the input desktop (SetThreadDesktop)?
    pub desktop_attached: bool,
    /// The reason of a failure with the desktop of the thread.
    pub desktop_error: String,
    /// The pid of the process of the window in front.
    pub foreground_pid: u32,
    /// The full path of the process of the window in front.
    pub foreground_process: String,
    /// The title of the window in front.
    pub foreground_window: String,
    /// The integrity level of the process of the window in front.
    pub foreground_integrity: String,
    /// GetLastInputInfo before SendInput.
    pub last_input_before: u32,
    /// GetLastInputInfo after SendInput.
    pub last_input_after: u32,
    /// The position of the cursor before SendInput.
    pub cursor_before: Option<(i32, i32)>,
    /// The position of the cursor after SendInput.
    pub cursor_after: Option<(i32, i32)>,
    /// The number of the events of SendInput.
    pub events_requested: u32,
    /// The number of the events accepted by SendInput.
    pub events_sent: u32,
    /// Was the agent stopped by the pause of the owner?
    pub owner_paused: bool,
    /// The handle of the window of the last click (the target of the keyboard).
    pub target_hwnd: i64,
    /// The pid of the process of the target.
    pub target_pid: u32,
    /// The title of the target.
    pub target_title: String,
    /// Was the target made active before the input?
    pub focus_activated: bool,
    /// The pid of the process of the window in front after the input.
    pub foreground_after_pid: u32,
    /// The full path of the process of the window in front after the input.
    pub foreground_after_process: String,
    /// The title of the window in front after the input.
    pub foreground_after_window: String,
}

impl InputDiag {
    /// The JSON of the diagnostics (the "diag" field of the output of the input).
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "self": {
                "pid": self.self_pid,
                "process": self.self_process,
                "integrity": self.self_integrity,
                "session": self.self_session,
            },
            "console_session": self.console_session,
            "window_station": self.window_station,
            "desktop": {
                "input_desktop": self.input_desktop,
                "thread_desktop": self.thread_desktop,
                "input_desktop_opened": self.input_desktop_opened,
                "attached": self.desktop_attached,
                "error": self.desktop_error,
            },
            "foreground": {
                "pid": self.foreground_pid,
                "process": self.foreground_process,
                "window": self.foreground_window,
                "integrity": self.foreground_integrity,
            },
            "last_input_before": self.last_input_before,
            "last_input_after": self.last_input_after,
            "cursor_before": point_text(self.cursor_before),
            "cursor_after": point_text(self.cursor_after),
            "events": {
                "requested": self.events_requested,
                "sent": self.events_sent,
            },
            "owner_paused": self.owner_paused,
            "target": {
                "hwnd": self.target_hwnd,
                "pid": self.target_pid,
                "window": self.target_title,
            },
            "focus_activated": self.focus_activated,
            "foreground_after": {
                "pid": self.foreground_after_pid,
                "process": self.foreground_after_process,
                "window": self.foreground_after_window,
            },
        })
    }
}

/// The position of the cursor as a text ("x,y").
pub fn point_text(point: Option<(i32, i32)>) -> String {
    match point {
        Some((x, y)) => format!("{x},{y}"),
        None => String::new(),
    }
}

/// The window of the last click of the agent: the target of the keyboard.
/// The keyboard of Windows goes to the window in front, so the agent must know
/// which window the owner expects to type into.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct FocusTarget {
    /// The handle of the top-level window (the root of the window under the cursor).
    pub hwnd: i64,
    /// The pid of the process of the window.
    pub pid: u32,
    /// The title of the window.
    pub title: String,
    /// The point of the last click (screen pixels).
    pub x: i32,
    /// The point of the last click (screen pixels).
    pub y: i32,
    /// The tick of the last click.
    pub tick: u32,
}

/// The state of the agent: the time of its last input and the window of its last click.
/// The file is the same for the check of the owner and for the target of the keyboard:
/// the input of the agent itself must not look like the input of the owner.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Deserialize, serde::Serialize)]
pub struct AgentState {
    /// The tick of the last input of the agent.
    pub tick: u32,
    /// The value of GetLastInputInfo after the last input of the agent.
    pub last_input: u32,
    /// The window of the last click of the agent.
    pub target: Option<FocusTarget>,
}

/// Read the state of the agent. The old plain format ("tick last_input") is still read:
/// the state of an older agent stays usable.
pub fn read_state(dir: &Path) -> Option<AgentState> {
    load_state(dir).ok().flatten()
}

fn load_state(dir: &Path) -> std::io::Result<Option<AgentState>> {
    let text = match std::fs::read_to_string(dir.join(LAST_INPUT_FILE)) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut parts = text.split_whitespace();
    if let (Some(tick), Some(last_input), None) = (parts.next(), parts.next(), parts.next()) {
        if let (Ok(tick), Ok(last_input)) = (tick.parse(), last_input.parse()) {
            return Ok(Some(AgentState {
                tick,
                last_input,
                target: None,
            }));
        }
    }
    Ok(Some(serde_json::from_str(&text)?))
}

#[cfg(any(windows, test))]
fn owner_at(dir: &Path, now: u32, last_input: u32) -> bool {
    match load_state(dir) {
        Err(_) => true,
        Ok(state) => owner_is_present_now(now, last_input, state.map(|s| (s.tick, s.last_input))),
    }
}

/// Write the state of the agent: the time of its last input and the window of its click.
pub fn write_state(dir: &Path, state: &AgentState) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(LAST_INPUT_FILE);
    let temporary = dir.join(format!("{LAST_INPUT_FILE}.{}.tmp", uuid::Uuid::new_v4()));
    let mut file = std::fs::File::create_new(&temporary)?;
    let result = (|| {
        serde_json::to_writer(&mut file, state)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    result
}

/// Read the time of the last input of the agent itself.
pub fn read_last_input(dir: &Path) -> Option<LastInput> {
    let state = read_state(dir)?;
    Some((state.tick, state.last_input))
}

/// Write the time of the last input of the agent itself. The window of the last click
/// stays: the target of the keyboard does not depend on the time of the input.
pub fn write_last_input(dir: &Path, value: LastInput) -> std::io::Result<()> {
    let mut state = read_state(dir).unwrap_or_default();
    state.tick = value.0;
    state.last_input = value.1;
    write_state(dir, &state)
}

/// The UTF-16 code units of the text. The symbols outside of the basic plane
/// (the emoji) are surrogate pairs: two units, one character.
pub fn text_units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// A part of the text: a line of the characters or the line break between two lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextPart {
    /// The characters of the line.
    Line(String),
    /// The line break between two lines (the Enter key of the keyboard).
    Break,
}

/// Split the text into the lines and the line breaks between them.
///
/// The line break of a text file is the Enter key of the keyboard: a bare LF sent as a
/// character is not a line break for the edit controls of Windows, and the text after it
/// is lost. The CR of a file with CRLF is not a character of the line.
pub fn text_parts(text: &str) -> Vec<TextPart> {
    let mut parts = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        if index > 0 {
            parts.push(TextPart::Break);
        }
        let line = line.strip_suffix('\r').unwrap_or(line);
        parts.push(TextPart::Line(line.to_string()));
    }
    parts
}

/// The characters of the text as the groups of the UTF-16 units. A character outside of
/// the basic plane (an emoji) is a surrogate pair: two units that must not be separated.
pub fn text_groups(text: &str) -> Vec<Vec<u16>> {
    let mut groups = Vec::new();
    for character in text.chars() {
        let mut buffer = [0u16; 2];
        let mut group = Vec::with_capacity(2);
        for unit in character.encode_utf16(&mut buffer) {
            group.push(*unit);
        }
        groups.push(group);
    }
    groups
}

/// The batches of the text for SendInput. A surrogate pair is never split between two
/// batches: half of a pair is not a character, and the text of the owner would break.
pub fn text_batches(text: &str, max_units: usize) -> Vec<Vec<u16>> {
    let mut batches: Vec<Vec<u16>> = Vec::new();
    let mut current: Vec<u16> = Vec::new();
    for character in text.chars() {
        let length = character.len_utf16();
        if !current.is_empty() && current.len() + length > max_units {
            batches.push(std::mem::take(&mut current));
        }
        let mut buffer = [0u16; 2];
        for unit in character.encode_utf16(&mut buffer) {
            current.push(*unit);
        }
    }
    if !current.is_empty() {
        batches.push(current);
    }
    batches
}

/// Is the window in front the target of the keyboard? The root of the window in front
/// is compared with the root of the target: the focus may sit on a child window.
pub fn focus_matches(foreground: Option<i64>, target: i64) -> bool {
    matches!(foreground, Some(hwnd) if hwnd == target)
}
pub fn window_id(hwnd: i64) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(format!("idc-win:{hwnd}"));
    uuid::Uuid::from_slice(&hash[..16])
        .unwrap()
        .braced()
        .to_string()
}

pub fn clipboard_text(units: &[u16]) -> (String, bool) {
    let len = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    let mut end = len.min(MAX_TEXT);
    if end > 0 && (0xd800..=0xdbff).contains(&units[end - 1]) {
        end -= 1;
    }
    (String::from_utf16_lossy(&units[..end]), end < len)
}

pub fn window_json(screen: serde_json::Value, mut rows: Vec<serde_json::Value>) -> String {
    rows.truncate(40);
    loop {
        let line = serde_json::json!({"screen":screen,"windows":rows}).to_string();
        if line.len() <= 1900 || rows.is_empty() {
            return line;
        }
        rows.pop();
    }
}

pub fn phone_size(w: u32, h: u32) -> (u32, u32) {
    if w <= 720 {
        return (w, h);
    }
    (
        720,
        ((u64::from(h) * 720 + u64::from(w) / 2) / u64::from(w)).max(1) as u32,
    )
}

#[cfg(windows)]
pub use win::{clipboard, windows};
#[cfg(windows)]
mod images;
#[cfg(windows)]
pub use images::{jpeg, png};

#[cfg(windows)]
mod win {
    use super::{
        normalize_absolute, write_last_input, write_state, BaseKey, FocusTarget, InputAction,
        InputDiag, InputPlan, KeySpec, Modifier, NamedKey, ShotMeta,
    };
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HWND, LPARAM, POINT};
    use windows_sys::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, GetDIBits,
        ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, SRCCOPY,
    };
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel,
        TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::RemoteDesktop::{
        ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
    };
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW,
        OpenInputDesktop, SetThreadDesktop, DESKTOP_READOBJECTS, DESKTOP_SWITCHDESKTOP, UOI_NAME,
    };
    use windows_sys::Win32::System::SystemInformation::GetTickCount64;
    use windows_sys::Win32::System::Threading::{
        AttachThreadInput, GetCurrentProcessId, GetCurrentThreadId, OpenProcess, OpenProcessToken,
        QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::HiDpi::{
        SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetLastInputInfo, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
        KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, LASTINPUTINFO,
        MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE,
        MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL,
        MOUSEINPUT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetAncestor, GetCursorPos, GetForegroundWindow, GetSystemMetrics,
        GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindow,
        IsWindowVisible, SetForegroundWindow, ShowWindow, WindowFromPoint, GA_ROOT,
        SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_RESTORE,
    };

    /// The time the system may need to apply the activation of a window (ms).
    ///
    /// The activation is applied after the call of SetForegroundWindow: the check right
    /// after the call sees the old window. The time is measured on a real PC (Windows 11):
    /// the window in front changed between 0.25 s and 2 s after the call.
    pub const ACTIVATE_WAIT_MS: u64 = 1500;

    /// The virtual screen: x, y, width, height in physical pixels.
    pub fn virtual_screen() -> (i32, i32, i32, i32) {
        unsafe {
            (
                GetSystemMetrics(SM_XVIRTUALSCREEN),
                GetSystemMetrics(SM_YVIRTUALSCREEN),
                GetSystemMetrics(SM_CXVIRTUALSCREEN),
                GetSystemMetrics(SM_CYVIRTUALSCREEN),
            )
        }
    }

    /// The process works in physical pixels of every monitor.
    pub fn set_dpi_awareness() {
        unsafe {
            let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        }
    }

    /// The text of the last error of Windows.
    fn last_error_text() -> String {
        format!("Windows error {}", unsafe { GetLastError() })
    }

    /// The name of a window station or of a desktop (GetUserObjectInformationW).
    fn user_object_name(handle: windows_sys::Win32::Foundation::HANDLE) -> String {
        unsafe {
            let mut needed = 0u32;
            GetUserObjectInformationW(handle, UOI_NAME, std::ptr::null_mut(), 0, &mut needed);
            if needed == 0 {
                return String::new();
            }
            let mut buffer = vec![0u16; needed as usize / 2 + 1];
            let ok = GetUserObjectInformationW(
                handle,
                UOI_NAME,
                buffer.as_mut_ptr() as *mut c_void,
                (buffer.len() * 2) as u32,
                &mut needed,
            );
            if ok == 0 {
                return String::new();
            }
            let length = (needed as usize / 2).min(buffer.len());
            String::from_utf16_lossy(&buffer[..length])
                .trim_end_matches('\0')
                .to_string()
        }
    }

    /// The full path of a process (QueryFullProcessImageNameW).
    fn process_name(pid: u32) -> String {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return String::new();
            }
            let mut buffer = [0u16; 512];
            let mut size = buffer.len() as u32;
            let ok = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                buffer.as_mut_ptr(),
                &mut size,
            );
            let _ = CloseHandle(handle);
            if ok == 0 {
                return String::new();
            }
            String::from_utf16_lossy(&buffer[..size as usize])
        }
    }

    /// The integrity level of a process ("medium (0x2000)").
    fn integrity_level(pid: u32) -> String {
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return String::new();
            }
            let mut token = std::ptr::null_mut();
            let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token);
            let _ = CloseHandle(process);
            if opened == 0 || token.is_null() {
                return String::new();
            }
            let mut needed = 0u32;
            GetTokenInformation(
                token,
                TokenIntegrityLevel,
                std::ptr::null_mut(),
                0,
                &mut needed,
            );
            if needed == 0 {
                let _ = CloseHandle(token);
                return String::new();
            }
            // The buffer of the token: the alignment of the words is enough for the label.
            let words = needed as usize / std::mem::size_of::<usize>() + 2;
            let mut buffer = vec![0usize; words];
            let ok = GetTokenInformation(
                token,
                TokenIntegrityLevel,
                buffer.as_mut_ptr() as *mut c_void,
                (buffer.len() * std::mem::size_of::<usize>()) as u32,
                &mut needed,
            );
            let _ = CloseHandle(token);
            if ok == 0 {
                return String::new();
            }
            let label = &*(buffer.as_ptr() as *const TOKEN_MANDATORY_LABEL);
            let count = GetSidSubAuthorityCount(label.Label.Sid);
            if count.is_null() || *count == 0 {
                return String::new();
            }
            let authority = GetSidSubAuthority(label.Label.Sid, (*count - 1) as u32);
            if authority.is_null() {
                return String::new();
            }
            let level = *authority;
            let name = match level {
                0x0000 => "untrusted",
                0x1000 => "low",
                0x2000 => "medium",
                0x3000 => "high",
                0x4000 => "system",
                0x5000 => "protected",
                _ => "unknown",
            };
            format!("{name} (0x{level:04x})")
        }
    }

    /// The title of a window.
    fn window_title(hwnd: windows_sys::Win32::Foundation::HWND) -> String {
        unsafe {
            let length = GetWindowTextLengthW(hwnd);
            if length <= 0 {
                return String::new();
            }
            let mut buffer = vec![0u16; length as usize + 1];
            let copied = GetWindowTextW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32);
            if copied <= 0 {
                return String::new();
            }
            String::from_utf16_lossy(&buffer[..copied as usize])
        }
    }

    /// The position of the cursor (GetCursorPos).
    pub fn cursor_position() -> Option<(i32, i32)> {
        unsafe {
            let mut point = POINT { x: 0, y: 0 };
            if GetCursorPos(&mut point) == 0 {
                return None;
            }
            Some((point.x, point.y))
        }
    }

    /// The session of a process (0 is the session of the services).
    fn session_id(pid: u32) -> u32 {
        unsafe {
            let mut session = 0u32;
            if ProcessIdToSessionId(pid, &mut session) == 0 {
                return 0;
            }
            session
        }
    }

    /// The diagnostics before the input: the process, the window in front, the session.
    pub fn collect_diag(diag: &mut InputDiag) {
        unsafe {
            diag.self_pid = GetCurrentProcessId();
            diag.self_process = process_name(diag.self_pid);
            diag.self_integrity = integrity_level(diag.self_pid);
            diag.self_session = session_id(diag.self_pid);
            diag.console_session = WTSGetActiveConsoleSessionId();
            let station = GetProcessWindowStation();
            if !station.is_null() {
                diag.window_station = user_object_name(station);
            }
            let foreground = GetForegroundWindow();
            if !foreground.is_null() {
                let mut pid = 0u32;
                GetWindowThreadProcessId(foreground, &mut pid);
                diag.foreground_pid = pid;
                diag.foreground_process = process_name(pid);
                diag.foreground_window = window_title(foreground);
                diag.foreground_integrity = integrity_level(pid);
            }
        }
    }

    /// The root (top-level) window of a handle.
    fn root_window(hwnd: HWND) -> HWND {
        unsafe {
            let root = GetAncestor(hwnd, GA_ROOT);
            if root.is_null() {
                hwnd
            } else {
                root
            }
        }
    }

    /// The root of the window in front: the keyboard goes to this window.
    pub fn foreground_root() -> Option<i64> {
        unsafe {
            let foreground = GetForegroundWindow();
            if foreground.is_null() {
                return None;
            }
            Some(root_window(foreground) as isize as i64)
        }
    }

    /// The title of the window in front.
    pub fn foreground_title() -> String {
        unsafe {
            let foreground = GetForegroundWindow();
            if foreground.is_null() {
                return String::new();
            }
            window_title(root_window(foreground))
        }
    }

    /// The window in front: the root, the pid of the process and the title.
    pub fn foreground_info() -> (Option<i64>, u32, String) {
        unsafe {
            let foreground = GetForegroundWindow();
            if foreground.is_null() {
                return (None, 0, String::new());
            }
            let root = root_window(foreground);
            let mut pid = 0u32;
            GetWindowThreadProcessId(root, &mut pid);
            (Some(root as isize as i64), pid, window_title(root))
        }
    }

    /// The window with its pid and its title.
    pub fn target_of(hwnd: i64) -> FocusTarget {
        unsafe {
            let handle = hwnd as isize as HWND;
            let mut pid = 0u32;
            GetWindowThreadProcessId(handle, &mut pid);
            FocusTarget {
                hwnd,
                pid,
                title: window_title(handle),
                x: 0,
                y: 0,
                tick: GetTickCount64() as u32,
            }
        }
    }

    /// The top-level window at a point of the screen: the root of the window under the cursor.
    /// This is the window the agent clicked into: the target of the keyboard.
    pub fn window_at(x: i32, y: i32) -> Option<FocusTarget> {
        unsafe {
            let point = POINT { x, y };
            let under = WindowFromPoint(point);
            if under.is_null() {
                return None;
            }
            let root = root_window(under);
            let mut pid = 0u32;
            GetWindowThreadProcessId(root, &mut pid);
            Some(FocusTarget {
                hwnd: root as isize as i64,
                pid,
                title: window_title(root),
                x,
                y,
                tick: GetTickCount64() as u32,
            })
        }
    }

    /// The visible windows of the desktop: the handle and the title.
    fn visible_windows() -> Vec<(i64, String)> {
        unsafe extern "system" fn collect(hwnd: HWND, lparam: LPARAM) -> i32 {
            let list = &mut *(lparam as *mut Vec<(i64, String)>);
            if IsWindowVisible(hwnd) != 0 {
                let title = window_title(hwnd);
                if !title.is_empty() {
                    list.push((hwnd as isize as i64, title));
                }
            }
            1
        }
        let mut list: Vec<(i64, String)> = Vec::new();
        unsafe {
            EnumWindows(
                Some(collect),
                &mut list as *mut Vec<(i64, String)> as LPARAM,
            );
        }
        list
    }

    pub fn windows(id: Option<&str>, pid: Option<u32>) -> Result<String, super::DesktopError> {
        use super::{window_id, window_json, DesktopError};
        use serde_json::json;
        use windows_sys::Win32::{
            Foundation::RECT,
            Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED},
            UI::WindowsAndMessaging::{
                GetWindowLongW, GetWindowRect, IsZoomed, GWL_EXSTYLE, SM_CMONITORS,
                WS_EX_TOOLWINDOW,
            },
        };
        if let Some(s) = id {
            if !uuid::Uuid::parse_str(s)
                .is_ok_and(|v| v.braced().to_string().eq_ignore_ascii_case(s))
            {
                return Err(DesktopError::Failed("invalid window id".into()));
            }
        }
        set_dpi_awareness();
        let mut rows = Vec::new();
        for (handle, title) in visible_windows() {
            let hwnd = handle as HWND;
            let mut rect = RECT::default();
            let mut owner = 0;
            let mut cloaked = 0u32;
            unsafe {
                if title.trim().is_empty()
                    || GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_TOOLWINDOW != 0
                    || GetWindowRect(hwnd, &mut rect) == 0
                {
                    continue;
                }
                DwmGetWindowAttribute(
                    hwnd,
                    DWMWA_CLOAKED as u32,
                    (&mut cloaked as *mut u32).cast(),
                    4,
                );
                if cloaked != 0 || GetWindowThreadProcessId(hwnd, &mut owner) == 0 {
                    continue;
                }
            }
            let key = window_id(handle);
            if let Some(wanted) = id {
                if key.eq_ignore_ascii_case(wanted) {
                    return Ok(handle.to_string());
                }
                continue;
            }
            if let Some(wanted) = pid {
                if owner == wanted {
                    return Ok(key);
                }
                continue;
            }
            let path = process_name(owner);
            let app = std::path::Path::new(&path)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            let (minimized, fullscreen) = unsafe { (IsIconic(hwnd) != 0, IsZoomed(hwnd) != 0) };
            rows.push(json!({"pid":owner,"id":key,"title":title.chars().take(200).collect::<String>(),
                "app":app.chars().take(100).collect::<String>(),"x":rect.left,"y":rect.top,
                "width":rect.right-rect.left,"height":rect.bottom-rect.top,"minimized":minimized,"fullscreen":fullscreen}));
            if rows.len() == 40 {
                break;
            }
        }
        if id.is_some() || pid.is_some() {
            return Err(DesktopError::WindowNotFound);
        }
        let (x, y, w, h) = virtual_screen();
        let outputs = unsafe { GetSystemMetrics(SM_CMONITORS) };
        Ok(window_json(
            json!({"outputs":outputs,"physical_width":w,"physical_height":h,"scale":1,
            "logical_width":w,"logical_height":h,"x":x,"y":y}),
            rows,
        ))
    }

    pub fn clipboard(file: Option<&std::path::Path>) -> Result<String, super::DesktopError> {
        use super::DesktopError::Failed;
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::{
            Foundation::GlobalFree,
            System::{DataExchange::*, Memory::*, Ole::CF_UNICODETEXT},
            UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, HWND_MESSAGE},
        };
        let text = file
            .map(std::fs::read_to_string)
            .transpose()
            .map_err(|e| Failed(e.to_string()))?;
        const FORMAT: u32 = CF_UNICODETEXT as u32;
        // EmptyClipboard needs a real owner before SetClipboardData can succeed.
        unsafe {
            let hwnd = CreateWindowExW(
                0,
                windows_sys::core::w!("STATIC"),
                null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                null_mut(),
                null_mut(),
                null(),
            );
            if hwnd.is_null() {
                return Err(Failed(last_error_text()));
            }
            for _ in 0..10 {
                if OpenClipboard(hwnd) != 0 {
                    let result = (|| {
                        if let Some(text) = text.as_ref() {
                            let units: Vec<u16> = text.encode_utf16().chain([0]).collect();
                            super::guard()?;
                            let mem = GlobalAlloc(GMEM_MOVEABLE, units.len() * 2);
                            if mem.is_null() {
                                return Err(Failed(last_error_text()));
                            }
                            let dst = GlobalLock(mem);
                            if !dst.is_null() {
                                std::ptr::copy_nonoverlapping(
                                    units.as_ptr(),
                                    dst.cast(),
                                    units.len(),
                                );
                                GlobalUnlock(mem);
                                if EmptyClipboard() != 0 && !SetClipboardData(FORMAT, mem).is_null()
                                {
                                    // Ownership has passed to the system.
                                    return Ok(r#"{"ok":true}"#.into());
                                }
                            }
                            let error = last_error_text();
                            GlobalFree(mem);
                            return Err(Failed(error));
                        }
                        let mem = GetClipboardData(FORMAT);
                        let mut value = (String::new(), false);
                        if !mem.is_null() {
                            let len = (GlobalSize(mem) / 2).min(super::MAX_TEXT + 1);
                            let src = GlobalLock(mem);
                            if src.is_null() {
                                return Err(Failed(last_error_text()));
                            }
                            value =
                                super::clipboard_text(std::slice::from_raw_parts(src.cast(), len));
                            GlobalUnlock(mem);
                        }
                        Ok(serde_json::json!({"text":value.0,"truncated":value.1}).to_string())
                    })();
                    CloseClipboard();
                    DestroyWindow(hwnd);
                    return result;
                }
                wait(20);
            }
            DestroyWindow(hwnd);
            Err(Failed("clipboard busy".into()))
        }
    }

    /// Find a window by its title: an exact match first, then a part of the title.
    pub fn find_window_by_title(title: &str) -> Option<i64> {
        let needle = title.trim().to_lowercase();
        if needle.is_empty() {
            return None;
        }
        let windows = visible_windows();
        windows
            .iter()
            .find(|(_, text)| text.to_lowercase() == needle)
            .or_else(|| {
                windows
                    .iter()
                    .find(|(_, text)| text.to_lowercase().contains(&needle))
            })
            .map(|(hwnd, _)| *hwnd)
    }

    /// Make the window active.
    ///
    /// The agent injected the last input (its own click), so Windows lets it put a window
    /// in front. If the lock of another process is in the way, the thread of the window in
    /// front is attached for the time of the call only. Nothing is turned off: the timeout
    /// of the foreground lock is not changed, no right is raised and no service is started.
    pub fn activate(hwnd: i64) -> Result<(), String> {
        unsafe {
            let target = hwnd as isize as HWND;
            if IsWindow(target) == 0 {
                return Err("the window is closed".to_string());
            }
            if IsIconic(target) != 0 {
                ShowWindow(target, SW_RESTORE);
                wait(150);
            }
            // 1. The plain call. The agent has the right when it sent the last input itself.
            //    The system applies the activation after the call: the check right after it
            //    sees the old window and the activation looks like a failure.
            let _ = SetForegroundWindow(target);
            if wait_foreground(hwnd, ACTIVATE_WAIT_MS) {
                return Ok(());
            }
            // 2. The queues of the thread of the window in front are attached for the time of
            //    the call. The wait for the activation is inside the attachment: the detaching
            //    of the queues cancels the activation that the system has not applied yet.
            let foreground = GetForegroundWindow();
            let foreground_thread = if foreground.is_null() {
                0
            } else {
                GetWindowThreadProcessId(foreground, std::ptr::null_mut())
            };
            let own_thread = GetCurrentThreadId();
            let attached = foreground_thread != 0
                && foreground_thread != own_thread
                && AttachThreadInput(own_thread, foreground_thread, 1) != 0;
            let ok_attached = SetForegroundWindow(target) != 0;
            let done = wait_foreground(hwnd, ACTIVATE_WAIT_MS);
            if attached {
                let _ = AttachThreadInput(own_thread, foreground_thread, 0);
            }
            if done {
                return Ok(());
            }
            // 3. The agent sends the input itself: the process that received the last input
            //    event may put a window in front. The ALT key alone means nothing for the
            //    window in front and is released at once. The input of the agent is marked
            //    as its own, so it never looks like the input of the owner.
            let mut diag = InputDiag::default();
            let _ = send(
                &[keyboard(0x12, 0, 0), keyboard(0x12, 0, KEYEVENTF_KEYUP)],
                &mut diag,
            );
            wait(60);
            let ok_input = SetForegroundWindow(target) != 0;
            let done = wait_foreground(hwnd, ACTIVATE_WAIT_MS);
            if let Ok(info) = last_input_info() {
                record_own_input(info.dwTime);
            }
            if done {
                return Ok(());
            }
            Err(format!(
                "the window did not become active (in front: {}, SetForegroundWindow: attached {ok_attached}, own input {ok_input})",
                foreground_title()
            ))
        }
    }

    /// Wait for the window to become the one in front.
    ///
    /// The system applies the activation of a window after the call of SetForegroundWindow:
    /// the check right after the call sees the old window. The wait is a poll of the window
    /// in front, the timeout is the time the system may need.
    pub fn wait_foreground(hwnd: i64, timeout_ms: u64) -> bool {
        let mut waited = 0;
        loop {
            if foreground_root() == Some(hwnd) {
                return true;
            }
            if waited >= timeout_ms {
                return false;
            }
            wait(50);
            waited += 50;
        }
    }

    /// The window in front after the input: the diagnostics must show where the input went.
    pub fn refresh_foreground(diag: &mut InputDiag) {
        let (_, pid, title) = foreground_info();
        diag.foreground_after_pid = pid;
        diag.foreground_after_process = process_name(pid);
        diag.foreground_after_window = title;
    }

    /// Remember the window of the last click: the target of the keyboard.
    pub fn record_target(target: &FocusTarget) {
        let dir = state_dir();
        let mut state = super::read_state(&dir).unwrap_or_default();
        state.target = Some(target.clone());
        let _ = write_state(&dir, &state);
    }

    /// Attach the thread to the input desktop: the events of SendInput go to the desktop of the
    /// thread. A thread of another desktop (a service, a hidden desktop) sends the events into
    /// the void: SendInput reports success and nothing happens.
    pub fn attach_input_desktop(diag: &mut InputDiag) {
        unsafe {
            let input = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS | DESKTOP_SWITCHDESKTOP);
            if input.is_null() {
                diag.desktop_error = format!("OpenInputDesktop failed: {}", last_error_text());
                return;
            }
            diag.input_desktop_opened = true;
            diag.input_desktop = user_object_name(input);
            let current = GetThreadDesktop(GetCurrentThreadId());
            if current.is_null() {
                diag.desktop_error = format!("GetThreadDesktop failed: {}", last_error_text());
            } else {
                diag.thread_desktop = user_object_name(current);
            }
            if !diag.input_desktop.is_empty() && diag.thread_desktop != diag.input_desktop {
                // SetThreadDesktop works only if the thread has no windows and no hooks.
                if SetThreadDesktop(input) != 0 {
                    diag.desktop_attached = true;
                    let now = GetThreadDesktop(GetCurrentThreadId());
                    if !now.is_null() {
                        diag.thread_desktop = user_object_name(now);
                    }
                } else {
                    diag.desktop_error = format!("SetThreadDesktop failed: {}", last_error_text());
                }
            }
            let _ = CloseDesktop(input);
        }
    }

    /// Capture the whole virtual screen and scale it to the width.
    pub fn capture(max_width: u32) -> Result<(Vec<u8>, ShotMeta), String> {
        set_dpi_awareness();
        let (origin_x, origin_y, src_w, src_h) = virtual_screen();
        if src_w <= 0 || src_h <= 0 {
            return Err("no virtual screen".to_string());
        }
        let rgb = unsafe { capture_raw(origin_x, origin_y, src_w, src_h)? };
        let source_width = src_w as u32;
        let source_height = src_h as u32;
        let (width, height) = if max_width > 0 && source_width > max_width {
            let height = ((source_height as u64 * max_width as u64 + source_width as u64 / 2)
                / source_width as u64)
                .max(1);
            (max_width, height as u32)
        } else {
            (source_width, source_height)
        };
        let pixels = if width == source_width && height == source_height {
            rgb
        } else {
            super::scale_rgb(&rgb, source_width, source_height, width, height)
        };
        Ok((
            pixels,
            ShotMeta {
                width,
                height,
                src_width: source_width,
                src_height: source_height,
                origin_x,
                origin_y,
            },
        ))
    }

    /// The capture itself: GDI into a DIB and the conversion of BGRA into RGB.
    unsafe fn capture_raw(
        origin_x: i32,
        origin_y: i32,
        src_w: i32,
        src_h: i32,
    ) -> Result<Vec<u8>, String> {
        let screen = GetDC(std::ptr::null_mut());
        if screen.is_null() {
            return Err("GetDC(NULL) failed".to_string());
        }
        let memory = CreateCompatibleDC(screen);
        if memory.is_null() {
            ReleaseDC(std::ptr::null_mut(), screen);
            return Err("CreateCompatibleDC failed".to_string());
        }
        let mut info = BITMAPINFO::default();
        info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = src_w;
        info.bmiHeader.biHeight = src_h;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB;
        let mut bits: *mut c_void = std::ptr::null_mut();
        let bitmap = CreateDIBSection(
            screen,
            &info,
            DIB_RGB_COLORS,
            &mut bits,
            std::ptr::null_mut(),
            0,
        );
        if bitmap.is_null() {
            DeleteDC(memory);
            ReleaseDC(std::ptr::null_mut(), screen);
            return Err("CreateDIBSection failed".to_string());
        }
        let previous = SelectObject(memory, bitmap);
        let copied = BitBlt(
            memory, 0, 0, src_w, src_h, screen, origin_x, origin_y, SRCCOPY,
        );
        let mut result = Err("BitBlt failed".to_string());
        if copied != 0 {
            let mut read = BITMAPINFO::default();
            read.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            read.bmiHeader.biWidth = src_w;
            read.bmiHeader.biHeight = src_h;
            read.bmiHeader.biPlanes = 1;
            read.bmiHeader.biBitCount = 32;
            read.bmiHeader.biCompression = BI_RGB;
            let mut raw = vec![0u8; (src_w as usize) * (src_h as usize) * 4];
            let lines = GetDIBits(
                memory,
                bitmap,
                0,
                src_h as u32,
                raw.as_mut_ptr() as *mut c_void,
                &mut read,
                DIB_RGB_COLORS,
            );
            if lines == src_h {
                // GDI returns the rows from bottom to top and the bytes as BGRA.
                let mut rgb = vec![0u8; (src_w as usize) * (src_h as usize) * 3];
                for y in 0..src_h as usize {
                    let source = ((src_h as usize - 1 - y) * src_w as usize) * 4;
                    let target = y * src_w as usize * 3;
                    for x in 0..src_w as usize {
                        let from = source + x * 4;
                        let into = target + x * 3;
                        rgb[into] = raw[from + 2];
                        rgb[into + 1] = raw[from + 1];
                        rgb[into + 2] = raw[from];
                    }
                }
                result = Ok(rgb);
            } else {
                result = Err(format!("GetDIBits returned {lines} lines"));
            }
        }
        SelectObject(memory, previous);
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(std::ptr::null_mut(), screen);
        result
    }

    /// The time of the last input of the system.
    pub fn last_input_info() -> Result<LASTINPUTINFO, String> {
        let mut info = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        if unsafe { GetLastInputInfo(&mut info) } == 0 {
            return Err("GetLastInputInfo failed".to_string());
        }
        Ok(info)
    }

    /// Is the owner at the keyboard? The input of the agent itself does not count.
    /// The state file keeps the last input of the agent: the owner counts only if the last
    /// input of the system is newer than it and newer than 10 s.
    pub fn owner_is_present() -> Result<bool, String> {
        let info = last_input_info()?;
        let now = unsafe { GetTickCount64() } as u32;
        Ok(super::owner_at(&super::state_dir(), now, info.dwTime))
    }

    /// Remember the input of the agent itself: it must not look like the owner.
    pub fn record_own_input(last_input: u32) {
        let tick = unsafe { GetTickCount64() } as u32;
        let _ = write_last_input(&state_dir(), (tick, last_input));
    }

    /// The state file of the agent (the state directory of the CLI).
    fn state_dir() -> PathBuf {
        super::state_dir()
    }

    /// The virtual key code and the extended flag of a key.
    fn virtual_key(key: &BaseKey) -> Option<(u16, bool)> {
        Some(match key {
            BaseKey::Char(c) => (
                match c {
                    'a'..='z' => c.to_ascii_uppercase() as u16,
                    '0'..='9' => *c as u16,
                    ' ' => 0x20,
                    _ => return None,
                },
                false,
            ),
            BaseKey::Named(named) => match named {
                NamedKey::Enter => (0x0D, false),
                NamedKey::Tab => (0x09, false),
                NamedKey::Escape => (0x1B, false),
                NamedKey::Backspace => (0x08, false),
                NamedKey::Delete => (0x2E, true),
                NamedKey::Insert => (0x2D, true),
                NamedKey::PrintScreen => (0x2C, false),
                NamedKey::Up => (0x26, true),
                NamedKey::Down => (0x28, true),
                NamedKey::Left => (0x25, true),
                NamedKey::Right => (0x27, true),
                NamedKey::Home => (0x24, true),
                NamedKey::End => (0x23, true),
                NamedKey::PageUp => (0x21, true),
                NamedKey::PageDown => (0x22, true),
                NamedKey::Function(number) => (0x6F + *number as u16, false),
            },
        })
    }

    /// The virtual key code of a modifier.
    fn modifier_key(modifier: &Modifier) -> u16 {
        match modifier {
            Modifier::Ctrl => 0x11,
            Modifier::Shift => 0x10,
            Modifier::Alt => 0x12,
            Modifier::Super => 0x5B,
        }
    }

    /// A mouse event.
    fn mouse(dx: i32, dy: i32, flags: u32, data: u32) -> INPUT {
        INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx,
                    dy,
                    mouseData: data,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    /// A keyboard event.
    fn keyboard(vk: u16, scan: u16, flags: u32) -> INPUT {
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    /// Send the events: a partial send is an error.
    fn send(events: &[INPUT], diag: &mut InputDiag) -> Result<(), String> {
        if events.is_empty() {
            return Ok(());
        }
        let size = std::mem::size_of::<INPUT>() as i32;
        let sent = unsafe { SendInput(events.len() as u32, events.as_ptr(), size) };
        diag.events_requested += events.len() as u32;
        diag.events_sent += sent;
        if sent != events.len() as u32 {
            return Err(format!("SendInput: {sent} of {} events", events.len()));
        }
        Ok(())
    }

    /// The absolute position of a point of the virtual screen (0..65535).
    fn absolute(x: i32, y: i32) -> (i32, i32) {
        let (origin_x, origin_y, width, height) = virtual_screen();
        normalize_absolute(x, y, origin_x, origin_y, width, height)
    }

    /// Wait for the system to apply the input: the tick of the last input and the cursor
    /// after SendInput. The system needs a moment: a slow machine must not look like a failure.
    pub fn wait_for_input(diag: &mut InputDiag) {
        wait(120);
        diag.last_input_after = last_input_info()
            .map(|info| info.dwTime)
            .unwrap_or(diag.last_input_before);
        if diag.last_input_after == diag.last_input_before {
            wait(250);
            diag.last_input_after = last_input_info()
                .map(|info| info.dwTime)
                .unwrap_or(diag.last_input_before);
        }
        diag.cursor_after = cursor_position();
    }

    /// A pause between the events of the agent.
    fn wait(milliseconds: u64) {
        std::thread::sleep(Duration::from_millis(milliseconds));
    }

    /// Move the pointer to a point of the screen.
    fn move_to(x: i32, y: i32) -> INPUT {
        let (normalized_x, normalized_y) = absolute(x, y);
        mouse(
            normalized_x,
            normalized_y,
            MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
            0,
        )
    }

    /// Send the input of the plan.
    pub fn send_plan(plan: &InputPlan, diag: &mut InputDiag) -> Result<(), String> {
        match plan.action {
            InputAction::Move => {
                send(&[move_to(plan.x, plan.y)], diag)?;
            }
            InputAction::Click | InputAction::DoubleClick | InputAction::RightClick => {
                let (down, up) = if plan.action == InputAction::RightClick {
                    (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP)
                } else {
                    (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP)
                };
                send(&[move_to(plan.x, plan.y)], diag)?;
                wait(40);
                let clicks = if plan.action == InputAction::DoubleClick {
                    2
                } else {
                    1
                };
                for _ in 0..clicks {
                    send(&[mouse(0, 0, down, 0)], diag)?;
                    wait(40);
                    send(&[mouse(0, 0, up, 0)], diag)?;
                    wait(40);
                }
            }
            InputAction::Scroll => {
                send(&[move_to(plan.x, plan.y)], diag)?;
                wait(40);
                let delta = plan.amount.wrapping_mul(120) as u32;
                send(&[mouse(0, 0, MOUSEEVENTF_WHEEL, delta)], diag)?;
            }
            InputAction::Drag => {
                send(&[move_to(plan.x, plan.y)], diag)?;
                wait(60);
                send(&[mouse(0, 0, MOUSEEVENTF_LEFTDOWN, 0)], diag)?;
                for step in 1..=12 {
                    let x = plan.x + (plan.x2 - plan.x) * step / 12;
                    let y = plan.y + (plan.y2 - plan.y) * step / 12;
                    send(&[move_to(x, y)], diag)?;
                    wait(15);
                }
                send(&[mouse(0, 0, MOUSEEVENTF_LEFTUP, 0)], diag)?;
            }
            InputAction::Text => {
                let focus = Some(diag.target_hwnd);
                let check = || -> Result<(), String> {
                    if !super::typing_allowed(focus, foreground_root(), owner_is_present()?) {
                        return Err("Typing paused: owner present or focus changed".into());
                    }
                    Ok(())
                };
                // The batches keep the queue of the input of Windows free; the emoji are
                // surrogate pairs and are never split between two batches. The line break
                // of the file is the Enter key, not a character.
                for part in super::text_parts(&plan.text) {
                    match part {
                        super::TextPart::Line(line) => {
                            // One character per call: the window must take every
                            // character before the next one arrives.
                            for group in super::text_groups(&line) {
                                let mut events = Vec::with_capacity(group.len() * 2);
                                for unit in group {
                                    events.push(keyboard(0, unit, KEYEVENTF_UNICODE));
                                    events.push(keyboard(
                                        0,
                                        unit,
                                        KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                                    ));
                                }
                                check()?;
                                send(&events, diag)?;
                                record_own_input(last_input_info()?.dwTime);
                                wait(super::TEXT_CHAR_PAUSE_MS);
                            }
                        }
                        super::TextPart::Break => {
                            check()?;
                            send(
                                &[keyboard(0x0D, 0, 0), keyboard(0x0D, 0, KEYEVENTF_KEYUP)],
                                diag,
                            )?;
                            record_own_input(last_input_info()?.dwTime);
                            wait(super::TEXT_BREAK_PAUSE_MS);
                        }
                    }
                }
            }
            InputAction::Key => {
                let spec = plan
                    .key
                    .as_ref()
                    .ok_or_else(|| "--key is required".to_string())?;
                send_key(spec, diag)?;
            }
        }
        Ok(())
    }

    /// Send a key combination: the modifiers, the key and the release in the reverse order.
    fn send_key(spec: &KeySpec, diag: &mut InputDiag) -> Result<(), String> {
        let (vk, extended) = virtual_key(&spec.key).ok_or_else(|| "unsupported key".to_string())?;
        let flags = if extended { KEYEVENTF_EXTENDEDKEY } else { 0 };
        // The modifier, the key and the release of the modifier: the parts are sent apart,
        // the window must see the modifier before the key and the release before the next
        // command. A burst loses the release and the modifier stays pressed.
        for modifier in &spec.modifiers {
            send(&[keyboard(modifier_key(modifier), 0, 0)], diag)?;
            wait(15);
        }
        send(&[keyboard(vk, 0, flags)], diag)?;
        wait(15);
        send(&[keyboard(vk, 0, flags | KEYEVENTF_KEYUP)], diag)?;
        wait(15);
        for modifier in spec.modifiers.iter().rev() {
            send(
                &[keyboard(modifier_key(modifier), 0, KEYEVENTF_KEYUP)],
                diag,
            )?;
            wait(15);
        }
        wait(super::KEY_PAUSE_MS);
        Ok(())
    }
}

/// Capture the virtual screen and write the IDCRGB1 file. The JSON line for stdout.
pub fn run_shot(out: &Path, max_width: u32) -> Result<String, DesktopError> {
    #[cfg(windows)]
    {
        let (pixels, meta) = win::capture(max_width).map_err(DesktopError::Failed)?;
        let data = encode_idcrgb1(&meta, &pixels);
        std::fs::write(out, &data).map_err(|error| {
            DesktopError::Failed(format!("cannot write {}: {error}", out.display()))
        })?;
        let value = serde_json::json!({
            "width": meta.width,
            "height": meta.height,
            "src_width": meta.src_width,
            "src_height": meta.src_height,
            "origin_x": meta.origin_x,
            "origin_y": meta.origin_y,
        });
        serde_json::to_string(&value).map_err(|error| DesktopError::Failed(error.to_string()))
    }
    #[cfg(not(windows))]
    {
        let _ = (out, max_width);
        Err(DesktopError::Failed(unsupported_message()))
    }
}

/// The JSON line of a refused input: the reason and the diagnostics.
#[cfg_attr(not(windows), allow(dead_code))]
fn diag_payload(diag: &InputDiag, reason: &str) -> String {
    let value = serde_json::json!({
        "ok": false,
        "error": reason,
        "diag": diag.to_json(),
    });
    serde_json::to_string(&value)
        .unwrap_or_else(|_| format!("{{\"ok\":false,\"error\":\"{reason}\"}}"))
}

/// The JSON line of a dropped input: the reason and the diagnostics.
#[cfg_attr(not(windows), allow(dead_code))]
fn dropped_json(diag: &InputDiag) -> String {
    diag_payload(diag, DROPPED_MESSAGE)
}

/// Send one input to the desktop. The JSON line for stdout.
pub fn run_input(args: &InputArgs) -> Result<String, DesktopError> {
    #[cfg(windows)]
    {
        let plan = plan_input(args).map_err(DesktopError::Failed)?;
        let mut diag = InputDiag::default();
        // The events of SendInput go to the desktop of the thread and the coordinates must be
        // physical: the screenshot of the agent is taken with the DPI awareness of the monitor.
        win::attach_input_desktop(&mut diag);
        win::set_dpi_awareness();
        win::collect_diag(&mut diag);
        let state = read_state(&state_dir()).unwrap_or_default();
        if let Some(target) = &state.target {
            diag.target_hwnd = target.hwnd;
            diag.target_pid = target.pid;
            diag.target_title = target.title.clone();
        }
        if win::owner_is_present().map_err(DesktopError::Failed)? {
            diag.owner_paused = true;
            return Err(DesktopError::Paused);
        }
        diag.last_input_before = win::last_input_info()
            .map(|info| info.dwTime)
            .unwrap_or(diag.last_input_before);
        diag.cursor_before = win::cursor_position();
        let keyboard = matches!(plan.action, InputAction::Text | InputAction::Key);
        if keyboard {
            // The keyboard of Windows goes to the window in front. The target is the window
            // of the last click of the agent: without it the text would land in a foreign
            // window (the terminal of the service), so the text is not sent at all.
            let Some(target) = state.target.clone() else {
                return Err(DesktopError::Focus(diag_payload(
                    &diag,
                    &format!(
                        "{FOCUS_MESSAGE}: the agent did not click any window yet (in front: {})",
                        win::foreground_title()
                    ),
                )));
            };
            if let Err(reason) = win::activate(target.hwnd) {
                return Err(DesktopError::Focus(diag_payload(
                    &diag,
                    &format!("{FOCUS_MESSAGE}: {reason}"),
                )));
            }
            if !focus_matches(win::foreground_root(), target.hwnd) {
                return Err(DesktopError::Focus(diag_payload(
                    &diag,
                    &format!(
                        "{FOCUS_MESSAGE}: keyboard would go to {}",
                        win::foreground_title()
                    ),
                )));
            }
            diag.focus_activated = true;
        }
        win::send_plan(&plan, &mut diag).map_err(DesktopError::Failed)?;
        if !keyboard {
            // The window under the click is the target of the keyboard.
            let point = match plan.action {
                InputAction::Drag => (plan.x2, plan.y2),
                _ => (plan.x, plan.y),
            };
            if matches!(
                plan.action,
                InputAction::Click
                    | InputAction::DoubleClick
                    | InputAction::RightClick
                    | InputAction::Drag
            ) {
                if let Some(target) = win::window_at(point.0, point.1) {
                    diag.target_hwnd = target.hwnd;
                    diag.target_pid = target.pid;
                    diag.target_title = target.title.clone();
                    // The agent injected the click, so it may put the window in front itself.
                    if win::activate(target.hwnd).is_ok() {
                        diag.focus_activated = true;
                    }
                    win::record_target(&target);
                }
            }
        }
        win::wait_for_input(&mut diag);
        win::refresh_foreground(&mut diag);
        let mouse = matches!(
            plan.action,
            InputAction::Move
                | InputAction::Click
                | InputAction::DoubleClick
                | InputAction::RightClick
                | InputAction::Scroll
                | InputAction::Drag
        );
        if input_was_dropped(
            diag.last_input_before,
            diag.last_input_after,
            diag.cursor_before,
            diag.cursor_after,
            mouse,
        ) {
            // Windows took the events and did not apply them: the reason must reach the AI.
            return Err(DesktopError::Dropped(dropped_json(&diag)));
        }
        win::record_own_input(diag.last_input_after);
        let value = serde_json::json!({ "ok": true, "diag": diag.to_json() });
        serde_json::to_string(&value).map_err(|error| DesktopError::Failed(error.to_string()))
    }
    #[cfg(not(windows))]
    {
        let _ = args;
        Err(DesktopError::Failed(unsupported_message()))
    }
}

/// The arguments of the activation of a window.
#[derive(Debug, Clone, Default)]
pub struct ActivateArgs {
    /// The handle of the window (from the list of the windows).
    pub hwnd: Option<i64>,
    /// The title of the window: an exact match or a part of the title.
    pub title: Option<String>,
}

/// Make a window active. The check of the owner is the same as before the input: the state
/// file of the input of the agent is the only source of truth, so the input of the agent
/// itself never looks like the input of the owner.
pub fn run_activate(args: &ActivateArgs) -> Result<String, DesktopError> {
    #[cfg(windows)]
    {
        let mut diag = InputDiag::default();
        win::attach_input_desktop(&mut diag);
        win::set_dpi_awareness();
        win::collect_diag(&mut diag);
        if win::owner_is_present().map_err(DesktopError::Failed)? {
            diag.owner_paused = true;
            return Err(DesktopError::Paused);
        }
        let hwnd = match (args.hwnd, args.title.as_deref()) {
            (Some(hwnd), _) => hwnd,
            (None, Some(title)) => win::find_window_by_title(title)
                .ok_or_else(|| DesktopError::Failed(format!("window not found: {title}")))?,
            (None, None) => {
                return Err(DesktopError::Failed(
                    "--hwnd or --title is required".to_string(),
                ))
            }
        };
        if let Err(reason) = win::activate(hwnd) {
            return Err(DesktopError::Focus(diag_payload(
                &diag,
                &format!("{FOCUS_MESSAGE}: {reason}"),
            )));
        }
        let target = win::target_of(hwnd);
        diag.target_hwnd = target.hwnd;
        diag.target_pid = target.pid;
        diag.target_title = target.title.clone();
        diag.focus_activated = true;
        // The activated window is the target of the keyboard of the next command.
        win::record_target(&target);
        win::refresh_foreground(&mut diag);
        let value = serde_json::json!({ "ok": true, "diag": diag.to_json() });
        serde_json::to_string(&value).map_err(|error| DesktopError::Failed(error.to_string()))
    }
    #[cfg(not(windows))]
    {
        let _ = args;
        Err(DesktopError::Failed(unsupported_message()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idcrgb1_round_trip() {
        let meta = ShotMeta {
            width: 2,
            height: 2,
            src_width: 4,
            src_height: 4,
            origin_x: -1920,
            origin_y: 0,
        };
        let pixels: Vec<u8> = (0..12).collect();
        let data = encode_idcrgb1(&meta, &pixels);
        assert!(data.starts_with(b"IDCRGB1\n"));
        let (parsed, back) = parse_idcrgb1(&data).expect("parse");
        assert_eq!(parsed, meta);
        assert_eq!(back, pixels);
    }

    #[test]
    fn idcrgb1_rejects_a_broken_file() {
        assert!(parse_idcrgb1(b"NOPE\n1 1 1 1 0 0\n").is_err());
        assert!(parse_idcrgb1(b"IDCRGB1\n1 1 1 1 0 0\n").is_err());
        assert!(parse_idcrgb1(b"IDCRGB1\n1 1 1 1 0\n").is_err());
    }

    #[test]
    fn scaling_averages_the_source_block() {
        let source: Vec<u8> = vec![0, 0, 0, 100, 100, 100, 200, 200, 200, 10, 20, 30];
        let scaled = scale_rgb(&source, 2, 2, 1, 1);
        assert_eq!(scaled, vec![78u8, 80, 83]);
    }

    #[test]
    fn scaling_keeps_the_size() {
        let source = vec![7u8; 4 * 3 * 3];
        let scaled = scale_rgb(&source, 4, 3, 2, 2);
        assert_eq!(scaled.len(), 2 * 2 * 3);
        assert!(scaled.iter().all(|value| *value == 7));
    }

    #[test]
    fn key_combinations_are_parsed() {
        let spec = parse_key("ctrl+c").expect("ctrl+c");
        assert_eq!(spec.modifiers, vec![Modifier::Ctrl]);
        assert_eq!(spec.key, BaseKey::Char('c'));
        let spec = parse_key("alt+tab").expect("alt+tab");
        assert_eq!(spec.modifiers, vec![Modifier::Alt]);
        assert_eq!(spec.key, BaseKey::Named(NamedKey::Tab));
        assert_eq!(
            parse_key("F5").expect("F5").key,
            BaseKey::Named(NamedKey::Function(5))
        );
        assert_eq!(
            parse_key("Escape").expect("Escape").key,
            BaseKey::Named(NamedKey::Escape)
        );
        assert_eq!(
            parse_key("PageUp").expect("PageUp").key,
            BaseKey::Named(NamedKey::PageUp)
        );
    }

    #[test]
    fn broken_key_combinations_are_refused() {
        for spec in [
            "ctrl+alt+delete; rm",
            "shift+",
            "привет",
            "f13",
            "ctrl+c+d",
            "",
        ] {
            assert!(parse_key(spec).is_err(), "{spec}");
        }
    }

    #[test]
    fn input_arguments_are_checked() {
        let args = InputArgs {
            action: "click".to_string(),
            x: Some(10),
            y: Some(20),
            ..InputArgs::default()
        };
        let plan = plan_input(&args).expect("click");
        assert_eq!(plan.action, InputAction::Click);
        assert_eq!((plan.x, plan.y), (10, 20));

        let args = InputArgs {
            action: "click".to_string(),
            x: Some(10),
            ..InputArgs::default()
        };
        assert!(plan_input(&args).is_err());

        let args = InputArgs {
            action: "key".to_string(),
            key: Some("ctrl+c".to_string()),
            ..InputArgs::default()
        };
        let plan = plan_input(&args).expect("key");
        assert_eq!(plan.action, InputAction::Key);
        assert_eq!(plan.key.expect("key").key, BaseKey::Char('c'));

        let args = InputArgs {
            action: "text".to_string(),
            text: Some("a".repeat(MAX_TEXT + 1)),
            ..InputArgs::default()
        };
        assert!(plan_input(&args).is_err());

        let args = InputArgs {
            action: "nonsense".to_string(),
            ..InputArgs::default()
        };
        assert!(plan_input(&args).is_err());
    }

    #[test]
    fn the_state_file_keeps_the_last_input() {
        let dir = std::env::temp_dir().join(format!("idc-desktop-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(read_last_input(&dir).is_none());
        write_last_input(&dir, (1234, 1240)).expect("write");
        assert_eq!(read_last_input(&dir), Some((1234, 1240)));
        // The file is JSON: the diagnostics of the input and the state have one format.
        let text = std::fs::read_to_string(dir.join(LAST_INPUT_FILE)).expect("read");
        let value: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(value["tick"], 1234);
        assert_eq!(value["last_input"], 1240);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_old_state_file_is_still_read() {
        let dir =
            std::env::temp_dir().join(format!("idc-desktop-old-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join(LAST_INPUT_FILE), "1234 1240\n").expect("write");
        assert_eq!(read_last_input(&dir), Some((1234, 1240)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_owner_pauses_only_with_an_input_newer_than_the_input_of_the_agent() {
        // The agent sent the input at 1000: the system reports the same tick. Not the owner.
        assert!(!owner_is_present_now(1100, 1000, Some((1000, 1000))));
        // The owner moved the mouse after the agent: the tick is newer.
        assert!(owner_is_present_now(1100, 1050, Some((1000, 1000))));
        // The tick of the system is older than the input of the agent: not the owner.
        assert!(!owner_is_present_now(1100, 900, Some((1000, 1000))));
        // The owner has been idle for more than 5 s: the AI may act.
        assert!(!owner_is_present_now(
            1100 + PAUSE_LIMIT_MS,
            1000,
            Some((1000, 1000))
        ));
        // Without the state file every fresh human input pauses the agent.
        assert!(owner_is_present_now(1100, 1050, None));
        assert!(!owner_is_present_now(1100 + PAUSE_LIMIT_MS, 1050, None));
    }

    #[test]
    fn a_dropped_input_is_recognized() {
        // Nothing changed: the mouse did not move and the system did not see the input.
        assert!(input_was_dropped(
            1000,
            1000,
            Some((10, 10)),
            Some((10, 10)),
            true
        ));
        // The cursor moved: the input reached the desktop.
        assert!(!input_was_dropped(
            1000,
            1000,
            Some((10, 10)),
            Some((11, 10)),
            true
        ));
        // The system saw the input: the cursor did not have to move.
        assert!(!input_was_dropped(
            1000,
            1001,
            Some((10, 10)),
            Some((10, 10)),
            true
        ));
        // The text does not move the cursor: only the tick of the system counts.
        assert!(input_was_dropped(
            1000,
            1000,
            Some((10, 10)),
            Some((10, 10)),
            false
        ));
        assert!(!input_was_dropped(
            1000,
            1001,
            Some((10, 10)),
            Some((10, 10)),
            false
        ));
    }

    #[test]
    fn the_absolute_position_is_normalized() {
        // One monitor: the first pixel is 0, the last one is 65535.
        assert_eq!(normalize_absolute(0, 0, 0, 0, 1920, 1080), (0, 0));
        assert_eq!(
            normalize_absolute(1919, 1079, 0, 0, 1920, 1080),
            (65535, 65535)
        );
        // A virtual screen with a monitor on the left: the origin is negative.
        let (x, y) = normalize_absolute(0, 0, -1920, 0, 3840, 1080);
        assert!((32700..=32850).contains(&x), "{x}");
        assert_eq!(y, 0);
        // The point outside of the screen is clamped into the range.
        let (x, y) = normalize_absolute(-5000, 9000, 0, 0, 1920, 1080);
        assert_eq!((x, y), (0, 65535));
    }

    #[test]
    fn the_diag_and_the_dropped_error_carry_the_reason() {
        let diag = InputDiag {
            self_pid: 4242,
            window_station: "WinSta0".to_string(),
            input_desktop: "Default".to_string(),
            thread_desktop: "Default".to_string(),
            foreground_window: "Notepad".to_string(),
            cursor_before: Some((10, 20)),
            cursor_after: Some((10, 20)),
            ..InputDiag::default()
        };
        let value = diag.to_json();
        assert_eq!(value["self"]["pid"], 4242);
        assert_eq!(value["window_station"], "WinSta0");
        assert_eq!(value["desktop"]["input_desktop"], "Default");
        assert_eq!(value["foreground"]["window"], "Notepad");
        assert_eq!(value["cursor_before"], "10,20");

        let error = DesktopError::Dropped(dropped_json(&diag));
        assert_eq!(error.code(), DROPPED_EXIT_CODE);
        assert_eq!(error.message(), DROPPED_MESSAGE);
        let payload: serde_json::Value =
            serde_json::from_str(error.diag_json().expect("diag")).expect("json");
        assert_eq!(payload["ok"], false);
        assert_eq!(payload["error"], DROPPED_MESSAGE);
        assert_eq!(payload["diag"]["self"]["pid"], 4242);
    }

    #[test]
    fn the_text_is_sent_as_utf16_units() {
        // The Russian text: one unit per character.
        assert_eq!(
            text_units("Привет"),
            vec![0x041F, 0x0440, 0x0438, 0x0432, 0x0435, 0x0442]
        );
        // The emoji: a surrogate pair, two units for one character.
        let units = text_units("😀");
        assert_eq!(units.len(), 2);
        assert_eq!(units, vec![0xD83D, 0xDE00]);
        // The flag of Russia: two surrogate pairs.
        assert_eq!(text_units("\u{1F1F7}\u{1F1FA}").len(), 4);
    }

    #[test]
    fn the_characters_of_the_text_are_the_groups_of_the_units() {
        assert_eq!(text_groups("aБ"), vec![vec![0x61], vec![0x0411]]);
        // The emoji: one group of two units.
        assert_eq!(text_groups("\u{1F600}"), vec![vec![0xD83D, 0xDE00]]);
        // The flag: two groups.
        assert_eq!(
            text_groups("\u{1F1F7}\u{1F1FA}"),
            vec![vec![0xD83C, 0xDDF7], vec![0xD83C, 0xDDFA]]
        );
        assert!(text_groups("").is_empty());
    }

    #[test]
    fn a_long_text_goes_in_batches_and_a_surrogate_pair_is_never_split() {
        let text = "a".repeat(200);
        let batches = text_batches(&text, 64);
        assert!(batches.len() > 1);
        assert_eq!(batches.iter().map(|batch| batch.len()).sum::<usize>(), 200);
        for batch in &batches {
            assert!(batch.len() <= 64);
        }
        // The emoji must not be split between two batches: half of a pair is not a character.
        let text = format!("{}\u{1F600}{}", "a".repeat(60), "b".repeat(60));
        let batches = text_batches(&text, 64);
        for batch in &batches {
            let mut index = 0;
            while index < batch.len() {
                let unit = batch[index];
                if (0xD800..0xDC00).contains(&unit) {
                    assert!(index + 1 < batch.len(), "a high surrogate without its pair");
                    let low = batch[index + 1];
                    assert!(
                        (0xDC00..0xE000).contains(&low),
                        "a high surrogate without its pair"
                    );
                    index += 2;
                } else {
                    assert!(
                        !(0xDC00..0xE000).contains(&unit),
                        "a low surrogate without its pair"
                    );
                    index += 1;
                }
            }
        }
        // The empty text has no batches.
        assert!(text_batches("", 64).is_empty());
    }

    #[test]
    fn the_line_break_of_a_file_is_the_enter_key() {
        // A text of one line: only the characters.
        assert_eq!(
            text_parts("Привет"),
            vec![TextPart::Line("Привет".to_string())]
        );
        // Two lines: the break between them is the Enter key.
        assert_eq!(
            text_parts("a\nb"),
            vec![
                TextPart::Line("a".to_string()),
                TextPart::Break,
                TextPart::Line("b".to_string()),
            ]
        );
        // A file with CRLF: the CR is not a character of the line.
        assert_eq!(
            text_parts("a\r\nb"),
            vec![
                TextPart::Line("a".to_string()),
                TextPart::Break,
                TextPart::Line("b".to_string()),
            ]
        );
        // An empty line between two lines is a break and an empty line.
        assert_eq!(
            text_parts("a\n\nb"),
            vec![
                TextPart::Line("a".to_string()),
                TextPart::Break,
                TextPart::Line(String::new()),
                TextPart::Break,
                TextPart::Line("b".to_string()),
            ]
        );
        // The empty text has no characters.
        assert_eq!(text_parts(""), vec![TextPart::Line(String::new())]);
    }

    #[test]
    fn the_state_file_keeps_the_window_of_the_last_click() {
        let dir = std::env::temp_dir().join(format!("idc-focus-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let target = FocusTarget {
            hwnd: 4242,
            pid: 99,
            title: "Paint".to_string(),
            x: 100,
            y: 200,
            tick: 1234,
        };
        let state = AgentState {
            tick: 1234,
            last_input: 1240,
            target: Some(target.clone()),
        };
        write_state(&dir, &state).expect("write");
        assert_eq!(read_state(&dir), Some(state));
        assert_eq!(read_last_input(&dir), Some((1234, 1240)));
        // The time of the input is written without the loss of the target.
        write_last_input(&dir, (2000, 2010)).expect("write");
        assert_eq!(read_last_input(&dir), Some((2000, 2010)));
        assert_eq!(read_state(&dir).expect("state").target, Some(target));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_old_state_file_is_read_without_a_window() {
        let dir = std::env::temp_dir().join(format!("idc-focus-old-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join(LAST_INPUT_FILE), "1234 1240\n").expect("write");
        let state = read_state(&dir).expect("state");
        assert_eq!((state.tick, state.last_input), (1234, 1240));
        assert!(state.target.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_keyboard_goes_only_to_the_window_in_front() {
        assert!(focus_matches(Some(4242), 4242));
        assert!(!focus_matches(Some(4242), 4343));
        assert!(!focus_matches(None, 4242));
    }

    #[test]
    fn the_refusal_of_the_focus_has_the_code_four_and_the_diag() {
        let diag = InputDiag {
            foreground_window: "Terminal".to_string(),
            target_hwnd: 4242,
            target_title: "Paint".to_string(),
            ..InputDiag::default()
        };
        let error = DesktopError::Focus(diag_payload(
            &diag,
            "IDC_FOCUS_FAILED: keyboard would go to Terminal",
        ));
        assert_eq!(error.code(), FOCUS_EXIT_CODE);
        assert!(error.message().starts_with(FOCUS_MESSAGE));
        assert!(error.message().contains("Terminal"));
        let payload: serde_json::Value =
            serde_json::from_str(error.diag_json().expect("diag")).expect("json");
        assert_eq!(payload["ok"], false);
        assert_eq!(
            payload["error"],
            "IDC_FOCUS_FAILED: keyboard would go to Terminal"
        );
        assert_eq!(payload["diag"]["target"]["window"], "Paint");
        assert_eq!(payload["diag"]["foreground"]["window"], "Terminal");
    }

    #[test]
    fn the_diag_shows_the_target_and_the_window_after_the_input() {
        let diag = InputDiag {
            target_hwnd: 4242,
            target_pid: 99,
            target_title: "Paint".to_string(),
            focus_activated: true,
            foreground_after_pid: 77,
            foreground_after_window: "Paint".to_string(),
            ..InputDiag::default()
        };
        let value = diag.to_json();
        assert_eq!(value["target"]["hwnd"], 4242);
        assert_eq!(value["target"]["window"], "Paint");
        assert_eq!(value["focus_activated"], true);
        assert_eq!(value["foreground_after"]["window"], "Paint");
    }

    #[test]
    fn the_failed_error_keeps_its_code() {
        let error = DesktopError::Failed("no virtual screen".to_string());
        assert_eq!(error.code(), FAIL_EXIT_CODE);
        assert!(error.message().starts_with("IDC_DESKTOP_FAILED"));
        assert!(error.diag_json().is_none());
    }
}

#[cfg(test)]
#[test]
fn batch_limits() {
    let wait = serde_json::json!({"action":"wait","ms":2000});
    assert!(parse_batch(&serde_json::json!({"actions":vec![wait.clone();20]}).to_string()).is_ok());
    assert!(parse_batch(&serde_json::json!({"actions":vec![wait;21]}).to_string()).is_err());
    for bad in [
        r#"[]"#,
        r#"[{"action":"wait","ms":2001}]"#,
        r#"[{"action":"click","x":1}]"#,
        r#"[{"action":"text","text_file":"x"}]"#,
    ] {
        assert!(parse_batch(&format!(r#"{{"actions":{bad}}}"#)).is_err());
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    actions: Vec<serde_json::Value>,
}

enum Step {
    Wait(u64),
    Input(InputArgs),
}

// Coordinates here are physical and may be negative on secondary monitors.
fn parse_batch(raw: &str) -> Result<Vec<Step>, String> {
    let batch: Batch = serde_json::from_str(raw).map_err(|_| "invalid batch")?;
    if !(1..=20).contains(&batch.actions.len()) {
        return Err("expected 1..20 actions".into());
    }
    let mut steps = Vec::new();
    for (index, v) in batch.actions.iter().enumerate() {
        let invalid = || format!("invalid action at index {index}");
        let action = v["action"].as_str().ok_or_else(invalid)?;
        let count = v.as_object().ok_or_else(invalid)?.len();
        let int = |field: &str| v[field].as_i64().and_then(|n| i32::try_from(n).ok());
        let mut input = InputArgs {
            action: action.into(),
            ..Default::default()
        };
        match (action, count) {
            ("wait", 2) => {
                steps.push(Step::Wait(
                    v["ms"]
                        .as_u64()
                        .filter(|n| *n <= 2000)
                        .ok_or_else(invalid)?,
                ));
                continue;
            }
            ("text", 2) => {
                input.text = v["text"]
                    .as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 1000)
                    .map(String::from)
            }
            ("keys", 2) => input.key = v["keys"].as_str().map(String::from),
            ("move" | "click" | "double_click" | "right_click", 3)
            | ("scroll", 4)
            | ("drag", 5) => {
                input.x = int("x");
                input.y = int("y");
                input.x2 = int("x2");
                input.y2 = int("y2");
                input.amount = int("amount").filter(|n| *n != 0);
            }
            _ => return Err(invalid()),
        }
        plan_input(&input).map_err(|_| invalid())?;
        steps.push(Step::Input(input));
    }
    Ok(steps)
}

pub fn guard() -> Result<String, DesktopError> {
    #[cfg(windows)]
    {
        if win::owner_is_present().map_err(DesktopError::Failed)? {
            return Err(DesktopError::Paused);
        }
        Ok("{}".into())
    }
    #[cfg(not(windows))]
    Err(DesktopError::Failed(unsupported_message()))
}

pub fn run_batch(file: &Path) -> Result<String, DesktopError> {
    use std::io::Write;
    let raw = std::fs::read_to_string(file)
        .map_err(|_| DesktopError::Failed("cannot read batch".into()))?;
    let steps = parse_batch(&raw).map_err(DesktopError::Failed)?;
    for (index, step) in steps.iter().enumerate() {
        // No buffered permits. EOF (service shutdown) also cancels further input.
        println!("READY {index}");
        let mut permit = String::new();
        if std::io::stdout().flush().is_err()
            || std::io::stdin().read_line(&mut permit).is_err()
            || permit.trim() != format!("GO {index}")
        {
            return Err(DesktopError::Failed("IDC_STOPPED".into()));
        }
        let result = match step {
            Step::Wait(ms) => {
                guard().map(|_| std::thread::sleep(std::time::Duration::from_millis(*ms)))
            }
            Step::Input(input) => run_input(input).map(|_| ()),
        };
        if let Err(error) = result {
            return Ok(serde_json::json!({"index":index,"error":error.message()}).to_string());
        }
    }
    Ok(serde_json::json!({"completed":steps.len()}).to_string())
}

#[cfg(test)]
mod native_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn conversion_failure_does_not_request_a_smaller_capture() {
        assert_eq!(DesktopError::Conversion("invalid capture".into()).code(), 1);
        assert_eq!(DesktopError::Failed("capture too large".into()).code(), 2);
    }

    #[test]
    fn stable_window_id() {
        assert_eq!(window_id(123), "{9f9bead8-a01c-6061-a93f-5c47473e543b}");
    }

    #[test]
    fn clipboard_boundary() {
        let prefix = "я".repeat(999);
        assert_eq!(
            clipboard_text(&text_units(&format!("{prefix}𐐀\0"))),
            (prefix, true)
        );
        assert_eq!(clipboard_text(&[65, 0, 66]), ("A".into(), false));
    }

    #[test]
    fn windows_fit_in_bytes() {
        let rows = vec![json!("я".repeat(500)), json!("б".repeat(500)), json!(3)];
        let line = window_json(json!({}), rows);
        assert!(line.len() <= 1900);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap()["windows"],
            json!(["я".repeat(500)])
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&window_json(json!({}), vec![json!(1); 41]))
                .unwrap()["windows"]
                .as_array()
                .unwrap()
                .len(),
            40
        );
    }

    #[test]
    fn phone_dimensions() {
        assert_eq!(phone_size(1080, 2400), (720, 1600));
        assert_eq!(phone_size(320, 480), (320, 480));
        assert_eq!(phone_size(2000, 1), (720, 1));
    }
}

#[cfg(test)]
#[test]
fn bounded_owner_times() {
    assert!(owner_is_present_now(10000, 1, Some((10001, 1))));
    assert!(owner_is_present_now(10000, 1, Some((1, 10001))));
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(LAST_INPUT_FILE), "{}").unwrap();
    assert!(read_state(dir.path()).is_none());
    assert!(owner_at(dir.path(), 10000, 1));
}

#[cfg(test)]
#[test]
fn bounded_state_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let other = dir.path().join(format!("{LAST_INPUT_FILE}.tmp"));
    std::fs::write(&other, "other").unwrap();
    write_last_input(dir.path(), (2, 1)).unwrap();
    assert_eq!(std::fs::read_to_string(other).unwrap(), "other");
}

#[test]
fn typing_requires_stable_focus_and_ten_seconds_idle() {
    assert!(owner_is_present_now(9000, 100, None));
    assert!(!typing_allowed(Some(1), Some(2), false));
    assert!(!typing_allowed(Some(1), Some(1), true));
    assert!(typing_allowed(Some(1), Some(1), false));
}

#[cfg(any(windows, test))]
fn typing_allowed(start: Option<i64>, current: Option<i64>, owner: bool) -> bool {
    !owner && start.is_some() && start == current
}
