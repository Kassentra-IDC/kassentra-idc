//! Linux desktop helper for KDE Plasma (SteamOS): screenshot, virtual input,
//! window list/activate, clipboard and the owner guard.
//!
//! Rust port of `scripts/idc_desktop.py` (KWin and klipper over the session
//! D-Bus), `scripts/idc_uinput.py` (virtual pointer and keyboard over
//! `/dev/uinput`) and of the desktop branch of `TerminalAgent` in
//! `scripts/sites_linux_info.py` (screenshot through spectacle/ffmpeg, the
//! owner guard, the a11y stub).
//!
//! The behaviour and the result formats are the ones of the Python helpers:
//!
//! * screenshot: `spectacle` -> PNG, `ffmpeg` scales it to 1280 px wide and
//!   writes JPEG, `ffprobe` reports the sizes;
//! * input: a short lived `/dev/uinput` device (no root, seat ACL only);
//! * windows and clipboard: the session D-Bus through `busctl`
//!   (`org.kde.KWin`, `org.kde.klipper`);
//! * guard: the screen saver state over D-Bus plus the evdev watch of the
//!   human input; the AI is paused while the screen is locked or while the
//!   owner is using the computer;
//! * a11y: not yet (AT-SPI is not reachable without an extra binding), the
//!   call fails with a clear error.
//!
//! Everything that can be checked without a real screen is a pure function:
//! the argument shapes, the command lines, the key layout, the coordinate
//! mapping, the D-Bus replies and the guard.
//!
//! Two places of the Python helper read the reply of the D-Bus wrongly
//! (`call(...)[0]` takes the first element of a reply that is already the
//! value): the window list comes out empty and the clipboard keeps one
//! character. Here the whole reply is read, so the window list and the
//! clipboard are complete.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The AI waits this many seconds after the last human input before it may
/// touch the machine again (Python: `HUMAN_PAUSE_S`).
pub const HUMAN_PAUSE_S: u64 = 10;

/// Clipboard read limit (characters), like `idc_desktop.py clip-get`.
pub const MAX_CLIPBOARD_GET: usize = 16384;

/// Clipboard write limit (characters), like `idc_desktop.py clip-set`.
pub const MAX_CLIPBOARD_SET: usize = 10_000;

/// Typed text limit (bytes), like the `idc_screen_input` argument check.
pub const MAX_TYPED_TEXT: usize = 1000;

/// Screenshot size limit (bytes).
pub const MAX_SCREENSHOT_BYTES: usize = 1800 * 1024;

/// The environment variables of the graphical session.
pub const GUI_VARS: [&str; 6] = [
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "XAUTHORITY",
    "XDG_SESSION_TYPE",
];

/// Names of the compositor or shell processes that carry the session
/// environment (Python: `_gui_env`).
pub const SESSION_PROCESSES: [&str; 5] = [
    "plasmashell",
    "kwin_wayland",
    "gnome-shell",
    "kwin_x11",
    "xfce4-session",
];

/// Devices that never count as human input (Python: `HumanWatch.SKIP`).
pub const HUMAN_WATCH_SKIP: [&str; 8] = [
    "kassentra idc virtual input",
    "power button",
    "sleep button",
    "lid switch",
    "video bus",
    "pc speaker",
    "hda ",
    "hd-audio",
];

/// The size of the screen: the original one and the one of the screenshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Screen {
    /// Width of the captured screen in pixels.
    pub original_width: i64,
    /// Height of the captured screen in pixels.
    pub original_height: i64,
    /// Width of the returned screenshot in pixels.
    pub width: i64,
    /// Height of the returned screenshot in pixels.
    pub height: i64,
}

/// A mouse button of the virtual device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Button {
    Left,
    Right,
    Middle,
}

impl Button {
    /// The name used by the Python helper (`left`, `right`, `middle`).
    pub const fn name(self) -> &'static str {
        match self {
            Button::Left => "left",
            Button::Right => "right",
            Button::Middle => "middle",
        }
    }

    /// The Linux input event code of the button.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    const fn code(self) -> u16 {
        match self {
            Button::Left => 0x110,
            Button::Right => 0x111,
            Button::Middle => 0x112,
        }
    }
}

/// One desktop action. The coordinates are already normalized to the
/// `0..=32767` range of the virtual device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Move the pointer.
    Move { x: i64, y: i64 },
    /// Click with a button.
    Click { x: i64, y: i64, button: Button },
    /// Double click with the left button.
    Double { x: i64, y: i64 },
    /// Scroll with the wheel.
    Scroll { x: i64, y: i64, amount: i64 },
    /// Drag with the left button.
    Drag { x: i64, y: i64, x2: i64, y2: i64 },
    /// Press a key combination (`ctrl+shift+t`).
    Keys { spec: String },
    /// Put the text into the clipboard and paste it with `ctrl+v`.
    Text { text: String },
}

/// Why the AI must not act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Paused {
    /// The screen is locked.
    Locked,
    /// The owner is using the computer.
    OwnerActive,
}

/// The properties of one window, as reported by KWin.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct WindowInfo {
    /// Process id of the window.
    pub pid: Option<i64>,
    /// Title of the window.
    pub caption: Option<String>,
    /// Resource class (the application name).
    pub resource_class: Option<String>,
    /// KWin window type; only the normal windows (`0`) are listed.
    pub window_type: Option<i64>,
    /// Position of the window in logical pixels.
    pub x: f64,
    /// Position of the window in logical pixels.
    pub y: f64,
    /// Size of the window in logical pixels.
    pub width: f64,
    /// Size of the window in logical pixels.
    pub height: f64,
    /// The window is minimized.
    pub minimized: bool,
    /// The window is full screen.
    pub fullscreen: bool,
}

/// One row of the window list.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowRow {
    /// Process id of the window.
    pub pid: Option<i64>,
    /// The KWin uuid of the window.
    pub id: String,
    /// Title of the window.
    pub title: String,
    /// The application (resource class).
    pub app: String,
    /// Position of the window in logical pixels.
    pub x: i64,
    /// Position of the window in logical pixels.
    pub y: i64,
    /// Size of the window in logical pixels.
    pub width: i64,
    /// Size of the window in logical pixels.
    pub height: i64,
    /// The window is minimized.
    pub minimized: bool,
    /// The window is full screen.
    pub fullscreen: bool,
}

/// A captured screen.
#[derive(Clone, Debug)]
pub struct Screenshot {
    /// The JPEG image.
    pub jpeg: Vec<u8>,
    /// Width of the image in pixels.
    pub width: i64,
    /// Height of the image in pixels.
    pub height: i64,
    /// Width of the captured screen in pixels.
    pub original_width: i64,
    /// Height of the captured screen in pixels.
    pub original_height: i64,
}

impl Screenshot {
    /// The metadata of the image, like the Python helper.
    pub fn meta(&self) -> Value {
        json!({"mime": "image/jpeg", "width": self.width, "height": self.height})
    }

    /// The screen the image was taken from.
    pub fn screen(&self) -> Screen {
        Screen {
            original_width: self.original_width,
            original_height: self.original_height,
            width: self.width,
            height: self.height,
        }
    }
}

/// The external programs of the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tools {
    /// `spectacle`: the screenshot of the desktop.
    pub spectacle: PathBuf,
    /// `ffprobe`: the size of an image.
    pub ffprobe: PathBuf,
    /// `ffmpeg`: the scaling and the JPEG conversion.
    pub ffmpeg: PathBuf,
    /// `busctl`: the session D-Bus (KWin, klipper, the screen saver).
    pub busctl: PathBuf,
    /// `kscreen-doctor`: the geometry of the screens (optional).
    pub kscreen_doctor: Option<PathBuf>,
}

/// The directories searched for the external programs (Python: `_tool_path`).
pub const TOOL_SEARCH_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

impl Tools {
    /// Finds the programs in the fixed search path.
    pub fn resolve() -> anyhow::Result<Self> {
        Ok(Self {
            spectacle: which("spectacle", TOOL_SEARCH_PATH)
                .ok_or_else(|| anyhow::anyhow!("spectacle not available"))?,
            ffprobe: which("ffprobe", TOOL_SEARCH_PATH)
                .ok_or_else(|| anyhow::anyhow!("ffprobe not available"))?,
            ffmpeg: which("ffmpeg", TOOL_SEARCH_PATH)
                .ok_or_else(|| anyhow::anyhow!("ffmpeg not available"))?,
            busctl: which("busctl", TOOL_SEARCH_PATH)
                .ok_or_else(|| anyhow::anyhow!("busctl not available"))?,
            kscreen_doctor: which("kscreen-doctor", TOOL_SEARCH_PATH),
        })
    }
}

/// Finds an executable in a `PATH` like list.
pub fn which(name: &str, search: &str) -> Option<PathBuf> {
    for dir in search.split(':').filter(|d| !d.is_empty()) {
        let path = Path::new(dir).join(name);
        if path.is_file() && is_executable(&path) {
            return Some(path);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// The environment of the graphical session of the current user.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuiEnv {
    /// The session variables.
    pub vars: BTreeMap<String, String>,
}

impl GuiEnv {
    /// Builds the environment from explicit pairs.
    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut vars = BTreeMap::new();
        for (key, value) in pairs {
            vars.insert(key.into(), value.into());
        }
        Self { vars }
    }

    /// One variable of the session.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str)
    }

    /// True when the session has a display.
    pub fn is_graphical(&self) -> bool {
        self.get("WAYLAND_DISPLAY").is_some() || self.get("DISPLAY").is_some()
    }

    /// The variables of the session for a child process.
    pub fn command_env(&self) -> &BTreeMap<String, String> {
        &self.vars
    }
}

/// Finds the environment of the graphical session of the current user.
///
/// The environment is taken from the compositor or shell process of the user
/// (`/proc`), like the Python `_gui_env`.
pub fn discover_gui_env() -> anyhow::Result<GuiEnv> {
    imp::discover_gui_env()
}

/// The desktop helper: the session environment, the programs and the screen.
pub struct Desktop {
    env: GuiEnv,
    tools: Tools,
    shots: PathBuf,
    screen: Option<Screen>,
}

impl Desktop {
    /// Builds the helper.
    pub fn new(env: GuiEnv, tools: Tools, shots: &Path) -> Self {
        Self {
            env,
            tools,
            shots: shots.to_path_buf(),
            screen: None,
        }
    }

    /// The environment of the session.
    pub fn env(&self) -> &GuiEnv {
        &self.env
    }

    /// The programs of the session.
    pub fn tools(&self) -> &Tools {
        &self.tools
    }

    /// The size of the last screenshot, if there is one.
    pub fn screen(&self) -> Option<Screen> {
        self.screen
    }

    /// Sets the size of the screen (the caller may restore it).
    pub fn set_screen(&mut self, screen: Option<Screen>) {
        self.screen = screen;
    }

    /// Takes a screenshot of the whole desktop.
    ///
    /// The result is a JPEG of at most 1280 px wide; the original size is kept
    /// so that the coordinates of the image can be mapped to the screen.
    pub async fn screenshot(&mut self) -> anyhow::Result<Screenshot> {
        let shot = imp::screenshot(&self.env, &self.tools, &self.shots).await?;
        self.screen = Some(shot.screen());
        Ok(shot)
    }

    /// Performs one input action.
    pub async fn input(&mut self, action: &Action) -> anyhow::Result<()> {
        match action {
            Action::Text { text } => {
                imp::clipboard_set(&self.env, &self.tools, text).await?;
                imp::perform(&Action::Keys {
                    spec: "ctrl+v".to_string(),
                })
            }
            other => imp::perform(other),
        }
    }

    /// The windows of the session and the geometry of the screens.
    pub async fn window_list(&self) -> anyhow::Result<Value> {
        imp::window_list(&self.env, &self.tools).await
    }

    /// Activates a window by its KWin uuid.
    pub async fn window_activate(&self, id: &str) -> anyhow::Result<()> {
        if !is_window_uuid(id) {
            anyhow::bail!("window arguments denied");
        }
        imp::window_activate(&self.env, &self.tools, id).await
    }

    /// The text of the clipboard.
    pub async fn clipboard_get(&self) -> anyhow::Result<Value> {
        imp::clipboard_get(&self.env, &self.tools).await
    }

    /// Replaces the text of the clipboard.
    pub async fn clipboard_set(&self, text: &str) -> anyhow::Result<()> {
        if text.chars().count() > MAX_CLIPBOARD_SET {
            anyhow::bail!("text too long");
        }
        imp::clipboard_set(&self.env, &self.tools, text).await
    }

    /// True when the screen is locked.
    pub async fn locked(&self) -> bool {
        imp::locked(&self.env, &self.tools).await
    }

    /// The guard: the AI must not act on a locked screen or while the owner
    /// is using the computer.
    ///
    /// The result is the refusal of the Python helper: exit code 75 and the
    /// `IDC_PAUSED` reason.
    pub async fn guard(&self, watch: Option<&HumanWatch>) -> Option<Value> {
        let locked = self.locked().await;
        let last = watch.and_then(HumanWatch::age);
        guard_verdict(locked, last).map(pause_result)
    }

    /// The accessibility tree of the session: not yet.
    ///
    /// The Python helper reads it through AT-SPI (`python3-gi`), which needs
    /// a binding that this crate does not have; the call fails with a clear
    /// error instead of an empty tree.
    pub async fn a11y_tree(&self, _app: Option<&str>) -> anyhow::Result<Value> {
        Err(a11y_unsupported())
    }

    /// One element of the accessibility tree: not yet.
    pub async fn a11y_act(&self, _app: &str, _path: &str, _action: &str) -> anyhow::Result<Value> {
        Err(a11y_unsupported())
    }
}

/// The watch of the human input: the time of the last physical event.
///
/// Only the time of the last keyboard, mouse or touch event is kept; the key
/// codes are read and thrown away. The virtual device of IDC is ignored.
pub struct HumanWatch {
    last: Arc<Mutex<Option<Instant>>>,
    stop: Arc<AtomicBool>,
}

impl HumanWatch {
    /// Starts the watch in a background thread.
    pub fn start() -> anyhow::Result<Self> {
        let watch = Self {
            last: Arc::new(Mutex::new(None)),
            stop: Arc::new(AtomicBool::new(false)),
        };
        imp::spawn_human_watch(watch.last.clone(), watch.stop.clone())?;
        Ok(watch)
    }

    /// The time of the last human input.
    pub fn last(&self) -> Option<Instant> {
        self.last.lock().ok().and_then(|guard| *guard)
    }

    /// How long ago the human input was.
    pub fn age(&self) -> Option<Duration> {
        self.last().map(|at| at.elapsed())
    }

    /// True when the watch was asked to stop.
    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }
}

impl Drop for HumanWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// The verdict of the guard.
pub fn guard_verdict(locked: bool, last_human: Option<Duration>) -> Option<Paused> {
    if locked {
        return Some(Paused::Locked);
    }
    if let Some(age) = last_human {
        if age < Duration::from_secs(HUMAN_PAUSE_S) {
            return Some(Paused::OwnerActive);
        }
    }
    None
}

/// The refusal of the Python helper for a paused machine.
pub fn pause_result(paused: Paused) -> Value {
    let stderr = match paused {
        Paused::Locked => "IDC_PAUSED: screen locked".to_string(),
        Paused::OwnerActive => format!(
            "IDC_PAUSED: owner is using the computer (paused {HUMAN_PAUSE_S} s after the last human input)"
        ),
    };
    json!({"exit_code": 75, "output": "", "stderr": stderr, "truncated": false})
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

/// The key codes of the letters.
const LETTERS: [(char, u16); 26] = [
    ('q', 16),
    ('w', 17),
    ('e', 18),
    ('r', 19),
    ('t', 20),
    ('y', 21),
    ('u', 22),
    ('i', 23),
    ('o', 24),
    ('p', 25),
    ('a', 30),
    ('s', 31),
    ('d', 32),
    ('f', 33),
    ('g', 34),
    ('h', 35),
    ('j', 36),
    ('k', 37),
    ('l', 38),
    ('z', 44),
    ('x', 45),
    ('c', 46),
    ('v', 47),
    ('b', 48),
    ('n', 49),
    ('m', 50),
];

/// The named keys of the keyboard.
const NAMED: [(&str, u16); 28] = [
    ("esc", 1),
    ("enter", 28),
    ("backspace", 14),
    ("tab", 15),
    ("space", 57),
    ("delete", 111),
    ("up", 103),
    ("down", 108),
    ("left", 105),
    ("right", 106),
    ("home", 102),
    ("end", 107),
    ("pageup", 104),
    ("pagedown", 109),
    ("insert", 110),
    ("print", 99),
    ("f1", 59),
    ("f2", 60),
    ("f3", 61),
    ("f4", 62),
    ("f5", 63),
    ("f6", 64),
    ("f7", 65),
    ("f8", 66),
    ("f9", 67),
    ("f10", 68),
    ("f11", 87),
    ("f12", 88),
];

/// The modifiers of the keyboard.
const MODS: [(&str, u16); 4] = [("ctrl", 29), ("shift", 42), ("alt", 56), ("super", 125)];

/// The key code of a token, if it is a known key.
pub fn key_code(token: &str) -> Option<u16> {
    let first = token.chars().next()?;
    if token.chars().count() == 1 {
        if let Some((_, code)) = LETTERS.iter().find(|(letter, _)| *letter == first) {
            return Some(*code);
        }
        if first.is_ascii_digit() {
            let number = first as u16 - '0' as u16;
            return Some(if number == 0 { 11 } else { number + 1 });
        }
        return None;
    }
    if let Some(digit) = token.strip_prefix("f") {
        if let Ok(number) = digit.parse::<u16>() {
            if (1..=10).contains(&number) {
                return Some(58 + number);
            }
        }
    }
    if let Some((_, code)) = NAMED.iter().find(|(name, _)| *name == token) {
        return Some(*code);
    }
    MODS.iter()
        .find(|(name, _)| *name == token)
        .map(|(_, code)| *code)
}

/// The key codes of a combination like `ctrl+shift+t`.
///
/// Only the modifiers may come first, at most four parts in total.
pub fn key_codes(spec: &str) -> anyhow::Result<Vec<u16>> {
    let parts: Vec<String> = spec.to_lowercase().split('+').map(str::to_string).collect();
    if parts.is_empty() || parts.len() > 4 {
        anyhow::bail!("key combination denied");
    }
    let mut codes = Vec::with_capacity(parts.len());
    for part in &parts {
        match key_code(part) {
            Some(code) => codes.push(code),
            None => anyhow::bail!("key combination denied"),
        }
    }
    for part in &parts[..parts.len() - 1] {
        if !MODS.iter().any(|(name, _)| name == part) {
            anyhow::bail!("key combination denied");
        }
    }
    Ok(codes)
}

/// True when the combination may be sent to the machine.
///
/// The rule is the one of the `SCREEN_KEYS` regular expression of the Python
/// service: up to three modifiers and one key, all in lower case.
pub fn key_spec_allowed(spec: &str) -> bool {
    let mut parts: Vec<&str> = spec.split('+').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let key = parts.pop().unwrap_or_default();
    if parts.len() > 3 {
        return false;
    }
    if !parts
        .iter()
        .all(|part| MODS.iter().any(|(name, _)| name == part))
    {
        return false;
    }
    if key.len() == 1 {
        let c = key.chars().next().unwrap_or_default();
        return c.is_ascii_lowercase() || c.is_ascii_digit();
    }
    key_code(key).is_some()
}

/// Checks a typed text: the byte limit and the control characters.
pub fn text_allowed(text: &str, limit: usize) -> bool {
    if text.is_empty() || text.len() > limit {
        return false;
    }
    !text
        .chars()
        .any(|c| (c.is_control() && c != '\n' && c != '\t') || is_format(c))
}

fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
    )
}

/// Checks a coordinate of the virtual device.
pub fn normalize(value: i64) -> anyhow::Result<i64> {
    if !(0..=32767).contains(&value) {
        anyhow::bail!("coordinate out of range");
    }
    Ok(value)
}

/// Python's `round()`: half to even.
pub fn py_round(value: f64) -> i64 {
    if !value.is_finite() {
        return 0;
    }
    let fraction = (value - value.trunc()).abs();
    if fraction == 0.5 {
        let floor = value.floor();
        let even = floor as i64;
        if even % 2 == 0 {
            even
        } else {
            even + 1
        }
    } else {
        value.round() as i64
    }
}

/// Maps a coordinate of the screenshot to the range of the virtual device.
///
/// The screenshot covers the whole desktop, so the pixels of the image are
/// scaled to `0..=32767` (`idc_uinput.py`).
pub fn to_uinput_coord(value: i64, size: i64) -> i64 {
    let denominator = (size - 1).max(1) as f64;
    let scaled = value as f64 * 32767.0 / denominator;
    py_round(scaled).clamp(0, 32767)
}

/// The command line of the virtual device for one action.
///
/// The vector is the argument list of `idc_uinput.py`, so the tests can check
/// the same strings the Python helper received.
pub fn uinput_argv(action: &Action) -> anyhow::Result<Vec<String>> {
    let coords = |x: i64, y: i64| vec![x.to_string(), y.to_string()];
    Ok(match action {
        Action::Move { x, y } => {
            let mut out = vec!["move".to_string()];
            out.extend(coords(*x, *y));
            out
        }
        Action::Click { x, y, button } => {
            let mut out = vec!["click".to_string()];
            out.extend(coords(*x, *y));
            if *button != Button::Left {
                out.push(button.name().to_string());
            }
            out
        }
        Action::Double { x, y } => {
            let mut out = vec!["double".to_string()];
            out.extend(coords(*x, *y));
            out
        }
        Action::Scroll { x, y, amount } => {
            let mut out = vec!["scroll".to_string()];
            out.extend(coords(*x, *y));
            out.push(amount.to_string());
            out
        }
        Action::Drag { x, y, x2, y2 } => {
            let mut out = vec!["drag".to_string()];
            out.extend(coords(*x, *y));
            out.extend(coords(*x2, *y2));
            out
        }
        Action::Keys { spec } => {
            key_codes(spec)?;
            vec!["keys".to_string(), spec.clone()]
        }
        Action::Text { .. } => anyhow::bail!("text is not a device action"),
    })
}

/// Builds the action of `idc_screen_input` from its arguments.
///
/// The coordinates are the pixels of the last screenshot; without a screenshot
/// the call is denied (`IDC_NEED_SCREENSHOT`).
pub fn action_from_args(args: &Value, screen: Option<Screen>) -> anyhow::Result<Action> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("input arguments denied"))?;
    match action {
        "text" => {
            let text = args
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("input arguments denied"))?;
            if !text_allowed(text, MAX_TYPED_TEXT) {
                anyhow::bail!("input arguments denied");
            }
            Ok(Action::Text {
                text: text.to_string(),
            })
        }
        "keys" => {
            let spec = args
                .get("keys")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("input arguments denied"))?;
            if !key_spec_allowed(spec) {
                anyhow::bail!("input arguments denied");
            }
            key_codes(spec)?;
            Ok(Action::Keys {
                spec: spec.to_string(),
            })
        }
        "move" | "click" | "double_click" | "right_click" | "scroll" | "drag" => {
            let screen = screen.ok_or_else(|| {
                anyhow::anyhow!(
                    "IDC_NEED_SCREENSHOT: take idc_screen_screenshot first (coordinates are image pixels)"
                )
            })?;
            let x = argument(args, "x")?;
            let y = argument(args, "y")?;
            let x = to_uinput_coord(x, screen.width);
            let y = to_uinput_coord(y, screen.height);
            Ok(match action {
                "move" => Action::Move { x, y },
                "click" => Action::Click {
                    x,
                    y,
                    button: Button::Left,
                },
                "double_click" => Action::Double { x, y },
                "right_click" => Action::Click {
                    x,
                    y,
                    button: Button::Right,
                },
                "scroll" => {
                    let amount = scroll_amount(args)?;
                    Action::Scroll { x, y, amount }
                }
                _ => {
                    let x2 = to_uinput_coord(argument(args, "x2")?, screen.width);
                    let y2 = to_uinput_coord(argument(args, "y2")?, screen.height);
                    Action::Drag { x, y, x2, y2 }
                }
            })
        }
        _ => anyhow::bail!("input arguments denied"),
    }
}

fn argument(args: &Value, key: &str) -> anyhow::Result<i64> {
    let value = args
        .get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| anyhow::anyhow!("input arguments denied"))?;
    if !(0..=8192).contains(&value) {
        anyhow::bail!("input arguments denied");
    }
    Ok(value)
}

/// The amount of the wheel: it is signed and small.
fn scroll_amount(args: &Value) -> anyhow::Result<i64> {
    let value = args
        .get("amount")
        .and_then(Value::as_i64)
        .ok_or_else(|| anyhow::anyhow!("input arguments denied"))?;
    if value == 0 || !(-20..=20).contains(&value) {
        anyhow::bail!("input arguments denied");
    }
    Ok(value)
}

/// True when the text is a KWin window uuid.
pub fn is_window_uuid(id: &str) -> bool {
    let Some(inner) = id.strip_prefix('{').and_then(|rest| rest.strip_suffix('}')) else {
        return false;
    };
    let parts: Vec<&str> = inner.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    parts
        .iter()
        .zip([8usize, 4, 4, 4, 12])
        .all(|(part, length)| {
            part.len() == length
                && part.bytes().all(|b| {
                    b.is_ascii_digit() || (b.is_ascii_lowercase() && b.is_ascii_hexdigit())
                })
        })
}

/// Finds the first KWin uuid inside a string.
pub fn extract_uuid(text: &str) -> Option<String> {
    for (index, byte) in text.bytes().enumerate() {
        if byte != b'{' {
            continue;
        }
        let rest = &text[index..];
        let Some(end) = rest.find('}') else { continue };
        let candidate = &rest[..=end];
        if is_window_uuid(candidate) {
            return Some(candidate.to_string());
        }
    }
    None
}

/// The pairs of the KWin `Match` reply: the uuid and the title.
///
/// The reply is a list of pairs; a single pair is accepted as well.
pub fn parse_match_pairs(data: &Value) -> Vec<(String, String)> {
    let Some(list) = data.as_array() else {
        return Vec::new();
    };
    // A reply with one pair: ["uuid", "title"].
    if list.len() == 2 && list.iter().all(|item| item.is_string()) {
        return vec![(
            list[0].as_str().unwrap_or_default().to_string(),
            list[1].as_str().unwrap_or_default().to_string(),
        )];
    }
    list.iter()
        .filter_map(|item| {
            let pair = item.as_array()?;
            let uuid = pair.first()?.as_str()?.to_string();
            let title = pair
                .get(1)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            Some((uuid, title))
        })
        .collect()
}

/// The value of a D-Bus variant: `{"type": "s", "data": "Kate"}` -> `"Kate"`.
pub fn variant_data(value: &Value) -> Value {
    value
        .as_object()
        .and_then(|map| map.get("data"))
        .cloned()
        .unwrap_or(Value::Null)
}

/// The properties of a window from the `getWindowInfo` reply.
pub fn parse_window_info(data: &Value) -> WindowInfo {
    let map = data.as_object().cloned().unwrap_or_default();
    let get = |key: &str| map.get(key).map(variant_data).unwrap_or(Value::Null);
    let number = |value: &Value| value.as_f64().unwrap_or(0.0);
    WindowInfo {
        pid: get("pid").as_i64(),
        caption: get("caption").as_str().map(str::to_string),
        resource_class: get("resourceClass").as_str().map(str::to_string),
        window_type: get("type").as_i64(),
        x: number(&get("x")),
        y: number(&get("y")),
        width: number(&get("width")),
        height: number(&get("height")),
        minimized: get("minimized").as_bool().unwrap_or(false),
        fullscreen: get("fullscreen").as_bool().unwrap_or(false),
    }
}

/// The row of one window; only the normal windows are kept.
pub fn window_row(match_: &(String, String), info: &WindowInfo) -> Option<WindowRow> {
    if !matches!(info.window_type, None | Some(0)) {
        return None;
    }
    let title = info
        .caption
        .clone()
        .filter(|caption| !caption.is_empty())
        .unwrap_or_else(|| match_.1.clone());
    Some(WindowRow {
        pid: info.pid,
        id: match_.0.clone(),
        title: title.chars().take(200).collect(),
        app: info
            .resource_class
            .clone()
            .unwrap_or_default()
            .chars()
            .take(100)
            .collect(),
        x: py_round(info.x),
        y: py_round(info.y),
        width: py_round(info.width),
        height: py_round(info.height),
        minimized: info.minimized,
        fullscreen: info.fullscreen,
    })
}

/// The window list of the Python helper: the screen and the windows.
pub fn window_list_value(screen: Value, rows: &[WindowRow]) -> Value {
    json!({"screen": screen, "windows": rows})
}

/// The geometry of the screens from the `kscreen-doctor` reply.
///
/// A broken or empty reply gives `{"outputs": null}`, like the Python helper.
pub fn screen_summary(text: &str) -> Value {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return json!({"outputs": Value::Null});
    };
    let Some(outputs) = value.get("outputs").and_then(Value::as_array) else {
        return json!({"outputs": Value::Null});
    };
    let enabled: Vec<&Value> = outputs
        .iter()
        .filter(|output| output.get("enabled").and_then(Value::as_bool) == Some(true))
        .collect();
    let Some(first) = enabled.first() else {
        return json!({"outputs": Value::Null});
    };
    let current = first.get("currentModeId").and_then(Value::as_str);
    let mode = first
        .get("modes")
        .and_then(Value::as_array)
        .and_then(|modes| {
            modes
                .iter()
                .find(|mode| mode.get("id").and_then(Value::as_str) == current)
        });
    let size = mode.and_then(|mode| mode.get("size"));
    let width = size
        .and_then(|size| size.get("width"))
        .and_then(Value::as_i64);
    let height = size
        .and_then(|size| size.get("height"))
        .and_then(Value::as_i64);
    let scale = first
        .get("scale")
        .and_then(Value::as_f64)
        .filter(|scale| *scale != 0.0)
        .unwrap_or(1.0);
    json!({
        "outputs": enabled.len(),
        "physical_width": width,
        "physical_height": height,
        "scale": scale,
        "logical_width": width.map(|width| py_round(width as f64 / scale)),
        "logical_height": height.map(|height| py_round(height as f64 / scale)),
    })
}

/// The position of a window in the pixels of the screenshot.
pub fn image_rect(
    window: [i64; 4],
    logical_width: i64,
    logical_height: i64,
    image_width: i64,
    image_height: i64,
) -> [i64; 4] {
    let [x, y, width, height] = window;
    [
        py_round(x as f64 * image_width as f64 / logical_width as f64),
        py_round(y as f64 * image_height as f64 / logical_height as f64),
        py_round(width as f64 * image_width as f64 / logical_width as f64),
        py_round(height as f64 * image_height as f64 / logical_height as f64),
    ]
}

/// The value of the clipboard: the text and the flag of the cut.
pub fn clip_get_value(text: &str) -> Value {
    json!({
        "text": text.chars().take(MAX_CLIPBOARD_GET).collect::<String>(),
        "truncated": text.chars().count() > MAX_CLIPBOARD_GET,
    })
}

// ---------------------------------------------------------------------------
// Linux
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::process::Stdio;
    use std::time::SystemTime;
    use tokio::process::Command;

    /// The result of an external program.
    pub struct CmdOutput {
        /// The exit code.
        pub code: i32,
        /// The standard output.
        pub stdout: String,
        /// The standard error.
        pub stderr: String,
    }

    async fn run_program(
        program: &Path,
        args: &[&str],
        env: &GuiEnv,
        timeout_ms: u64,
    ) -> anyhow::Result<CmdOutput> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        cmd.envs(env.command_env());
        cmd.stdin(Stdio::null());
        let output = tokio::time::timeout(Duration::from_millis(timeout_ms), cmd.output())
            .await
            .map_err(|_| anyhow::anyhow!("{} timed out", program.display()))??;
        Ok(CmdOutput {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        })
    }

    /// A call of the session D-Bus; the reply of `busctl --json=short` is
    /// `{"type": ..., "data": ...}` and the data is returned.
    async fn busctl_call(
        env: &GuiEnv,
        tools: &Tools,
        args: &[&str],
        timeout_ms: u64,
    ) -> anyhow::Result<Value> {
        let mut argv: Vec<&str> = vec!["--user", "--json=short", "call"];
        argv.extend_from_slice(args);
        let output = run_program(&tools.busctl, &argv, env, timeout_ms).await?;
        if output.code != 0 {
            let reason = output.stderr.trim();
            let reason = if reason.is_empty() {
                "busctl failed"
            } else {
                reason
            };
            anyhow::bail!("{}", reason.chars().take(200).collect::<String>());
        }
        if output.stdout.trim().is_empty() {
            // A method without a reply (Run, setClipboardContents) prints nothing.
            return Ok(Value::Null);
        }
        let value: Value = serde_json::from_str(&output.stdout)
            .map_err(|error| anyhow::anyhow!("busctl reply invalid: {error}"))?;
        value
            .get("data")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("busctl reply invalid"))
    }

    /// The environment of the graphical session of the current user.
    pub fn discover_gui_env() -> anyhow::Result<GuiEnv> {
        let own = fs::metadata("/proc/self")
            .map(|m| m.uid())
            .unwrap_or(u32::MAX);
        let mut found: Option<GuiEnv> = None;
        let entries = fs::read_dir("/proc")?;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let dir = entry.path();
            if fs::metadata(&dir).map(|m| m.uid()).unwrap_or(u32::MAX) != own {
                continue;
            }
            let Ok(comm) = fs::read_to_string(dir.join("comm")) else {
                continue;
            };
            if !SESSION_PROCESSES.contains(&comm.trim()) {
                continue;
            }
            let Ok(raw) = fs::read(dir.join("environ")) else {
                continue;
            };
            let mut vars = BTreeMap::new();
            for item in raw.split(|byte| *byte == 0) {
                let Ok(item) = std::str::from_utf8(item) else {
                    continue;
                };
                let Some((key, value)) = item.split_once('=') else {
                    continue;
                };
                if GUI_VARS.contains(&key) {
                    vars.insert(key.to_string(), value.to_string());
                }
            }
            let env = GuiEnv { vars };
            if env.is_graphical() {
                found = Some(env);
                break;
            }
            if found.is_none() {
                found = Some(env);
            }
        }
        let env = found.ok_or_else(|| anyhow::anyhow!("no graphical session for this user"))?;
        if !env.is_graphical() {
            anyhow::bail!("no graphical session for this user");
        }
        Ok(env)
    }

    /// A unique name for the temporary screenshot files.
    fn unique_name() -> String {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or_default();
        let count = COUNTER.fetch_add(1, Ordering::Relaxed);
        format!("{}-{nanos:x}-{count:x}", std::process::id())
    }

    /// The size of an image, read with `ffprobe`.
    async fn probe_size(env: &GuiEnv, tools: &Tools, path: &Path) -> anyhow::Result<(i64, i64)> {
        let output = run_program(
            &tools.ffprobe,
            &[
                "-v",
                "error",
                "-show_entries",
                "stream=width,height",
                "-of",
                "csv=p=0",
                &path.to_string_lossy(),
            ],
            env,
            8000,
        )
        .await?;
        if output.code != 0 {
            anyhow::bail!("desktop screenshot failed");
        }
        let line = output.stdout.trim();
        let (width, height) = line
            .split_once(',')
            .ok_or_else(|| anyhow::anyhow!("desktop screenshot failed"))?;
        Ok((
            width.trim().parse::<i64>().unwrap_or_default(),
            height.trim().parse::<i64>().unwrap_or_default(),
        ))
    }

    /// The screenshot of the desktop: PNG by spectacle, JPEG by ffmpeg.
    pub async fn screenshot(
        env: &GuiEnv,
        tools: &Tools,
        shots: &Path,
    ) -> anyhow::Result<Screenshot> {
        fs::create_dir_all(shots)?;
        fs::set_permissions(shots, fs::Permissions::from_mode(0o700))?;
        let name = unique_name();
        let png = shots.join(format!("{name}.png"));
        let jpg = shots.join(format!("{name}.jpg"));
        let result = capture(env, tools, &png, &jpg).await;
        let _ = fs::remove_file(&png);
        let _ = fs::remove_file(&jpg);
        result
    }

    async fn capture(
        env: &GuiEnv,
        tools: &Tools,
        png: &Path,
        jpg: &Path,
    ) -> anyhow::Result<Screenshot> {
        let output = run_program(
            &tools.spectacle,
            &["-b", "-n", "-f", "-o", &png.to_string_lossy()],
            env,
            8000,
        )
        .await?;
        if output.code != 0 {
            anyhow::bail!("desktop screenshot failed");
        }
        let (original_width, original_height) = probe_size(env, tools, png).await?;
        let output = run_program(
            &tools.ffmpeg,
            &[
                "-loglevel",
                "error",
                "-y",
                "-i",
                &png.to_string_lossy(),
                "-vf",
                "scale=min(1280\\,iw):-2",
                "-q:v",
                "5",
                &jpg.to_string_lossy(),
            ],
            env,
            8000,
        )
        .await?;
        if output.code != 0 {
            anyhow::bail!("desktop screenshot failed");
        }
        let (width, height) = probe_size(env, tools, jpg).await?;
        let jpeg = fs::read(jpg)?;
        if jpeg.is_empty() || jpeg.len() > MAX_SCREENSHOT_BYTES {
            anyhow::bail!("screenshot too large");
        }
        Ok(Screenshot {
            jpeg,
            width,
            height,
            original_width,
            original_height,
        })
    }

    /// The windows of the session.
    pub async fn window_list(env: &GuiEnv, tools: &Tools) -> anyhow::Result<Value> {
        let data = busctl_call(
            env,
            tools,
            &[
                "org.kde.KWin",
                "/WindowsRunner",
                "org.kde.krunner1",
                "Match",
                "s",
                "",
            ],
            8000,
        )
        .await?;
        // The reply of the Match method is a list of pairs: every pair is
        // one window of the session. (The Python helper takes the first pair
        // only and then walks its characters, so its list comes out empty.)
        let mut rows: Vec<WindowRow> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for (uuid_text, title) in parse_match_pairs(&data) {
            let Some(uuid) = extract_uuid(&uuid_text) else {
                continue;
            };
            if seen.iter().any(|known| known == &uuid) {
                continue;
            }
            seen.push(uuid.clone());
            let info = busctl_call(
                env,
                tools,
                &[
                    "org.kde.KWin",
                    "/KWin",
                    "org.kde.KWin",
                    "getWindowInfo",
                    "s",
                    &uuid,
                ],
                8000,
            )
            .await?;
            let info = parse_window_info(info.get(0).unwrap_or(&Value::Null));
            if let Some(row) = window_row(&(uuid, title), &info) {
                rows.push(row);
            }
            if rows.len() >= 40 {
                break;
            }
        }
        let screen = match &tools.kscreen_doctor {
            Some(program) => {
                let output = run_program(program, &["-j"], env, 8000).await?;
                if output.code == 0 {
                    screen_summary(&output.stdout)
                } else {
                    json!({"outputs": Value::Null})
                }
            }
            None => json!({"outputs": Value::Null}),
        };
        Ok(window_list_value(screen, &rows))
    }

    /// Activates a window.
    pub async fn window_activate(env: &GuiEnv, tools: &Tools, id: &str) -> anyhow::Result<()> {
        let runner = format!("0_{id}");
        busctl_call(
            env,
            tools,
            &[
                "org.kde.KWin",
                "/WindowsRunner",
                "org.kde.krunner1",
                "Run",
                "ss",
                &runner,
                "",
            ],
            8000,
        )
        .await?;
        Ok(())
    }

    /// The text of the clipboard.
    pub async fn clipboard_get(env: &GuiEnv, tools: &Tools) -> anyhow::Result<Value> {
        let data = busctl_call(
            env,
            tools,
            &[
                "org.kde.klipper",
                "/klipper",
                "org.kde.klipper.klipper",
                "getClipboardContents",
            ],
            8000,
        )
        .await?;
        // The reply of a method with one result is the result itself; the
        // Python helper takes the first element of it and keeps one character.
        let text = match &data {
            Value::String(text) => text.clone(),
            Value::Array(items) => items
                .first()
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            _ => String::new(),
        };
        Ok(clip_get_value(&text))
    }

    /// Replaces the text of the clipboard.
    pub async fn clipboard_set(env: &GuiEnv, tools: &Tools, text: &str) -> anyhow::Result<()> {
        busctl_call(
            env,
            tools,
            &[
                "org.kde.klipper",
                "/klipper",
                "org.kde.klipper.klipper",
                "setClipboardContents",
                "s",
                text,
            ],
            8000,
        )
        .await?;
        Ok(())
    }

    /// True when the screen is locked.
    pub async fn locked(env: &GuiEnv, tools: &Tools) -> bool {
        match busctl_call(
            env,
            tools,
            &[
                "org.freedesktop.ScreenSaver",
                "/ScreenSaver",
                "org.freedesktop.ScreenSaver",
                "GetActive",
            ],
            4000,
        )
        .await
        {
            Ok(data) => data.get(0).and_then(Value::as_bool).unwrap_or(false),
            Err(_) => false,
        }
    }

    /// The watch of the human input.
    pub fn spawn_human_watch(
        last: Arc<Mutex<Option<Instant>>>,
        stop: Arc<AtomicBool>,
    ) -> anyhow::Result<()> {
        std::thread::Builder::new()
            .name("idc-human-watch".to_string())
            .spawn(move || watch_loop(last, stop))
            .map_err(|error| anyhow::anyhow!("human watch thread failed: {error}"))?;
        Ok(())
    }

    // -- the virtual device ------------------------------------------------

    const EV_SYN: u16 = 0;
    const EV_KEY: u16 = 1;
    const EV_REL: u16 = 2;
    const EV_ABS: u16 = 3;
    const REL_WHEEL: u16 = 8;
    const ABS_X: u16 = 0;
    const ABS_Y: u16 = 1;

    const UI_SET_EVBIT: usize = 0x4004_5564;
    const UI_SET_KEYBIT: usize = 0x4004_5565;
    const UI_SET_RELBIT: usize = 0x4004_5566;
    const UI_SET_ABSBIT: usize = 0x4004_5567;
    const UI_DEV_SETUP: usize = 0x405c_5503;
    const UI_ABS_SETUP: usize = 0x401c_5504;
    const UI_DEV_CREATE: usize = 0x5501;
    const UI_DEV_DESTROY: usize = 0x5502;

    /// The short lived virtual device of the session.
    struct Uinput {
        file: fs::File,
    }

    impl Uinput {
        fn open() -> anyhow::Result<Self> {
            let file = fs::OpenOptions::new().write(true).open("/dev/uinput")?;
            let fd = file.as_raw_fd();
            for event in [EV_KEY, EV_REL, EV_ABS, EV_SYN] {
                ioctl(fd, UI_SET_EVBIT, event as usize)?;
            }
            let mut codes: Vec<u16> = vec![0x110, 0x111, 0x112];
            codes.extend(all_key_codes());
            codes.sort_unstable();
            codes.dedup();
            for code in codes {
                ioctl(fd, UI_SET_KEYBIT, code as usize)?;
            }
            ioctl(fd, UI_SET_RELBIT, REL_WHEEL as usize)?;
            for axis in [ABS_X, ABS_Y] {
                ioctl(fd, UI_SET_ABSBIT, axis as usize)?;
                ioctl_ptr(fd, UI_ABS_SETUP, &abs_setup(axis))?;
            }
            ioctl_ptr(fd, UI_DEV_SETUP, &dev_setup())?;
            ioctl(fd, UI_DEV_CREATE, 0)?;
            // Let the compositor register the device.
            std::thread::sleep(Duration::from_millis(400));
            Ok(Self { file })
        }

        fn emit(&mut self, kind: u16, code: u16, value: i32) -> anyhow::Result<()> {
            use std::io::Write;
            let mut event = [0u8; 24];
            event[16..18].copy_from_slice(&kind.to_le_bytes());
            event[18..20].copy_from_slice(&code.to_le_bytes());
            event[20..24].copy_from_slice(&value.to_le_bytes());
            self.file.write_all(&event)?;
            Ok(())
        }

        fn sync(&mut self) -> anyhow::Result<()> {
            self.emit(EV_SYN, 0, 0)
        }

        fn move_to(&mut self, x: i64, y: i64) -> anyhow::Result<()> {
            self.emit(EV_ABS, ABS_X, x as i32)?;
            self.emit(EV_ABS, ABS_Y, y as i32)?;
            self.sync()?;
            std::thread::sleep(Duration::from_millis(30));
            Ok(())
        }

        fn button(&mut self, button: Button, down: bool) -> anyhow::Result<()> {
            self.emit(EV_KEY, button.code(), i32::from(down))?;
            self.sync()?;
            std::thread::sleep(Duration::from_millis(30));
            Ok(())
        }

        fn key(&mut self, code: u16, down: bool) -> anyhow::Result<()> {
            self.emit(EV_KEY, code, i32::from(down))?;
            self.sync()?;
            std::thread::sleep(Duration::from_millis(30));
            Ok(())
        }

        fn wheel(&mut self, step: i32) -> anyhow::Result<()> {
            self.emit(EV_REL, REL_WHEEL, step)?;
            self.sync()?;
            std::thread::sleep(Duration::from_millis(30));
            Ok(())
        }

        fn close(self) -> anyhow::Result<()> {
            std::thread::sleep(Duration::from_millis(150));
            let fd = self.file.as_raw_fd();
            let _ = ioctl(fd, UI_DEV_DESTROY, 0);
            Ok(())
        }
    }

    /// All the key codes of the layout, so that the device accepts them.
    fn all_key_codes() -> Vec<u16> {
        let mut codes: Vec<u16> = LETTERS.iter().map(|(_, code)| *code).collect();
        codes.extend(2..=11);
        codes.extend(NAMED.iter().map(|(_, code)| *code));
        codes.extend(MODS.iter().map(|(_, code)| *code));
        codes
    }

    /// `struct uinput_abs_setup`: the code and the limits of the axis.
    fn abs_setup(axis: u16) -> Vec<u8> {
        let mut buffer = Vec::with_capacity(28);
        buffer.extend_from_slice(&axis.to_le_bytes());
        buffer.extend_from_slice(&[0, 0]);
        for value in [0i32, 0, 32767, 0, 0, 0] {
            buffer.extend_from_slice(&value.to_le_bytes());
        }
        buffer
    }

    /// `struct uinput_setup`: the bus, the ids and the name of the device.
    fn dev_setup() -> Vec<u8> {
        let mut buffer = Vec::with_capacity(92);
        buffer.extend_from_slice(&0x0003u16.to_le_bytes());
        buffer.extend_from_slice(&0x0627u16.to_le_bytes());
        buffer.extend_from_slice(&0x0001u16.to_le_bytes());
        buffer.extend_from_slice(&1u16.to_le_bytes());
        let mut name = [0u8; 80];
        let text = b"Kassentra IDC virtual input";
        name[..text.len()].copy_from_slice(text);
        buffer.extend_from_slice(&name);
        buffer.extend_from_slice(&0u32.to_le_bytes());
        buffer
    }

    /// Performs one action with the virtual device.
    pub fn perform(action: &Action) -> anyhow::Result<()> {
        let mut device = Uinput::open()?;
        let result = act(&mut device, action);
        let closed = device.close();
        result.and(closed)
    }

    fn act(device: &mut Uinput, action: &Action) -> anyhow::Result<()> {
        match action {
            Action::Move { x, y } => device.move_to(*x, *y),
            Action::Click { x, y, button } => {
                device.move_to(*x, *y)?;
                device.button(*button, true)?;
                device.button(*button, false)
            }
            Action::Double { x, y } => {
                device.move_to(*x, *y)?;
                device.button(Button::Left, true)?;
                device.button(Button::Left, false)?;
                device.button(Button::Left, true)?;
                device.button(Button::Left, false)
            }
            Action::Scroll { x, y, amount } => {
                device.move_to(*x, *y)?;
                let step = if *amount > 0 { 1 } else { -1 };
                for _ in 0..amount.abs() {
                    device.wheel(step)?;
                }
                Ok(())
            }
            Action::Drag { x, y, x2, y2 } => {
                device.move_to(*x, *y)?;
                device.button(Button::Left, true)?;
                for step in 1i64..=20 {
                    // Python uses the floor division, so the steps are the same.
                    device.move_to(
                        x + (x2 - x) * step.div_euclid(20),
                        y + (y2 - y) * step.div_euclid(20),
                    )?;
                }
                device.button(Button::Left, false)
            }
            Action::Keys { spec } => {
                let codes = key_codes(spec)?;
                for code in &codes {
                    device.key(*code, true)?;
                }
                for code in codes.iter().rev() {
                    device.key(*code, false)?;
                }
                Ok(())
            }
            Action::Text { .. } => anyhow::bail!("text is not a device action"),
        }
    }

    // -- the watch of the human input --------------------------------------

    fn watch_loop(last: Arc<Mutex<Option<Instant>>>, stop: Arc<AtomicBool>) {
        let mut devices: Vec<(String, i32)> = Vec::new();
        let mut next_scan = Instant::now();
        while !stop.load(Ordering::Relaxed) {
            if Instant::now() >= next_scan {
                scan_devices(&mut devices);
                next_scan = Instant::now() + Duration::from_secs(10);
            }
            if devices.is_empty() {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            let mut poll_set = Vec::with_capacity(devices.len() * 8);
            for (_, fd) in &devices {
                poll_set.extend_from_slice(&fd.to_le_bytes());
                poll_set.extend_from_slice(&0x0001u16.to_le_bytes());
                poll_set.extend_from_slice(&0u16.to_le_bytes());
            }
            let count = devices.len() as i32;
            let ready = poll(poll_set.as_mut_ptr(), count, 1000);
            if ready <= 0 {
                continue;
            }
            let mut dead: Vec<usize> = Vec::new();
            for (index, (_, fd)) in devices.iter().enumerate() {
                let events = i16::from_le_bytes([poll_set[index * 8 + 6], poll_set[index * 8 + 7]]);
                if events & (0x0001 | 0x0008 | 0x0010) == 0 {
                    continue;
                }
                let mut buffer = [0u8; 24 * 64];
                let got = read(*fd, &mut buffer);
                if got < 0 {
                    dead.push(index);
                    continue;
                }
                for event in buffer[..got as usize].chunks_exact(24) {
                    let kind = u16::from_le_bytes([event[16], event[17]]);
                    if matches!(kind, EV_KEY | EV_REL | EV_ABS) {
                        if let Ok(mut guard) = last.lock() {
                            *guard = Some(Instant::now());
                        }
                        break;
                    }
                }
            }
            for index in dead.into_iter().rev() {
                let (_, fd) = devices.remove(index);
                close(fd);
            }
        }
        for (_, fd) in devices {
            close(fd);
        }
    }

    fn scan_devices(devices: &mut Vec<(String, i32)>) {
        let Ok(entries) = fs::read_dir("/dev/input") else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let suffix = &name["event".len().min(name.len())..];
            if !name.starts_with("event")
                || suffix.is_empty()
                || !suffix.chars().all(|c| c.is_ascii_digit())
            {
                continue;
            }
            if devices.iter().any(|(known, _)| known == &name) {
                continue;
            }
            let device_name = fs::read_to_string(format!("/sys/class/input/{name}/device/name"))
                .unwrap_or_default()
                .trim()
                .to_lowercase();
            if HUMAN_WATCH_SKIP
                .iter()
                .any(|skip| device_name.contains(skip))
            {
                continue;
            }
            let path = format!("/dev/input/{name}");
            let fd = open_read(&path);
            if fd < 0 {
                continue;
            }
            devices.push((name, fd));
        }
    }

    // -- the system calls --------------------------------------------------

    mod sys {
        #[cfg(target_arch = "x86_64")]
        pub mod numbers {
            pub const READ: usize = 0;
            pub const CLOSE: usize = 3;
            pub const POLL: usize = 7;
            pub const IOCTL: usize = 16;
            pub const OPENAT: usize = 257;
        }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        pub mod numbers {
            pub const READ: usize = 63;
            pub const CLOSE: usize = 57;
            pub const POLL: usize = 7;
            pub const IOCTL: usize = 29;
            pub const OPENAT: usize = 56;
        }
        #[cfg(not(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )))]
        pub mod numbers {
            pub const READ: usize = usize::MAX;
            pub const CLOSE: usize = usize::MAX;
            pub const POLL: usize = usize::MAX;
            pub const IOCTL: usize = usize::MAX;
            pub const OPENAT: usize = usize::MAX;
        }

        /// `ENOSYS`: the architecture is not supported.
        #[allow(dead_code)]
        pub const ENOSYS: isize = -38;

        #[cfg(target_arch = "x86_64")]
        #[inline]
        pub unsafe fn syscall3(number: usize, a: usize, b: usize, c: usize) -> isize {
            let result: isize;
            std::arch::asm!(
                "syscall",
                inlateout("rax") number as isize => result,
                in("rdi") a,
                in("rsi") b,
                in("rdx") c,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack)
            );
            result
        }

        #[cfg(target_arch = "aarch64")]
        #[inline]
        pub unsafe fn syscall3(number: usize, a: usize, b: usize, c: usize) -> isize {
            let result: isize;
            std::arch::asm!(
                "svc 0",
                in("x8") number,
                in("x0") a,
                in("x1") b,
                in("x2") c,
                lateout("x0") result,
                options(nostack)
            );
            result
        }

        #[cfg(target_arch = "riscv64")]
        #[inline]
        pub unsafe fn syscall3(number: usize, a: usize, b: usize, c: usize) -> isize {
            let result: isize;
            std::arch::asm!(
                "ecall",
                in("a7") number,
                in("a0") a,
                in("a1") b,
                in("a2") c,
                lateout("a0") result,
                options(nostack)
            );
            result
        }

        #[cfg(not(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )))]
        #[inline]
        pub unsafe fn syscall3(_number: usize, _a: usize, _b: usize, _c: usize) -> isize {
            ENOSYS
        }

        #[cfg(target_arch = "x86_64")]
        #[inline]
        pub unsafe fn syscall4(number: usize, a: usize, b: usize, c: usize, d: usize) -> isize {
            let result: isize;
            std::arch::asm!(
                "syscall",
                inlateout("rax") number as isize => result,
                in("rdi") a,
                in("rsi") b,
                in("rdx") c,
                in("r10") d,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack)
            );
            result
        }

        #[cfg(target_arch = "aarch64")]
        #[inline]
        pub unsafe fn syscall4(number: usize, a: usize, b: usize, c: usize, d: usize) -> isize {
            let result: isize;
            std::arch::asm!(
                "svc 0",
                in("x8") number,
                in("x0") a,
                in("x1") b,
                in("x2") c,
                in("x3") d,
                lateout("x0") result,
                options(nostack)
            );
            result
        }

        #[cfg(target_arch = "riscv64")]
        #[inline]
        pub unsafe fn syscall4(number: usize, a: usize, b: usize, c: usize, d: usize) -> isize {
            let result: isize;
            std::arch::asm!(
                "ecall",
                in("a7") number,
                in("a0") a,
                in("a1") b,
                in("a2") c,
                in("a3") d,
                lateout("a0") result,
                options(nostack)
            );
            result
        }

        #[cfg(not(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )))]
        #[inline]
        pub unsafe fn syscall4(
            _number: usize,
            _a: usize,
            _b: usize,
            _c: usize,
            _d: usize,
        ) -> isize {
            ENOSYS
        }
    }

    fn ioctl(fd: i32, request: usize, argument: usize) -> anyhow::Result<()> {
        // SAFETY: the fd is open and the request does not write to the buffer.
        let result = unsafe { sys::syscall3(sys::numbers::IOCTL, fd as usize, request, argument) };
        if result < 0 {
            anyhow::bail!("ioctl failed: errno {}", -result);
        }
        Ok(())
    }

    fn ioctl_ptr(fd: i32, request: usize, buffer: &[u8]) -> anyhow::Result<()> {
        // SAFETY: the buffer lives until the call returns.
        let result = unsafe {
            sys::syscall3(
                sys::numbers::IOCTL,
                fd as usize,
                request,
                buffer.as_ptr() as usize,
            )
        };
        if result < 0 {
            anyhow::bail!("ioctl failed: errno {}", -result);
        }
        Ok(())
    }

    fn open_read(path: &str) -> i32 {
        let Ok(path) = CString::new(path) else {
            return -1;
        };
        const AT_FDCWD: i32 = -100;
        const O_RDONLY: i32 = 0;
        const O_NONBLOCK: i32 = 0o4000;
        // SAFETY: the path is a valid C string and the flags are constants.
        let result = unsafe {
            sys::syscall4(
                sys::numbers::OPENAT,
                AT_FDCWD as usize,
                path.as_ptr() as usize,
                (O_RDONLY | O_NONBLOCK) as usize,
                0,
            )
        };
        if result < 0 {
            -1
        } else {
            result as i32
        }
    }

    fn read(fd: i32, buffer: &mut [u8]) -> isize {
        // SAFETY: the buffer is valid for the given length.
        unsafe {
            sys::syscall3(
                sys::numbers::READ,
                fd as usize,
                buffer.as_mut_ptr() as usize,
                buffer.len(),
            )
        }
    }

    fn close(fd: i32) {
        // SAFETY: the fd is open and not used afterwards.
        unsafe {
            sys::syscall3(sys::numbers::CLOSE, fd as usize, 0, 0);
        }
    }

    fn poll(fds: *mut u8, count: i32, timeout: i32) -> i32 {
        // SAFETY: the buffer holds count pollfd structures.
        unsafe {
            sys::syscall3(
                sys::numbers::POLL,
                fds as usize,
                count as usize,
                timeout as usize,
            ) as i32
        }
    }
}

// ---------------------------------------------------------------------------
// Other systems: the module exists, but does nothing
// ---------------------------------------------------------------------------

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub fn discover_gui_env() -> anyhow::Result<GuiEnv> {
        anyhow::bail!("not supported")
    }

    pub async fn screenshot(
        _env: &GuiEnv,
        _tools: &Tools,
        _shots: &Path,
    ) -> anyhow::Result<Screenshot> {
        anyhow::bail!("not supported")
    }

    pub async fn window_list(_env: &GuiEnv, _tools: &Tools) -> anyhow::Result<Value> {
        anyhow::bail!("not supported")
    }

    pub async fn window_activate(_env: &GuiEnv, _tools: &Tools, _id: &str) -> anyhow::Result<()> {
        anyhow::bail!("not supported")
    }

    pub async fn clipboard_get(_env: &GuiEnv, _tools: &Tools) -> anyhow::Result<Value> {
        anyhow::bail!("not supported")
    }

    pub async fn clipboard_set(_env: &GuiEnv, _tools: &Tools, _text: &str) -> anyhow::Result<()> {
        anyhow::bail!("not supported")
    }

    pub async fn locked(_env: &GuiEnv, _tools: &Tools) -> bool {
        false
    }

    pub fn perform(_action: &Action) -> anyhow::Result<()> {
        anyhow::bail!("not supported")
    }

    pub fn spawn_human_watch(
        _last: Arc<Mutex<Option<Instant>>>,
        _stop: Arc<AtomicBool>,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not supported")
    }
}

/// The accessibility tree is not ported yet.
///
/// The Python helper reads it through AT-SPI (`python3-gi`), which needs a
/// binding that is not available in this crate; the call fails with a clear
/// error instead of a wrong answer.
pub fn a11y_unsupported() -> anyhow::Error {
    anyhow::anyhow!("a11y is not supported yet: AT-SPI is not available in the Rust device service")
}
