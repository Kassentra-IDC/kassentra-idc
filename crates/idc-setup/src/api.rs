//! The contract between the screens (ui) and the installation (engine).
//! Change it only together with both sides.
#![allow(dead_code)]
use std::{path::PathBuf, sync::mpsc::Sender};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ComponentId {
    /// The device service. Bundled, required, no administrator rights.
    Service,
    /// Android platform-tools of Google: the phone over ADB.
    Adb,
    /// OpenSSH Server of Windows: graphs and the terminal of the app.
    Ssh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Bundled,
    /// Official address shown to the user before the download.
    Url(&'static str),
    WindowsFeature,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Component {
    pub id: ComponentId,
    pub required: bool,
    pub size_bytes: Option<u64>,
    pub source: Source,
    pub needs_admin: bool,
    pub installed: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Detected {
    pub os_name: String,
    pub install_dir: PathBuf,
    /// Version of the service that is already installed.
    pub installed_version: Option<String>,
    pub can_roll_back: bool,
    pub servers: Vec<String>,
    /// Only what exists on this platform.
    pub components: Vec<Component>,
    /// Reasons why installation is impossible here (python3 or systemd is missing, root...).
    pub blockers: Vec<Blocker>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blocker {
    RunAsOrdinaryUser,
    MissingPython,
    MissingSystemd,
    PayloadMissing,
    UnsupportedSystem,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Normalized https origins, 1 or 2.
    pub servers: Vec<String>,
    /// Everything the user ticked; Service is always present.
    pub components: Vec<ComponentId>,
    /// Public key of the app for SSH (one line), optional.
    pub app_public_key: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// New installation or update over the installed version.
    Install,
    RollBack,
    /// Keeps the workspace of the user; `forget` also removes identity and settings.
    Uninstall {
        forget: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stage {
    Prepare,
    Download,
    Install,
    Start,
    Pair,
    Verify,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    DeviceBusy,
    Network,
    Checksum,
    Disk,
    Permission,
    /// The user refused the UAC question.
    AdminRefused,
    ServiceDidNotStart,
    PairingExpired,
    Cancelled,
    Other,
}

/// The short code is compared in the app; the full one is pasted on the owner page.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingCode {
    pub short: String,
    pub full: String,
}
impl std::fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingCode(<redacted>)")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Stage(Stage),
    /// Progress of the whole action, 0.0..=1.0, never goes back.
    Progress(f32),
    /// Bytes of the current download.
    Download {
        what: ComponentId,
        done: u64,
        total: Option<u64>,
    },
    /// One technical line without secrets and without the pairing code.
    Log(String),
    /// Show the code; the owner confirms it in the app. Not sent if already paired.
    PairingCode(PairingCode),
    /// Who has confirmed so far: host of the server, confirmed.
    PairingServers(Vec<(String, bool)>),
    Paired,
    Finished,
    Failed {
        kind: ErrorKind,
        detail: String,
        rolled_back: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerCheck {
    Ok,
    BadAddress,
    Unreachable,
    NotKassentra,
}

/// Stops the action at the next safe point.
pub trait Cancel: Send {
    fn cancel(&self);
}

/// All calls are cheap or run on their own thread: the screens never block.
pub trait Engine: Send + Sync {
    fn detect(&self) -> Detected;
    /// Answers through the channel.
    fn check_server(&self, address: &str, reply: Sender<(String, ServerCheck)>);
    /// The last event is always Finished or Failed. `wake` is called after every event.
    fn start(
        &self,
        action: Action,
        plan: Plan,
        events: Sender<Event>,
        wake: Box<dyn Fn() + Send + Sync>,
    ) -> Box<dyn Cancel>;
    /// Where the full log of the last action is.
    fn log_file(&self) -> Option<PathBuf>;
}
