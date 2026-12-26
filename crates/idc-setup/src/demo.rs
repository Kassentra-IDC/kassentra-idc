//! Демо-движок: правдоподобные события без настоящей установки.
//!
//! Нужен, чтобы посмотреть мастер без установки службы: поток, события и
//! подтверждения — как у настоящего движка.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::api::{
    Action, Blocker, Cancel, Component, ComponentId, Detected, Engine, ErrorKind, Event, Plan,
    ServerCheck, Source, Stage,
};
use crate::ui::strings::Lang;

/// Состояние демо.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DemoState {
    /// Чистая машина: обычная установка.
    Fresh,
    /// Уже установлена версия: экран обслуживания.
    Installed,
    /// Установка невозможна: есть препятствия.
    Blocked,
    /// Установка срывается на середине.
    Fail,
}

impl DemoState {
    /// Разбор значения аргумента `--demo-state`.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "fresh" => Some(Self::Fresh),
            "installed" => Some(Self::Installed),
            "blocked" => Some(Self::Blocked),
            "fail" => Some(Self::Fail),
            _ => None,
        }
    }
}

/// Код привязки в демо: 32 знака, как на странице владельца.
/// Код для демо и снимков.
pub fn demo_code() -> crate::api::PairingCode {
    crate::api::PairingCode {
        short: "7K3M-X9QD".into(),
        full: DEMO_PAIRING_CODE.into(),
    }
}
const DEMO_PAIRING_CODE: &str = "48219053a1b2c3d4e5f60718293a4b5c";

/// Отмена демо-установки.
struct DemoCancel {
    flag: Arc<AtomicBool>,
}

impl Cancel for DemoCancel {
    fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }
}

/// Демо-движок: события идут из своего потока, как у настоящего.
pub struct DemoEngine {
    state: DemoState,
    lang: Lang,
    cancelled: Arc<AtomicBool>,
    log: PathBuf,
}

/// Пауза между шагами демо: ускоренно.
const STEP_DELAY: Duration = Duration::from_millis(150);

impl DemoEngine {
    /// Демо-движок для указанного состояния.
    pub fn new(state: DemoState, lang: Lang) -> Self {
        Self {
            state,
            lang,
            cancelled: Arc::new(AtomicBool::new(false)),
            log: std::env::temp_dir().join("kassentra-idc-setup-demo.log"),
        }
    }

    /// Компоненты для показа.
    fn components(&self) -> Vec<Component> {
        let ssh_source = if cfg!(target_os = "windows") {
            Source::WindowsFeature
        } else {
            Source::Bundled
        };
        vec![
            Component {
                id: ComponentId::Service,
                required: true,
                size_bytes: Some(12_582_912),
                source: Source::Bundled,
                needs_admin: false,
                installed: self.state == DemoState::Installed,
            },
            Component {
                id: ComponentId::Adb,
                required: false,
                size_bytes: Some(if cfg!(windows) {
                    8_612_352
                } else {
                    crate::engine::SIZE
                }),
                source: Source::Url(crate::engine::ADB),
                needs_admin: false,
                installed: false,
            },
            Component {
                id: ComponentId::Ssh,
                required: false,
                size_bytes: None,
                source: ssh_source,
                needs_admin: true,
                installed: false,
            },
        ]
    }
}

impl DemoState {
    /// Шаги демо-установки.
    fn steps(&self, action: Action, lang: Lang) -> Vec<(String, Option<Event>)> {
        let text = |ru: &str, en: &str| -> String {
            match lang {
                Lang::Ru => ru.to_string(),
                _ => en.to_string(),
            }
        };
        let mut steps: Vec<(String, Option<Event>)> = match action {
            Action::Uninstall { .. } => vec![
                (
                    text("подготовка удаления", "preparing the removal"),
                    Some(Event::Stage(Stage::Prepare)),
                ),
                (
                    text("удаление службы", "removing the service"),
                    Some(Event::Stage(Stage::Install)),
                ),
                (
                    text("проверка результата", "checking the result"),
                    Some(Event::Stage(Stage::Verify)),
                ),
            ],
            Action::RollBack => vec![
                (
                    text("поиск прежней версии", "looking for the previous version"),
                    Some(Event::Stage(Stage::Prepare)),
                ),
                (
                    text("возврат прежней версии", "restoring the previous version"),
                    Some(Event::Stage(Stage::Install)),
                ),
                (
                    text("проверка результата", "checking the result"),
                    Some(Event::Stage(Stage::Verify)),
                ),
            ],
            Action::Install => vec![
                (
                    text("проверка системы", "system check"),
                    Some(Event::Stage(Stage::Prepare)),
                ),
                (
                    text("скачивание компонентов", "downloading the components"),
                    Some(Event::Stage(Stage::Download)),
                ),
                (
                    text("распаковка службы", "unpacking the service"),
                    Some(Event::Stage(Stage::Install)),
                ),
                (
                    text("запуск службы", "starting the service"),
                    Some(Event::Stage(Stage::Start)),
                ),
                (
                    text("ожидание подтверждения", "waiting for the confirmation"),
                    Some(Event::Stage(Stage::Pair)),
                ),
            ],
        };
        if *self == DemoState::Fail {
            steps.push((
                text("сервер не отвечает", "the server does not answer"),
                Some(Event::Failed {
                    kind: ErrorKind::Network,
                    detail: text("сервер не отвечает", "the server does not answer"),
                    rolled_back: false,
                }),
            ));
        } else if !matches!(action, Action::Install) {
            steps.push((
                text("проверка результата", "checking the result"),
                Some(Event::Stage(Stage::Verify)),
            ));
        }
        steps
    }
}

impl Engine for DemoEngine {
    fn detect(&self) -> Detected {
        let os_name = if cfg!(target_os = "windows") {
            "Windows 11".to_string()
        } else if cfg!(target_os = "macos") {
            "macOS".to_string()
        } else {
            "Linux".to_string()
        };
        let install_dir = if cfg!(target_os = "windows") {
            PathBuf::from("C:\\ProgramData\\KassentraIDC")
        } else {
            PathBuf::from("~/.local/lib/kassentra-idc")
        };
        Detected {
            os_name,
            install_dir,
            installed_version: match self.state {
                DemoState::Installed => Some("0.4.6-c169".to_string()),
                _ => None,
            },
            can_roll_back: self.state == DemoState::Installed,
            servers: vec![],
            components: self.components(),
            blockers: match self.state {
                DemoState::Blocked => {
                    let mut blockers = vec![Blocker::RunAsOrdinaryUser];
                    // systemd на Windows не нужен.
                    if !cfg!(target_os = "windows") {
                        blockers.push(Blocker::MissingSystemd);
                    }
                    blockers
                }
                _ => vec![],
            },
        }
    }

    fn check_server(&self, address: &str, reply: Sender<(String, ServerCheck)>) {
        let address = address.trim().to_string();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            let check = if address.is_empty() || !address.starts_with("https://") {
                ServerCheck::BadAddress
            } else if address.contains("example.org") {
                ServerCheck::NotKassentra
            } else {
                ServerCheck::Ok
            };
            let _ = reply.send((address, check));
        });
    }

    fn start(
        &self,
        action: Action,
        plan: Plan,
        events: Sender<Event>,
        wake: Box<dyn Fn() + Send + Sync>,
    ) -> Box<dyn Cancel> {
        self.cancelled.store(false, Ordering::SeqCst);
        let flag = self.cancelled.clone();
        let running = flag.clone();
        let state = self.state;
        let lang = self.lang;
        let log = self.log.clone();
        let servers = plan.servers.len();
        thread::spawn(move || {
            if servers > 0 {
                let line = match lang {
                    Lang::Ru => format!("серверов в плане: {servers}"),
                    _ => format!("servers in the plan: {servers}"),
                };
                let _ = events.send(Event::Log(line));
            }
            let steps = state.steps(action, lang);
            let total = steps.len();
            for (index, (line, event)) in steps.into_iter().enumerate() {
                if running.load(Ordering::SeqCst) {
                    let detail = match lang {
                        Lang::Ru => "установка отменена",
                        _ => "the installation was cancelled",
                    };
                    let _ = events.send(Event::Failed {
                        kind: ErrorKind::Cancelled,
                        detail: detail.to_string(),
                        rolled_back: false,
                    });
                    wake();
                    return;
                }
                thread::sleep(STEP_DELAY);
                append_log(&log, &line);
                let _ = events.send(Event::Log(line));
                if let Some(event) = event {
                    let _ = events.send(event);
                }
                if matches!(action, Action::Install) && index == 1 {
                    let _ = events.send(Event::Download {
                        what: ComponentId::Adb,
                        done: 3_300_000,
                        total: Some(8_612_352),
                    });
                }
                let _ = events.send(Event::Progress((index + 1) as f32 / total as f32 * 0.9));
                wake();
            }
            if matches!(action, Action::Install) && state != DemoState::Fail {
                let _ = events.send(Event::PairingCode(demo_code()));
                thread::sleep(STEP_DELAY * 2);
                let mut cards: Vec<(String, bool)> =
                    ["my-server.example.org", "second.example.org"]
                        .into_iter()
                        .take(servers.max(1))
                        .map(|host| (host.into(), false))
                        .collect();
                // Подтверждения приходят по одному, как с телефона.
                for index in 0..=cards.len() {
                    if index > 0 {
                        cards[index - 1].1 = true;
                    }
                    let _ = events.send(Event::PairingServers(cards.clone()));
                    wake();
                    thread::sleep(STEP_DELAY * 8);
                }
                let _ = events.send(Event::Paired);
                let _ = events.send(Event::Stage(Stage::Verify));
                let _ = events.send(Event::Progress(1.0));
            }
            let _ = events.send(Event::Finished);
            wake();
        });
        Box::new(DemoCancel { flag })
    }

    fn log_file(&self) -> Option<PathBuf> {
        Some(self.log.clone())
    }
}

/// Дописывает строку в журнал демо во временном каталоге.
fn append_log(path: &PathBuf, line: &str) {
    use std::io::Write;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(file, "{line}");
    }
}
