//! Состояние мастера: переходы между экранами, доступность «Далее», применение событий.
//!
//! Здесь нет egui: структура чистая, её проверяют тесты.

use crate::api::{
    Action, Blocker, Component, ComponentId, Detected, ErrorKind, Event, Plan, ServerCheck, Stage,
};

/// Экраны мастера.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Screen {
    Welcome,
    Components,
    Connect,
    Install,
    Pairing,
    Done,
}

/// Состояние одного этапа установки.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StageState {
    Pending,
    Running,
    Done,
    Failed,
}

/// Что пошло не так.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Failure {
    pub kind: ErrorKind,
    pub detail: String,
    /// Прежняя версия возвращена.
    pub rolled_back: bool,
}

/// Ход установки.
#[derive(Clone, PartialEq, Debug)]
pub struct InstallState {
    pub stages: Vec<(Stage, StageState)>,
    /// Общий прогресс, 0.0..=1.0.
    pub progress: f32,
    /// Текущая загрузка: что, сколько байт, сколько всего.
    pub download: Option<(ComponentId, u64, Option<u64>)>,
    pub started: bool,
    pub finished: bool,
}

impl InstallState {
    /// Порядок этапов установки.
    pub const ORDER: [Stage; 6] = [
        Stage::Prepare,
        Stage::Download,
        Stage::Install,
        Stage::Start,
        Stage::Pair,
        Stage::Verify,
    ];

    pub fn new() -> Self {
        Self {
            stages: Self::ORDER
                .iter()
                .map(|stage| (*stage, StageState::Pending))
                .collect(),
            progress: 0.0,
            download: None,
            started: false,
            finished: false,
        }
    }

    /// Состояние этапа.
    pub fn stage_state(&self, stage: Stage) -> StageState {
        self.stages
            .iter()
            .find(|(s, _)| *s == stage)
            .map(|(_, state)| *state)
            .unwrap_or(StageState::Pending)
    }

    fn mark(&mut self, stage: Stage, state: StageState) {
        let position = Self::ORDER.iter().position(|s| *s == stage);
        for (index, (current, current_state)) in self.stages.iter_mut().enumerate() {
            if *current == stage {
                *current_state = state;
            } else if let Some(position) = position {
                if index < position && *current_state == StageState::Running {
                    *current_state = StageState::Done;
                }
            }
        }
    }
}

/// Состояние мастера.
#[derive(Clone, Debug)]
pub struct Wizard {
    pub screen: Screen,
    /// Что делаем с установленной версией.
    pub action: Action,
    pub detected: Detected,
    /// Выбранные компоненты.
    pub selected: Vec<ComponentId>,
    /// Согласие на загрузку и установку.
    pub consent: bool,
    /// Открытый ключ приложения для SSH.
    pub app_public_key: String,
    /// Адреса серверов, которые ввёл владелец.
    pub servers: Vec<String>,
    /// Результат проверки каждого адреса.
    pub checks: Vec<Option<ServerCheck>>,
    /// Origin, который вернула проверка для каждого поля.
    pub checked: Vec<Option<String>>,
    /// Идёт ли сейчас проверка адреса.
    pub checking: bool,
    pub install: InstallState,
    pub pairing_code: Option<crate::api::PairingCode>,
    pub paired: bool,
    /// Серверы, которые ждут подтверждения: адрес и подтверждён ли.
    pub pairing_servers: Vec<(String, bool)>,
    pub failure: Option<Failure>,
    pub logs: Vec<String>,
    pub log_open: bool,
    pub cancel_confirm: bool,
    /// Удалять ли вместе с настройками и привязкой.
    pub uninstall_forget: bool,
    /// Идёт подтверждение удаления.
    pub uninstall_confirm: bool,
    /// Действие, выбранное на экране обслуживания.
    pub maintenance_action: Option<Action>,
}

impl Wizard {
    /// Новое состояние по результатам проверки системы.
    pub fn new(detected: Detected) -> Self {
        let selected = detected
            .components
            .iter()
            .filter(|component| component.required)
            .map(|component| component.id)
            .collect();
        // известные серверы подставляем в поля: их владелец уже видел в приложении
        let mut servers = vec![String::new(), String::new()];
        for (index, server) in detected.servers.iter().take(2).enumerate() {
            servers[index] = server.clone();
        }
        Self {
            screen: Screen::Welcome,
            action: Action::Install,
            detected,
            selected,
            consent: false,
            app_public_key: String::new(),
            servers,
            checks: vec![None, None],
            checked: vec![None, None],
            checking: false,
            install: InstallState::new(),
            pairing_code: None,
            paired: false,
            pairing_servers: Vec::new(),
            failure: None,
            logs: Vec::new(),
            log_open: false,
            cancel_confirm: false,
            uninstall_forget: false,
            uninstall_confirm: false,
            maintenance_action: None,
        }
    }

    /// Препятствия, которые показываем на этой системе.
    pub fn visible_blockers(&self) -> Vec<Blocker> {
        self.detected
            .blockers
            .iter()
            .filter(|blocker| {
                // systemd на Windows не нужен.
                !(cfg!(target_os = "windows") && **blocker == Blocker::MissingSystemd)
            })
            .cloned()
            .collect()
    }

    /// Установка на этом компьютере невозможна.
    pub fn is_blocked(&self) -> bool {
        !self.visible_blockers().is_empty()
    }

    /// На компьютере уже есть установленная версия.
    pub fn is_maintenance(&self) -> bool {
        self.detected.installed_version.is_some()
    }

    /// Компонент по идентификатору.
    pub fn component(&self, id: ComponentId) -> Option<&Component> {
        self.detected.components.iter().find(|c| c.id == id)
    }

    /// Отмечен ли компонент.
    pub fn is_selected(&self, id: ComponentId) -> bool {
        self.selected.contains(&id)
    }

    /// Обязательные компоненты выбраны все.
    pub fn required_selected(&self) -> bool {
        self.detected
            .components
            .iter()
            .filter(|component| component.required)
            .all(|component| self.selected.contains(&component.id))
    }

    /// Снимает или ставит галочку; обязательный компонент снять нельзя.
    pub fn toggle_component(&mut self, id: ComponentId) {
        let required = self
            .detected
            .components
            .iter()
            .any(|component| component.id == id && component.required);
        if required {
            return;
        }
        match self.selected.iter().position(|selected| *selected == id) {
            Some(position) => {
                self.selected.remove(position);
            }
            None => self.selected.push(id),
        }
    }

    /// Сколько байт будет скачано: вложенное в мастер не считается.
    pub fn selected_bytes(&self) -> u64 {
        self.selected
            .iter()
            .filter_map(|id| {
                self.component(*id)
                    .filter(|component| component.source != crate::api::Source::Bundled)
                    .and_then(|component| component.size_bytes)
            })
            .sum()
    }

    /// Адрес сервера приведён к виду https://host без слеша на конце.
    pub fn normalize(address: &str) -> String {
        let lower = address.trim().to_ascii_lowercase();
        let trimmed = lower.trim_end_matches('/');
        if trimmed.is_empty() {
            return String::new();
        }
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.to_string()
        } else {
            format!("https://{trimmed}")
        }
    }

    /// Ввёл новый адрес: старая проверка больше не подходит.
    pub fn set_server(&mut self, index: usize, address: &str) {
        if index < self.servers.len() {
            self.servers[index] = address.to_string();
            self.checks[index] = None;
            self.checked[index] = None;
        }
    }

    /// Результат проверки адреса: origin должен точно совпадать с введённым адресом.
    pub fn set_server_check(&mut self, origin: &str, check: ServerCheck) {
        let origin = origin.trim();
        let index = if check == ServerCheck::Ok {
            self.servers
                .iter()
                .position(|server| Self::normalize(server) == origin)
        } else {
            self.servers
                .iter()
                .position(|server| Self::normalize(server) == origin || server.trim() == origin)
        };
        if let Some(index) = index {
            if check == ServerCheck::Ok {
                self.servers[index] = origin.to_string();
                self.checked[index] = Some(origin.to_string());
            }
            self.checks[index] = Some(check);
        }
        self.checking = false;
    }

    fn server_confirmed(&self, index: usize) -> bool {
        let Some(server) = self.servers.get(index) else {
            return false;
        };
        let origin = Self::normalize(server);
        !origin.is_empty()
            && self.checks.get(index) == Some(&Some(ServerCheck::Ok))
            && self.checked.get(index).and_then(Option::as_deref) == Some(origin.as_str())
    }

    /// Готовы ли все введённые адреса к работе.
    pub fn server_ok(&self) -> bool {
        let mut any = false;
        for index in 0..self.servers.len() {
            if self.servers[index].trim().is_empty() {
                continue;
            }
            any = true;
            if !self.server_confirmed(index) {
                return false;
            }
        }
        any
    }

    /// Можно ли нажать «Далее».
    pub fn can_next(&self) -> bool {
        match self.screen {
            Screen::Welcome => {
                if self.is_blocked() {
                    false
                } else if self.is_maintenance() {
                    self.maintenance_action.is_some()
                } else {
                    true
                }
            }
            Screen::Components => {
                // C387: an update that downloads nothing was already chosen on the first screen; no second consent.
                let update_only =
                    self.maintenance_action == Some(Action::Install) && self.selected_bytes() == 0;
                (self.consent || update_only) && self.required_selected()
            }
            Screen::Connect => self.server_ok(),
            Screen::Install | Screen::Pairing | Screen::Done => false,
        }
    }

    /// Можно ли вернуться назад.
    pub fn can_back(&self) -> bool {
        match self.screen {
            Screen::Welcome | Screen::Pairing | Screen::Done => false,
            Screen::Components | Screen::Connect => true,
            Screen::Install => !self.install.started,
        }
    }

    /// Переход к следующему экрану.
    pub fn next(&mut self) -> bool {
        if !self.can_next() {
            return false;
        }
        self.screen = match self.screen {
            Screen::Welcome => match self.maintenance_action {
                Some(Action::RollBack) | Some(Action::Uninstall { .. }) => Screen::Install,
                _ => Screen::Components,
            },
            Screen::Components => Screen::Connect,
            Screen::Connect => Screen::Install,
            other => other,
        };
        if self.screen == Screen::Install {
            self.prepare_install();
        }
        true
    }

    /// Возврат на предыдущий экран.
    pub fn back(&mut self) -> bool {
        if !self.can_back() {
            return false;
        }
        self.screen = match self.screen {
            Screen::Components => Screen::Welcome,
            Screen::Connect => Screen::Components,
            Screen::Install => Screen::Connect,
            other => other,
        };
        true
    }

    /// Подготовить ход установки.
    pub fn prepare_install(&mut self) {
        self.install = InstallState::new();
        self.install.started = true;
        self.failure = None;
        self.pairing_code = None;
        self.paired = false;
        self.pairing_servers.clear();
    }

    /// План для движка.
    pub fn plan(&self) -> Plan {
        let mut components = self.selected.clone();
        if !components.contains(&ComponentId::Service) {
            components.insert(0, ComponentId::Service);
        }
        Plan {
            servers: self
                .servers
                .iter()
                .enumerate()
                .filter(|(index, _)| self.server_confirmed(*index))
                .map(|(_, server)| Self::normalize(server))
                .collect(),
            components,
            app_public_key: match self.app_public_key.trim() {
                "" => None,
                key => Some(key.to_string()),
            },
        }
    }

    /// Применяет событие движка.
    pub fn apply_event(&mut self, event: Event) {
        match event {
            Event::Stage(stage) => self.install.mark(stage, StageState::Running),
            Event::Progress(value) => {
                self.install.progress = self.install.progress.max(value.clamp(0.0, 1.0));
            }
            Event::Download { what, done, total } => {
                self.install.download = Some((what, done, total));
            }
            Event::Log(line) => {
                self.logs.push(line);
                if self.logs.len() > 500 {
                    self.logs.remove(0);
                }
            }
            Event::PairingCode(code) => {
                self.pairing_code = Some(code);
                if self.screen == Screen::Install {
                    self.screen = Screen::Pairing;
                }
            }
            Event::PairingServers(servers) => self.pairing_servers = servers,
            Event::Paired => self.paired = true,
            Event::Finished => {
                self.install.finished = true;
                for stage in InstallState::ORDER {
                    self.install.mark(stage, StageState::Done);
                }
                self.screen = Screen::Done;
            }
            Event::Failed {
                kind,
                detail,
                rolled_back,
            } => {
                self.install.finished = true;
                let running = self
                    .install
                    .stages
                    .iter()
                    .find(|(_, state)| *state == StageState::Running)
                    .map(|(stage, _)| *stage);
                if let Some(stage) = running {
                    self.install.mark(stage, StageState::Failed);
                }
                self.failure = Some(Failure {
                    kind,
                    detail,
                    rolled_back,
                });
                self.screen = Screen::Done;
            }
        }
    }

    /// Повтор после ошибки.
    pub fn retry(&mut self) {
        self.failure = None;
        self.logs.clear();
        self.prepare_install();
        self.screen = Screen::Install;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Blocker, Source};
    use std::path::PathBuf;

    fn component(id: ComponentId, required: bool, size: u64) -> Component {
        Component {
            id,
            required,
            size_bytes: Some(size),
            source: Source::Bundled,
            needs_admin: false,
            installed: false,
        }
    }

    fn detected() -> Detected {
        Detected {
            os_name: "Linux".to_string(),
            install_dir: PathBuf::from("/tmp/kassentra-idc"),
            installed_version: None,
            can_roll_back: false,
            servers: vec![],
            components: vec![
                component(ComponentId::Service, true, 12_000_000),
                component(ComponentId::Adb, false, 8_600_000),
                component(ComponentId::Ssh, false, 1_200_000),
            ],
            blockers: vec![],
        }
    }

    #[test]
    fn fresh_wizard_walks_through_screens() {
        let mut wizard = Wizard::new(detected());
        assert_eq!(wizard.screen, Screen::Welcome);
        assert!(wizard.can_next());
        assert!(wizard.next());
        assert_eq!(wizard.screen, Screen::Components);

        // без согласия дальше нельзя
        assert!(!wizard.can_next());
        wizard.consent = true;
        assert!(wizard.can_next());
        assert!(wizard.next());
        assert_eq!(wizard.screen, Screen::Connect);

        // без проверенного адреса дальше нельзя
        assert!(!wizard.can_next());
        wizard.set_server(0, "https://example.org");
        wizard.set_server_check("https://example.org", ServerCheck::Ok);
        assert!(wizard.can_next());
        assert!(wizard.next());
        assert_eq!(wizard.screen, Screen::Install);
        assert!(wizard.install.started);
    }

    #[test]
    fn back_walks_the_other_way() {
        let mut wizard = Wizard::new(detected());
        wizard.next();
        wizard.consent = true;
        wizard.next();
        assert!(wizard.back());
        assert_eq!(wizard.screen, Screen::Components);
        assert!(wizard.back());
        assert_eq!(wizard.screen, Screen::Welcome);
        assert!(!wizard.back());
    }

    #[test]
    fn blocked_computer_cannot_install() {
        let mut detected = detected();
        detected.blockers.push(Blocker::RunAsOrdinaryUser);
        let mut wizard = Wizard::new(detected);
        assert!(wizard.is_blocked());
        assert!(!wizard.can_next());
        assert!(!wizard.next());
    }

    #[test]
    fn systemd_is_not_a_blocker_on_windows() {
        let mut detected = detected();
        detected.blockers.push(Blocker::MissingSystemd);
        let wizard = Wizard::new(detected);
        if cfg!(target_os = "windows") {
            assert!(!wizard.is_blocked());
            assert!(wizard.visible_blockers().is_empty());
        } else {
            assert!(wizard.is_blocked());
            assert_eq!(wizard.visible_blockers().len(), 1);
        }
    }

    #[test]
    fn required_component_cannot_be_unchecked() {
        let mut wizard = Wizard::new(detected());
        wizard.toggle_component(ComponentId::Service);
        assert!(wizard.is_selected(ComponentId::Service));
        wizard.toggle_component(ComponentId::Adb);
        assert!(wizard.is_selected(ComponentId::Adb));
        wizard.toggle_component(ComponentId::Adb);
        assert!(!wizard.is_selected(ComponentId::Adb));
        assert!(wizard.required_selected());
    }

    #[test]
    fn update_without_downloads_needs_no_second_consent() {
        let mut d = detected();
        d.installed_version = Some("b5f9597".into());
        let mut wizard = Wizard::new(d);
        wizard.maintenance_action = Some(Action::Install);
        wizard.screen = Screen::Components;
        if wizard.selected_bytes() == 0 {
            assert!(wizard.can_next());
        }
        wizard.maintenance_action = None;
        assert!(!wizard.can_next());
    }

    #[test]
    fn consent_is_required_for_components() {
        let mut wizard = Wizard::new(detected());
        wizard.next();
        assert_eq!(wizard.screen, Screen::Components);
        assert!(!wizard.can_next());
        wizard.consent = true;
        assert!(wizard.can_next());
    }

    #[test]
    fn progress_never_goes_back() {
        let mut wizard = Wizard::new(detected());
        wizard.apply_event(Event::Progress(0.6));
        wizard.apply_event(Event::Progress(0.2));
        assert!((wizard.install.progress - 0.6).abs() < 1e-6);
        wizard.apply_event(Event::Progress(1.0));
        assert!((wizard.install.progress - 1.0).abs() < 1e-6);
    }

    #[test]
    fn stages_follow_the_engine() {
        let mut wizard = Wizard::new(detected());
        wizard.apply_event(Event::Stage(Stage::Prepare));
        assert_eq!(
            wizard.install.stage_state(Stage::Prepare),
            StageState::Running
        );
        assert_eq!(
            wizard.install.stage_state(Stage::Download),
            StageState::Pending
        );
        wizard.apply_event(Event::Stage(Stage::Download));
        assert_eq!(wizard.install.stage_state(Stage::Prepare), StageState::Done);
        assert_eq!(
            wizard.install.stage_state(Stage::Download),
            StageState::Running
        );
    }

    #[test]
    fn pairing_code_opens_pairing_screen() {
        let mut wizard = Wizard::new(detected());
        wizard.screen = Screen::Install;
        wizard.apply_event(Event::PairingCode(crate::demo::demo_code()));
        assert_eq!(wizard.screen, Screen::Pairing);
        assert_eq!(wizard.pairing_code, Some(crate::demo::demo_code()));
        wizard.apply_event(Event::Paired);
        assert!(wizard.paired);
        wizard.apply_event(Event::Finished);
        assert_eq!(wizard.screen, Screen::Done);
        assert!(wizard.install.finished);
    }

    #[test]
    fn failure_keeps_rollback_note() {
        let mut wizard = Wizard::new(detected());
        wizard.screen = Screen::Install;
        wizard.apply_event(Event::Failed {
            kind: ErrorKind::ServiceDidNotStart,
            detail: "служба не поднялась".to_string(),
            rolled_back: true,
        });
        assert_eq!(wizard.screen, Screen::Done);
        let failure = wizard.failure.expect("ошибка сохранена");
        assert_eq!(failure.kind, ErrorKind::ServiceDidNotStart);
        assert!(failure.rolled_back);
    }

    #[test]
    fn maintenance_actions_pick_their_own_path() {
        let mut detected = detected();
        detected.installed_version = Some("0.4.6-c169".to_string());
        detected.can_roll_back = true;
        let mut wizard = Wizard::new(detected);
        assert!(wizard.is_maintenance());
        assert!(!wizard.can_next());
        wizard.maintenance_action = Some(Action::RollBack);
        assert!(wizard.next());
        assert_eq!(wizard.screen, Screen::Install);

        let mut wizard = Wizard::new(wizard.detected.clone());
        wizard.maintenance_action = Some(Action::Install);
        assert!(wizard.next());
        assert_eq!(wizard.screen, Screen::Components);
    }

    #[test]
    fn plan_carries_service_and_servers() {
        let mut wizard = Wizard::new(detected());
        wizard.selected = vec![ComponentId::Service];
        wizard.set_server(0, "example.org/");
        wizard.set_server(1, "https://second.example.org");
        wizard.set_server_check("https://example.org", ServerCheck::Ok);
        wizard.set_server_check("https://second.example.org", ServerCheck::Ok);
        let plan = wizard.plan();
        assert_eq!(
            plan.servers,
            vec!["https://example.org", "https://second.example.org"]
        );
        assert!(plan.components.contains(&ComponentId::Service));
        assert!(plan.app_public_key.is_none());
        wizard.app_public_key = "ssh-ed25519 AAAA".to_string();
        assert_eq!(
            wizard.plan().app_public_key.as_deref(),
            Some("ssh-ed25519 AAAA")
        );
    }

    #[test]
    fn plan_uses_only_exactly_checked_origin() {
        let mut wizard = Wizard::new(detected());
        wizard.set_server(0, "Example.org/");
        wizard.set_server(1, "https://second.example.org");
        assert!(!wizard.server_ok());
        wizard.set_server_check("https://example.org", ServerCheck::Ok);
        assert_eq!(wizard.servers[0], "https://example.org");
        assert!(!wizard.server_ok());
        assert_eq!(wizard.plan().servers, vec!["https://example.org"]);
        wizard.set_server_check("https://other.example.org", ServerCheck::Ok);
        assert_eq!(wizard.checks[1], None);
        assert!(!wizard.server_ok());
        wizard.set_server_check("https://second.example.org", ServerCheck::Ok);
        assert!(wizard.server_ok());
        assert_eq!(
            wizard.plan().servers,
            vec!["https://example.org", "https://second.example.org"]
        );
    }

    #[test]
    fn retry_clears_the_failure() {
        let mut wizard = Wizard::new(detected());
        wizard.apply_event(Event::Failed {
            kind: ErrorKind::Network,
            detail: "сети нет".to_string(),
            rolled_back: false,
        });
        assert!(wizard.failure.is_some());
        wizard.retry();
        assert!(wizard.failure.is_none());
        assert_eq!(wizard.screen, Screen::Install);
        assert!(wizard.install.started);
    }
}
