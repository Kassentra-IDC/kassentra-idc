//! Режим снимков: показываем все экраны и состояния и сохраняем PNG каждого.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use eframe::egui::{ScreenshotCallback, ViewportCommand};

use crate::api::{Action, Blocker, ComponentId, ErrorKind, ServerCheck, Stage};
use crate::ui::state::{Failure, InstallState, Screen, StageState, Wizard};
use crate::ui::strings::Lang;
use crate::ui::SetupApp;

/// Один снимок: имя и состояние мастера.
pub struct Shot {
    pub name: &'static str,
    pub setup: fn(&mut Wizard, Lang),
}

/// Ход снимков.
pub struct Shots {
    pub dir: PathBuf,
    pub shots: Vec<(Lang, Shot)>,
    pub index: usize,
    applied: Option<usize>,
    frames: u32,
    requested: bool,
    saved: Arc<Mutex<bool>>,
}

impl Shots {
    /// Полный список экранов и состояний, каждый в двух языках.
    pub fn build(dir: PathBuf) -> Self {
        let mut shots = Vec::new();
        for (name, setup) in [
            ("01-welcome", shot_welcome as fn(&mut Wizard, Lang)),
            ("02-blocked", shot_blocked),
            ("03-maintenance", shot_maintenance),
            ("04-components", shot_components),
            ("05-connect", shot_connect),
            ("06-install", shot_install),
            ("07-pairing", shot_pairing),
            ("08-done", shot_done),
            ("09-error", shot_error),
            ("10-components-ssh", shot_components_ssh),
            ("11-connect-not-kassentra", shot_connect_not_kassentra),
            ("12-install-log", shot_install_log),
            ("13-uninstall-confirm", shot_uninstall_confirm),
        ] {
            shots.push((Lang::Ru, Shot { name, setup }));
            shots.push((Lang::En, Shot { name, setup }));
        }
        Self {
            dir,
            shots,
            index: 0,
            applied: None,
            frames: 0,
            requested: false,
            saved: Arc::new(Mutex::new(false)),
        }
    }
}

impl SetupApp {
    /// Показывает следующий экран и снимает его.
    pub fn shots_step(&mut self, ui: &mut eframe::egui::Ui) {
        let Some(shots) = self.shots.as_mut() else {
            return;
        };
        if shots.index >= shots.shots.len() {
            ui.ctx().send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        if shots.applied != Some(shots.index) {
            shots.applied = Some(shots.index);
            let (lang, shot) = &shots.shots[shots.index];
            self.lang = *lang;
            (shot.setup)(&mut self.wizard, *lang);
            shots.frames = 0;
            shots.requested = false;
            *shots.saved.lock().unwrap() = false;
        }
        shots.frames += 1;
        if !shots.requested && shots.frames >= 3 {
            shots.requested = true;
            let (lang, shot) = &shots.shots[shots.index];
            let name = format!("{}-{}.png", shot.name, lang_tag(*lang));
            let path = shots.dir.join(name);
            let saved = shots.saved.clone();
            ui.ctx()
                .send_viewport_cmd(ViewportCommand::Screenshot(ScreenshotCallback::new(
                    move |image| {
                        let _ = save_png(&image, &path);
                        *saved.lock().unwrap() = true;
                    },
                )));
        }
        if shots.requested && *shots.saved.lock().unwrap() {
            shots.index += 1;
            shots.applied = None;
        }
        // Без запроса перерисовки окно засыпает и снимки останавливаются на первом.
        ui.ctx().request_repaint();
    }
}

/// Метка языка в имени файла.
fn lang_tag(lang: Lang) -> &'static str {
    lang.tag()
}

/// Сохраняет снимок окна в PNG.
fn save_png(image: &eframe::egui::ColorImage, path: &Path) -> anyhow::Result<()> {
    let size = image.resolution();
    let buffer =
        image::RgbaImage::from_raw(size[0] as u32, size[1] as u32, image.as_raw().to_vec())
            .ok_or_else(|| anyhow::anyhow!("не удалось собрать изображение"))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    buffer.save_with_format(path, image::ImageFormat::Png)?;
    Ok(())
}

/// Текст демо-данных по языку экрана.
fn demo_text(lang: Lang, ru: &str, en: &str) -> String {
    match lang {
        Lang::Ru => ru.to_string(),
        _ => en.to_string(),
    }
}

/// Первый экран.
fn shot_welcome(wizard: &mut Wizard, _lang: Lang) {
    wizard.screen = Screen::Welcome;
    wizard.detected.installed_version = None;
    wizard.detected.blockers.clear();
    wizard.maintenance_action = None;
    wizard.uninstall_confirm = false;
}

/// Препятствия.
fn shot_blocked(wizard: &mut Wizard, _lang: Lang) {
    wizard.screen = Screen::Welcome;
    wizard.detected.installed_version = None;
    // systemd на Windows не нужен.
    wizard.detected.blockers = if cfg!(target_os = "windows") {
        vec![Blocker::RunAsOrdinaryUser]
    } else {
        vec![Blocker::RunAsOrdinaryUser, Blocker::MissingSystemd]
    };
    wizard.uninstall_confirm = false;
}

/// Обслуживание установленной версии.
fn shot_maintenance(wizard: &mut Wizard, _lang: Lang) {
    wizard.screen = Screen::Welcome;
    wizard.detected.installed_version = Some("0.4.6-c169".to_string());
    wizard.detected.can_roll_back = true;
    wizard.detected.blockers.clear();
    wizard.uninstall_confirm = false;
}

/// Компоненты.
fn shot_components(wizard: &mut Wizard, _lang: Lang) {
    wizard.screen = Screen::Components;
    wizard.detected.installed_version = None;
    wizard.detected.blockers.clear();
    wizard.consent = true;
    wizard.selected = vec![ComponentId::Service, ComponentId::Adb];
    wizard.app_public_key = String::new();
}

/// Компоненты с выбранным SSH: видно поле ключа.
fn shot_components_ssh(wizard: &mut Wizard, _lang: Lang) {
    wizard.screen = Screen::Components;
    wizard.detected.installed_version = None;
    wizard.detected.blockers.clear();
    wizard.consent = true;
    wizard.selected = vec![ComponentId::Service, ComponentId::Adb, ComponentId::Ssh];
    wizard.app_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoKeyForTheWizard".to_string();
}

/// Подключение.
fn shot_connect(wizard: &mut Wizard, _lang: Lang) {
    wizard.screen = Screen::Connect;
    wizard.detected.installed_version = None;
    wizard.detected.blockers.clear();
    wizard.servers = vec!["https://my-server.example.org".to_string(), String::new()];
    wizard.checks = vec![Some(ServerCheck::Ok), None];
}

/// Подключение: адрес отвечает, но это не сервер Kassentra.
fn shot_connect_not_kassentra(wizard: &mut Wizard, _lang: Lang) {
    wizard.screen = Screen::Connect;
    wizard.detected.installed_version = None;
    wizard.detected.blockers.clear();
    wizard.servers = vec!["https://other.example.org".to_string(), String::new()];
    wizard.checks = vec![Some(ServerCheck::NotKassentra), None];
}

/// Установка.
fn shot_install(wizard: &mut Wizard, lang: Lang) {
    wizard.screen = Screen::Install;
    wizard.detected.installed_version = None;
    wizard.detected.blockers.clear();
    wizard.failure = None;
    wizard.pairing_code = None;
    wizard.paired = false;
    wizard.log_open = false;
    wizard.install = InstallState::new();
    wizard.install.started = true;
    wizard.install.progress = 0.42;
    wizard.install.download = Some((ComponentId::Adb, 3_300_000, Some(8_600_000)));
    wizard.install.stages[0] = (Stage::Prepare, StageState::Done);
    wizard.install.stages[1] = (Stage::Download, StageState::Running);
    wizard.logs = vec![
        demo_text(lang, "проверка системы: ок", "system check: ok"),
        demo_text(lang, "распаковка службы", "unpacking the service"),
    ];
}

/// Установка с раскрытым журналом.
fn shot_install_log(wizard: &mut Wizard, lang: Lang) {
    shot_install(wizard, lang);
    wizard.log_open = true;
    wizard.logs = vec![
        demo_text(lang, "проверка системы: ок", "system check: ok"),
        demo_text(lang, "распаковка службы", "unpacking the service"),
        demo_text(lang, "служба: idc-agent.exe", "service: idc-agent.exe"),
        demo_text(lang, "задача: KassentraIDC", "task: KassentraIDC"),
        demo_text(
            lang,
            "связь с сервером: установлена",
            "server link: established",
        ),
    ];
}

/// Привязка.
fn shot_pairing(wizard: &mut Wizard, _lang: Lang) {
    wizard.screen = Screen::Pairing;
    wizard.detected.installed_version = None;
    wizard.detected.blockers.clear();
    wizard.failure = None;
    wizard.paired = false;
    wizard.servers = vec![
        "https://my-server.example.org".to_string(),
        "https://second.example.org".to_string(),
    ];
    wizard.pairing_servers = vec![
        ("my-server.example.org".to_string(), true),
        ("second.example.org".to_string(), false),
    ];
    wizard.pairing_code = Some(crate::demo::demo_code());
}

/// Готово.
fn shot_done(wizard: &mut Wizard, _lang: Lang) {
    wizard.screen = Screen::Done;
    wizard.detected.installed_version = None;
    wizard.detected.blockers.clear();
    wizard.failure = None;
    wizard.action = Action::Install;
}

/// Ошибка.
fn shot_error(wizard: &mut Wizard, lang: Lang) {
    wizard.screen = Screen::Done;
    wizard.detected.installed_version = Some("0.4.6-c169".to_string());
    wizard.detected.blockers.clear();
    wizard.action = Action::Install;
    wizard.failure = Some(Failure {
        kind: ErrorKind::ServiceDidNotStart,
        detail: demo_text(
            lang,
            "служба не поднялась после запуска",
            "the service did not start after the launch",
        ),
        rolled_back: true,
    });
}

/// Удаление с подтверждением.
fn shot_uninstall_confirm(wizard: &mut Wizard, _lang: Lang) {
    wizard.screen = Screen::Welcome;
    wizard.detected.installed_version = Some("0.4.6-c169".to_string());
    wizard.detected.can_roll_back = true;
    wizard.detected.blockers.clear();
    wizard.uninstall_confirm = true;
}
