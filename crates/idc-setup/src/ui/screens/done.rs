//! Итоговый экран: готово или ошибка.

use eframe::egui::{RichText, TextStyle, Ui};

use crate::api::Action;
use crate::ui::strings::Msg;
use crate::ui::{theme as th, SetupApp};

impl SetupApp {
    /// Итоговый экран.
    pub fn screen_done(&mut self, ui: &mut Ui) {
        if let Some(failure) = self.wizard.failure.clone() {
            self.done_error(ui, &failure);
        } else {
            self.done_ok(ui);
        }
    }

    fn done_ok(&mut self, ui: &mut Ui) {
        let (title, body) = match self.wizard.action {
            Action::Uninstall { .. } => (Msg::UninstallDoneTitle, Msg::UninstallDoneBody),
            Action::RollBack => (Msg::RollbackTitle, Msg::RollbackBody),
            _ => (Msg::DoneTitle, Msg::DoneBody),
        };
        th::label(
            ui,
            RichText::new(self.t(title))
                .text_style(TextStyle::Heading)
                .color(th::OK),
        );
        ui.add_space(10.0);
        th::card().show(ui, |ui| {
            th::full_width(ui);
            th::label(ui, RichText::new(self.t(body)).color(th::TEXT));
            if !matches!(
                self.wizard.action,
                Action::Uninstall { .. } | Action::RollBack
            ) {
                ui.add_space(8.0);
                th::label(
                    ui,
                    RichText::new(self.t(Msg::DoneNextTitle))
                        .strong()
                        .color(th::TEXT),
                );
                th::label(ui, RichText::new(self.t(Msg::DoneNextBody)).color(th::TEXT));
                th::label(
                    ui,
                    RichText::new(self.t(Msg::DoneServiceNote))
                        .color(th::MUTED)
                        .size(12.0),
                );
            }
        });
    }

    fn done_error(&mut self, ui: &mut Ui, failure: &crate::ui::state::Failure) {
        // Служба могла встать, даже если дальше что-то не сложилось.
        let partial = failure.detail.starts_with("служба установлена");
        let (title, color) = if partial {
            (self.t(Msg::ErrorPartialTitle), th::WARN)
        } else {
            (self.t(Msg::ErrorTitle), th::ERR)
        };
        th::label(
            ui,
            RichText::new(title)
                .text_style(TextStyle::Heading)
                .color(color),
        );
        ui.add_space(10.0);
        let kind_text = self.shown(crate::ui::strings::error_kind(failure.kind, self.lang));
        let detail = failure.detail.clone();
        th::card().show(ui, |ui| {
            th::full_width(ui);
            th::label(ui, RichText::new(kind_text).color(th::TEXT));
            if !detail.is_empty() {
                th::label(
                    ui,
                    RichText::new(self.fill(Msg::ErrorDetail, &[("detail", &detail)]))
                        .color(th::MUTED)
                        .size(12.0),
                );
            }
            if failure.rolled_back {
                let version = self
                    .wizard
                    .detected
                    .installed_version
                    .clone()
                    .unwrap_or_else(|| "—".to_string());
                th::label(
                    ui,
                    RichText::new(self.fill(Msg::ErrorRolledBack, &[("version", &version)]))
                        .color(th::OK)
                        .size(12.0),
                );
            }
        });
        ui.add_space(th::CARD_GAP);
        let rtl = self.lang.is_rtl();
        th::row(ui, rtl, |ui| {
            if th::primary_button(ui, &self.t(Msg::Retry)).clicked() {
                self.wizard.retry();
                self.start_install();
            }
            if th::secondary_button(ui, &self.t(Msg::OpenLog)).clicked() {
                self.show_log_path = true;
                if let Some(path) = self.engine.log_file() {
                    open_log(&path);
                }
            }
        });
        if self.show_log_path {
            let path = self
                .engine
                .log_file()
                .map(|path| path.to_string_lossy().to_string())
                .unwrap_or_else(|| "—".to_string());
            th::raised_card().show(ui, |ui| {
                th::full_width(ui);
                th::label(
                    ui,
                    RichText::new(self.fill(Msg::LogPath, &[("path", &path)]))
                        .color(th::MUTED)
                        .size(12.0),
                );
                let rtl = self.lang.is_rtl();
                th::row(ui, rtl, |ui| {
                    if th::secondary_button(ui, &self.t(Msg::Copy)).clicked() {
                        self.copy(&path);
                    }
                    self.copied_note(ui);
                });
            });
        }
    }
}

/// Открывает журнал в программе для текста; путь остаётся на экране, если она не нашлась.
fn open_log(path: &std::path::Path) {
    if path.is_file() {
        let program = if cfg!(windows) {
            "notepad.exe"
        } else {
            "xdg-open"
        };
        let _ = std::process::Command::new(program).arg(path).spawn();
    }
}
