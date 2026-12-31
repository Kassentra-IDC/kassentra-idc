//! Первый экран: приветствие, обслуживание установленной версии, препятствия.

use eframe::egui::{RichText, Sense, TextStyle, Ui, Vec2};

use crate::api::{Action, Source};
use crate::ui::strings::Msg;
use crate::ui::{theme as th, SetupApp};

impl SetupApp {
    /// Экран «Добро пожаловать».
    pub fn screen_welcome(&mut self, ui: &mut Ui) {
        if self.pending {
            self.welcome_pending(ui);
            return;
        }
        if self.wizard.uninstall_confirm {
            self.uninstall_confirm(ui);
            return;
        }
        if self.wizard.is_blocked() {
            self.welcome_blocked(ui);
        } else if self.wizard.is_maintenance() {
            self.welcome_maintenance(ui);
        } else {
            self.welcome_intro(ui);
        }
    }

    fn welcome_intro(&mut self, ui: &mut Ui) {
        th::label(
            ui,
            RichText::new(self.t(Msg::WelcomeTitle))
                .text_style(TextStyle::Heading)
                .color(th::TEXT),
        );
        ui.add_space(10.0);
        th::card().show(ui, |ui| {
            th::full_width(ui);
            th::label(
                ui,
                RichText::new(self.t(Msg::WhatTitle))
                    .strong()
                    .color(th::TEXT),
            );
            th::label(ui, RichText::new(self.t(Msg::WhatBody)).color(th::TEXT));
        });
        ui.add_space(th::CARD_GAP);
        let steps = [
            Msg::WizardStep1,
            Msg::WizardStep2,
            Msg::WizardStep3,
            Msg::WizardStep4,
        ];
        th::card().show(ui, |ui| {
            th::full_width(ui);
            th::label(
                ui,
                RichText::new(self.t(Msg::WizardTitle))
                    .strong()
                    .color(th::TEXT),
            );
            ui.add_space(4.0);
            let rtl = self.lang.is_rtl();
            for msg in steps {
                th::row(ui, rtl, |ui| {
                    let (response, _painter) =
                        ui.allocate_painter(Vec2::splat(8.0), Sense::hover());
                    th::bullet(ui.painter(), response.rect.center(), 3.0, th::ACCENT);
                    th::label(ui, RichText::new(self.t(msg)).color(th::TEXT));
                });
            }
        });
        ui.add_space(th::CARD_GAP);
        th::label(
            ui,
            RichText::new(self.t(Msg::ServiceNote))
                .color(th::MUTED)
                .size(12.0),
        );
    }

    /// Настоящий движок ещё не подключён.
    fn welcome_pending(&mut self, ui: &mut Ui) {
        th::label(
            ui,
            RichText::new(self.t(Msg::PendingTitle))
                .text_style(TextStyle::Heading)
                .color(th::WARN),
        );
        ui.add_space(10.0);
        th::card().show(ui, |ui| {
            th::full_width(ui);
            th::label(ui, RichText::new(self.t(Msg::PendingBody)).color(th::TEXT));
        });
    }

    /// Установка на этом компьютере невозможна.
    fn welcome_blocked(&mut self, ui: &mut Ui) {
        th::label(
            ui,
            RichText::new(self.t(Msg::BlockersTitle))
                .text_style(TextStyle::Heading)
                .color(th::WARN),
        );
        ui.add_space(10.0);
        let blockers = self.wizard.visible_blockers();
        for blocker in blockers {
            let (what, do_) = crate::ui::strings::blocker(blocker, self.lang);
            th::card().show(ui, |ui| {
                th::full_width(ui);
                th::label(ui, RichText::new(self.shown(what)).strong().color(th::WARN));
                th::label(ui, RichText::new(self.shown(do_)).color(th::TEXT));
            });
            ui.add_space(th::CARD_GAP);
        }
        th::label(
            ui,
            RichText::new(self.t(Msg::ServiceNote))
                .color(th::MUTED)
                .size(12.0),
        );
    }

    /// Обслуживание уже установленной версии.
    fn welcome_maintenance(&mut self, ui: &mut Ui) {
        let version = self
            .wizard
            .detected
            .installed_version
            .clone()
            .unwrap_or_default();
        th::label(
            ui,
            RichText::new(self.t(Msg::MaintenanceTitle))
                .text_style(TextStyle::Heading)
                .color(th::TEXT),
        );
        ui.add_space(10.0);
        th::card().show(ui, |ui| {
            th::full_width(ui);
            th::label(
                ui,
                RichText::new(self.fill(Msg::MaintenanceBody, &[("version", &version)]))
                    .color(th::TEXT),
            );
            ui.add_space(4.0);
            th::label(
                ui,
                RichText::new(self.t(Msg::MaintenanceChoose)).color(th::MUTED),
            );
        });
        ui.add_space(th::CARD_GAP);

        let can_roll_back = self.wizard.detected.can_roll_back;
        let rtl = self.lang.is_rtl();
        th::row(ui, rtl, |ui| {
            if th::primary_button(ui, &self.t(Msg::MaintenanceUpdate)).clicked() {
                self.wizard.maintenance_action = Some(Action::Install);
                self.wizard.action = Action::Install;
                self.next_screen();
            }
            if can_roll_back
                && th::secondary_button(ui, &self.t(Msg::MaintenanceRollback)).clicked()
            {
                self.wizard.maintenance_action = Some(Action::RollBack);
                self.wizard.action = Action::RollBack;
                self.next_screen();
            }
            if th::secondary_button(ui, &self.t(Msg::MaintenanceUninstall)).clicked() {
                self.wizard.uninstall_confirm = true;
            }
        });
        ui.add_space(6.0);
        th::label(
            ui,
            RichText::new(self.t(Msg::ServiceNote))
                .color(th::MUTED)
                .size(12.0),
        );
    }

    /// Подтверждение удаления.
    pub fn uninstall_confirm(&mut self, ui: &mut Ui) {
        th::card().show(ui, |ui| {
            th::full_width(ui);
            th::label(
                ui,
                RichText::new(self.t(Msg::UninstallTitle))
                    .text_style(TextStyle::Heading)
                    .color(th::WARN),
            );
            th::label(
                ui,
                RichText::new(self.t(Msg::UninstallBody)).color(th::TEXT),
            );
            ui.add_space(8.0);
            let mut forget = self.wizard.uninstall_forget;
            let changed = th::checkbox(
                ui,
                forget,
                RichText::new(self.t(Msg::UninstallForget)).color(th::TEXT),
            );
            if changed != forget {
                forget = changed;
                self.wizard.uninstall_forget = forget;
            }
            ui.add_space(8.0);
            let rtl = self.lang.is_rtl();
            th::row(ui, rtl, |ui| {
                if th::primary_button(ui, &self.t(Msg::UninstallConfirm)).clicked() {
                    self.wizard.uninstall_forget = forget;
                    self.wizard.action = Action::Uninstall { forget };
                    self.wizard.maintenance_action = Some(Action::Uninstall { forget });
                    self.wizard.uninstall_confirm = false;
                    self.next_screen();
                }
                if th::secondary_button(ui, &self.t(Msg::Cancel)).clicked() {
                    self.wizard.uninstall_confirm = false;
                }
            });
        });
    }

    /// Текст источника компонента.
    pub fn source_text(&self, source: &Source) -> String {
        match source {
            Source::Bundled => self.t(Msg::CompSourceBundled).to_string(),
            Source::Url(url) => self.fill(Msg::CompSourceUrl, &[("url", url)]),
            Source::WindowsFeature => self.t(Msg::CompSourceFeature).to_string(),
        }
    }

    /// Название и описание компонента.
    pub fn component_text(&self, id: crate::api::ComponentId) -> (Msg, Msg) {
        use crate::api::ComponentId;
        match id {
            ComponentId::Service => (Msg::CompServiceName, Msg::CompServiceWhat),
            ComponentId::Adb => (Msg::CompAdbName, Msg::CompAdbWhat),
            ComponentId::Ssh => (Msg::CompSshName, Msg::CompSshWhat),
        }
    }
}
