//! Экран «Подключение»: адреса серверов и их проверка.

use eframe::egui::{RichText, TextStyle, Ui};

use crate::api::ServerCheck;
use crate::ui::strings::Msg;
use crate::ui::{theme as th, SetupApp};

/// Место под кнопку «Проверить» и зазор: поле адреса не выталкивает кнопку.
const CHECK_WIDTH: f32 = 140.0;

impl SetupApp {
    /// Экран «Подключение».
    pub fn screen_connect(&mut self, ui: &mut Ui) {
        th::label(
            ui,
            RichText::new(self.t(Msg::ConnectTitle))
                .text_style(TextStyle::Heading)
                .color(th::TEXT),
        );
        th::label(
            ui,
            RichText::new(self.t(Msg::ConnectIntro)).color(th::MUTED),
        );
        ui.add_space(8.0);

        th::card().show(ui, |ui| {
            th::full_width(ui);
            self.server_field(ui, 0, Msg::ConnectServer, Msg::ConnectHint);
            ui.add_space(16.0);
            self.server_field(ui, 1, Msg::ConnectServerSecond, Msg::ConnectDualNote);
        });
    }

    /// Поле адреса и кнопка проверки.
    fn server_field(&mut self, ui: &mut Ui, index: usize, label: Msg, hint: Msg) {
        let mut address = self.wizard.servers.get(index).cloned().unwrap_or_default();
        th::label(ui, RichText::new(self.t(label)).color(th::TEXT));
        ui.horizontal(|ui| {
            let width = (ui.available_width() - CHECK_WIDTH).max(120.0);
            let response = ui.add_sized(
                [width, 24.0],
                eframe::egui::TextEdit::singleline(&mut address)
                    .desired_width(width)
                    .hint_text("https://..."),
            );
            if response.changed() {
                self.wizard.set_server(index, &address);
            }
            let label = if self.wizard.checking {
                self.t(Msg::ConnectChecking).to_string()
            } else {
                self.t(Msg::ConnectCheck).to_string()
            };
            if th::secondary_button(ui, &label).clicked() {
                self.check_server(index);
            }
        });
        if let Some(check) = self.wizard.checks.get(index).copied().flatten() {
            let (text, color) = match check {
                ServerCheck::Ok => (self.t(Msg::ConnectOk).to_string(), th::OK),
                ServerCheck::BadAddress => (self.t(Msg::ConnectBadAddress).to_string(), th::ERR),
                ServerCheck::Unreachable => (self.t(Msg::ConnectUnreachable).to_string(), th::ERR),
                ServerCheck::NotKassentra => {
                    (self.t(Msg::ConnectNotKassentra).to_string(), th::ERR)
                }
            };
            th::label(ui, RichText::new(text).color(color).size(12.0));
        }
        th::label(ui, RichText::new(self.t(hint)).color(th::MUTED).size(12.0));
    }
}
