//! Экран «Привязка»: короткий код для приложения и запасной путь через страницу владельца.

use eframe::egui::{Align2, FontId, RichText, Sense, Shape, Stroke, TextStyle, Ui, Vec2};

use crate::ui::strings::Msg;
use crate::ui::{theme as th, SetupApp};

/// Сколько групп в строке кода.
const GROUPS_PER_ROW: usize = 4;

/// Знаков в одной группе кода.
const GROUP_LEN: usize = 4;

impl SetupApp {
    /// Экран «Привязка».
    pub fn screen_pairing(&mut self, ui: &mut Ui) {
        if self.wizard.cancel_confirm {
            self.cancel_confirm(ui);
            return;
        }
        th::label(
            ui,
            RichText::new(self.t(Msg::PairingTitle))
                .text_style(TextStyle::Heading)
                .color(th::TEXT),
        );
        th::label(
            ui,
            RichText::new(self.t(Msg::PairingIntro)).color(th::MUTED),
        );
        ui.add_space(th::CARD_GAP);

        th::card().show(ui, |ui| {
            th::full_width(ui);
            match self.wizard.pairing_code.clone() {
                Some(code) => {
                    th::label(
                        ui,
                        RichText::new(self.t(Msg::PairingCodeLabel))
                            .color(th::MUTED)
                            .size(12.0),
                    );
                    ui.add_space(4.0);
                    self.code_groups(ui, &code.short);
                }
                None => {
                    th::label(
                        ui,
                        RichText::new(self.t(Msg::PairingAutoNote)).color(th::MUTED),
                    );
                }
            }
            ui.add_space(th::CARD_GAP);
            self.pairing_steps(ui);
        });
        if let Some(code) = self.wizard.pairing_code.clone() {
            ui.add_space(th::CARD_GAP);
            th::card().show(ui, |ui| {
                th::full_width(ui);
                let text = match self.owner_url() {
                    Some(url) => self.fill(Msg::PairingOwnerStep, &[("url", &url)]),
                    None => self.fill(Msg::PairingOwnerStep, &[("url", "/owner")]),
                };
                th::label(ui, RichText::new(text).color(th::MUTED).size(13.0));
                ui.add_space(8.0);
                self.pairing_buttons(ui, &code.full);
            });
        }
    }

    /// Закреплённая строка над подвалом: что происходит сейчас и кого ещё ждём.
    pub fn pairing_status(&mut self, ui: &mut Ui) {
        let servers = self.wizard.pairing_servers.clone();
        let done = servers.iter().filter(|(_, ok)| *ok).count().to_string();
        let total = servers.len().max(1).to_string();
        th::raised_card().show(ui, |ui| {
            th::full_width(ui);
            ui.horizontal(|ui| {
                ui.add(eframe::egui::Spinner::new().size(22.0).color(th::ACCENT));
                ui.add_space(4.0);
                let (text, color) = if self.wizard.paired {
                    (self.t(Msg::PairingPaired).to_string(), th::OK)
                } else {
                    let args = [("done", done.as_str()), ("total", total.as_str())];
                    (self.fill(Msg::PairingWaiting, &args), th::TEXT)
                };
                th::label(ui, RichText::new(text).font(th::bold(17.0)).color(color));
            });
            if servers.len() > 1 && !self.wizard.paired {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 18.0;
                    for (host, ok) in &servers {
                        let (msg, color) = if *ok {
                            (Msg::PairingServerDone, th::OK)
                        } else {
                            (Msg::PairingServerWait, th::WARN)
                        };
                        let text = self.fill(msg, &[("server", host)]);
                        th::label(ui, RichText::new(text).color(color).size(13.0));
                    }
                });
            }
        });
    }

    /// Кнопки: открыть страницу владельца и скопировать код.
    fn pairing_buttons(&mut self, ui: &mut Ui, code: &str) {
        let url = self.owner_url();
        let rtl = self.lang.is_rtl();
        th::row(ui, rtl, |ui| {
            if let Some(url) = url.clone() {
                if th::secondary_button(ui, &self.t(Msg::PairingOpenBrowser)).clicked() {
                    ui.ctx().open_url(eframe::egui::OpenUrl::same_tab(url));
                }
            }
            if th::secondary_button(ui, &self.t(Msg::PairingCopy)).clicked() {
                // Код копируется без пробелов: так его вставляют в форму.
                self.copy(&code.replace(' ', ""));
            }
            self.copied_note(ui);
        });
    }

    /// Шаги привязки в приложении на телефоне.
    fn pairing_steps(&mut self, ui: &mut Ui) {
        let steps = [
            self.t(Msg::PairingStep1).to_string(),
            self.t(Msg::PairingStep2).to_string(),
            self.t(Msg::PairingStep3).to_string(),
        ];
        let rtl = self.lang.is_rtl();
        for (index, text) in steps.into_iter().enumerate() {
            th::row(ui, rtl, |ui| {
                let (response, painter) = ui.allocate_painter(Vec2::splat(18.0), Sense::hover());
                painter.add(Shape::circle_stroke(
                    response.rect.center(),
                    8.0,
                    Stroke::new(1.0, th::ACCENT),
                ));
                painter.text(
                    response.rect.center(),
                    Align2::CENTER_CENTER,
                    (index + 1).to_string(),
                    FontId::new(11.0, eframe::egui::FontFamily::Proportional),
                    th::ACCENT,
                );
                th::label(ui, RichText::new(text).color(th::TEXT));
            });
        }
        ui.add_space(6.0);
        th::label(
            ui,
            RichText::new(self.t(Msg::PairingAutoNote))
                .color(th::MUTED)
                .size(12.0),
        );
    }

    /// Адрес страницы владельца: <сервер>/owner.
    fn owner_url(&self) -> Option<String> {
        let address = self
            .wizard
            .servers
            .iter()
            .map(|server| server.trim())
            .find(|server| !server.is_empty())?;
        Some(format!(
            "{}/owner",
            crate::ui::state::Wizard::normalize(address)
        ))
    }

    /// Код группами по четыре знака.
    fn code_groups(&mut self, ui: &mut Ui, code: &str) {
        for row in code_groups(code).chunks(GROUPS_PER_ROW) {
            ui.horizontal(|ui| {
                for group in row {
                    self.code_group(ui, group);
                }
            });
        }
    }

    /// Одна группа кода в рамке.
    fn code_group(&mut self, ui: &mut Ui, group: &str) {
        let (response, painter) = ui.allocate_painter(Vec2::new(112.0, 46.0), Sense::hover());
        let rect = response.rect;
        painter.add(Shape::rect_filled(
            rect,
            eframe::egui::CornerRadius::same(th::RADIUS_SM),
            th::RAISED,
        ));
        painter.add(Shape::rect_stroke(
            rect,
            eframe::egui::CornerRadius::same(th::RADIUS_SM),
            Stroke::new(1.0, th::LINE),
            eframe::egui::epaint::StrokeKind::Middle,
        ));
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            group.to_string(),
            FontId::new(28.0, eframe::egui::FontFamily::Proportional),
            th::TEXT,
        );
    }
}

/// Код привязки группами по четыре знака: без пробелов и переносов.
pub fn code_groups(code: &str) -> Vec<String> {
    let chars: Vec<char> = code
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect();
    chars
        .chunks(GROUP_LEN)
        .map(|chunk| chunk.iter().collect())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_splits_into_groups_of_four() {
        let groups = code_groups("48219053a1b2c3d4e5f60718293a4b5c");
        assert_eq!(groups.len(), 8);
        assert_eq!(groups[0], "4821");
        assert_eq!(groups[7], "4b5c");
    }

    #[test]
    fn code_ignores_spaces_and_dashes() {
        let groups = code_groups("4821 9053-11aa");
        assert_eq!(groups, vec!["4821", "9053", "11aa"]);
    }
}
