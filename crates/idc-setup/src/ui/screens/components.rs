//! Экран «Компоненты»: что ставим, откуда, сколько весит, нужно ли согласие.

use eframe::egui::{RichText, TextStyle, Ui};

use crate::api::ComponentId;
use crate::ui::strings::Msg;
use crate::ui::{theme as th, SetupApp};

impl SetupApp {
    /// Экран «Компоненты»: заголовок и прокручиваемый список.
    pub fn screen_components(&mut self, ui: &mut Ui) {
        th::label(
            ui,
            RichText::new(self.t(Msg::ComponentsTitle))
                .text_style(TextStyle::Heading)
                .color(th::TEXT),
        );
        th::label(
            ui,
            RichText::new(self.t(Msg::ComponentsIntro)).color(th::MUTED),
        );
        ui.add_space(8.0);
        eframe::egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.components_list(ui);
            });
    }

    /// Список компонентов: прокручивается, карточки компактные.
    fn components_list(&mut self, ui: &mut Ui) {
        let components = self.wizard.detected.components.clone();
        for component in components {
            let id = component.id;
            let (name_msg, what_msg) = self.component_text(id);
            let name = self.t(name_msg).to_string();
            let what = self.t(what_msg).to_string();
            let source = self.source_text(&component.source);
            let size = component
                .size_bytes
                .map(|bytes| th::format_size(bytes, self.lang));
            let required = component.required;
            let installed = component.installed;
            let needs_admin = component.needs_admin;
            let checked = self.wizard.is_selected(id);
            let admin_warn = self.t(Msg::SshKeyAdminWarn).to_string();

            th::compact_card().show(ui, |ui| {
                th::full_width(ui);
                ui.horizontal(|ui| {
                    let value = th::checkbox(
                        ui,
                        checked,
                        RichText::new(name.clone()).strong().color(th::TEXT),
                    );
                    if value != checked {
                        self.wizard.toggle_component(id);
                        if id == ComponentId::Ssh && value {
                            ui.scroll_to_cursor(Some(eframe::egui::Align::TOP));
                        }
                    }
                    if required {
                        th::label(
                            ui,
                            RichText::new(self.t(Msg::CompRequired))
                                .color(th::ACCENT2)
                                .size(12.0),
                        );
                    }
                    if needs_admin {
                        th::label(
                            ui,
                            RichText::new(self.t(Msg::CompNeedsAdmin))
                                .color(th::WARN)
                                .size(12.0),
                        );
                    }
                    if installed {
                        th::label(
                            ui,
                            RichText::new(self.t(Msg::CompInstalled))
                                .color(th::OK)
                                .size(12.0),
                        );
                    }
                });
                th::label(ui, RichText::new(what).color(th::MUTED).size(13.0));
                if id == ComponentId::Ssh && checked {
                    th::label(
                        ui,
                        RichText::new(admin_warn.clone()).color(th::WARN).size(12.0),
                    );
                }
                ui.horizontal(|ui| {
                    th::label(ui, RichText::new(source).color(th::MUTED).size(12.0));
                    if let Some(size) = size {
                        th::label(
                            ui,
                            RichText::new(self.fill(Msg::CompSize, &[("size", &size)]))
                                .color(th::MUTED)
                                .size(12.0),
                        );
                    }
                });
                if id == ComponentId::Ssh && checked {
                    ui.add_space(4.0);
                    self.ssh_key(ui);
                    if self.shots.is_some() {
                        ui.scroll_to_cursor(Some(eframe::egui::Align::BOTTOM));
                    }
                }
                if required {
                    th::label(
                        ui,
                        RichText::new(self.t(Msg::RequiredNote))
                            .color(th::ACCENT2)
                            .size(12.0),
                    );
                }
            });
            ui.add_space(10.0);
        }
    }

    /// Закреплённый блок: согласие и итог загрузки — над подвалом.
    pub fn components_pinned(&mut self, ui: &mut Ui) {
        let total = self.wizard.selected_bytes();
        let total_text = th::format_size(total, self.lang);
        th::raised_card().show(ui, |ui| {
            th::full_width(ui);
            ui.horizontal(|ui| {
                let consent = self.wizard.consent;
                let value = th::checkbox(
                    ui,
                    consent,
                    RichText::new(self.t(if total == 0 {
                        Msg::ConsentInstall
                    } else {
                        Msg::Consent
                    }))
                    .strong()
                    .color(th::TEXT),
                );
                if value != consent {
                    self.wizard.consent = value;
                }
                ui.with_layout(
                    eframe::egui::Layout::right_to_left(eframe::egui::Align::Center),
                    |ui| {
                        th::label(
                            ui,
                            RichText::new(if total == 0 {
                                self.t(Msg::NothingToDownload)
                            } else {
                                self.fill(Msg::TotalSize, &[("size", &total_text)])
                            })
                            .color(th::MUTED)
                            .size(12.0),
                        );
                    },
                );
            });
        });
    }

    /// Поле открытого ключа приложения.
    fn ssh_key(&mut self, ui: &mut Ui) {
        let mut key = self.wizard.app_public_key.clone();
        ui.vertical(|ui| {
            th::label(
                ui,
                RichText::new(self.t(Msg::SshKeyLabel))
                    .strong()
                    .color(th::TEXT),
            );
            ui.add(
                eframe::egui::TextEdit::singleline(&mut key)
                    .desired_width(f32::INFINITY)
                    .hint_text("ssh-ed25519 AAAA..."),
            );
            th::label(
                ui,
                RichText::new(self.t(Msg::SshKeyHint))
                    .color(th::MUTED)
                    .size(12.0),
            );
        });
        self.wizard.app_public_key = key;
    }
}
