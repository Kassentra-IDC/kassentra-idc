//! Экран «Установка»: этапы, прогресс, журнал, отмена.

use eframe::egui::{Align, RichText, Shape, Stroke, TextStyle, Ui, Vec2};

use crate::api::Stage;
use crate::ui::state::StageState;
use crate::ui::strings::Msg;
use crate::ui::{theme as th, SetupApp};

/// Место под проценты справа от полосы прогресса.
const PERCENT_WIDTH: f32 = 160.0;

impl SetupApp {
    /// Экран «Установка».
    pub fn screen_install(&mut self, ui: &mut Ui) {
        if self.wizard.cancel_confirm {
            self.cancel_confirm(ui);
            return;
        }

        let title = match self.wizard.action {
            crate::api::Action::Uninstall { .. } => self.t(Msg::UninstallTitle).to_string(),
            crate::api::Action::RollBack => self.t(Msg::RollbackTitle).to_string(),
            _ => self.t(Msg::InstallTitle).to_string(),
        };
        th::label(
            ui,
            RichText::new(title)
                .text_style(TextStyle::Heading)
                .color(th::TEXT),
        );
        ui.add_space(8.0);

        let stages: Vec<Stage> = self
            .wizard
            .install
            .stages
            .iter()
            .map(|(stage, _)| *stage)
            .collect();
        th::card().show(ui, |ui| {
            th::full_width(ui);
            for stage in stages {
                let state = self.wizard.install.stage_state(stage);
                let name = self.stage_name(stage);
                let state_text = self.stage_state_text(state);
                let rtl = self.lang.is_rtl();
                th::row(ui, rtl, |ui| {
                    let (response, painter) =
                        ui.allocate_painter(Vec2::splat(18.0), eframe::egui::Sense::hover());
                    let center = response.rect.center();
                    match state {
                        StageState::Done => {
                            painter.add(Shape::circle_filled(center, 8.0, th::OK));
                            th::check_mark(&painter, response.rect, th::BG);
                        }
                        StageState::Running => {
                            painter.add(Shape::circle_filled(center, 8.0, th::ACCENT));
                        }
                        StageState::Failed => {
                            painter.add(Shape::circle_filled(center, 8.0, th::ERR));
                        }
                        StageState::Pending => {
                            painter.add(Shape::circle_stroke(
                                center,
                                8.0,
                                Stroke::new(1.0, th::LINE),
                            ));
                        }
                    }
                    th::label(ui, RichText::new(name).color(th::TEXT));
                    ui.with_layout(eframe::egui::Layout::right_to_left(Align::Center), |ui| {
                        th::label(ui, RichText::new(state_text).color(th::MUTED).size(12.0));
                    });
                });
            }
        });

        ui.add_space(th::CARD_GAP);
        let progress = self.wizard.install.progress.clamp(0.0, 1.0);
        let percent = (progress * 100.0).round() as i32;
        let progress_text = self.fill(Msg::ProgressLabel, &[("percent", &percent.to_string())]);
        // Проценты справа от полосы: на бирюзовом тёмный текст не читается.
        ui.horizontal(|ui| {
            let width = (ui.available_width() - PERCENT_WIDTH).max(120.0);
            ui.add_sized(
                [width, 18.0],
                eframe::egui::ProgressBar::new(progress).fill(th::ACCENT),
            );
            th::label(ui, RichText::new(progress_text).color(th::TEXT).size(12.0));
        });

        if let Some((what, done, total)) = self.wizard.install.download {
            let what_name = self.component_text(what).0;
            let done_text = th::format_size(done, self.lang);
            let total_text = total
                .map(|bytes| th::format_size(bytes, self.lang))
                .unwrap_or_default();
            let line = self.fill(
                Msg::DownloadLabel,
                &[("done", &done_text), ("total", &total_text)],
            );
            th::label(
                ui,
                RichText::new(format!("{}: {}", self.t(what_name), line))
                    .color(th::MUTED)
                    .size(12.0),
            );
        }

        ui.add_space(6.0);
        let open = self.wizard.log_open;
        if th::quiet_button(ui, &self.t(Msg::LogMore)).clicked() {
            self.wizard.log_open = !open;
        }
        if self.wizard.log_open {
            let logs = self.wizard.logs.clone();
            th::raised_card().show(ui, |ui| {
                th::full_width(ui);
                if logs.is_empty() {
                    th::label(ui, RichText::new("—").color(th::MUTED));
                }
                for line in logs.iter().rev().take(40) {
                    th::label(
                        ui,
                        RichText::new(self.shown(line)).color(th::MUTED).size(12.0),
                    );
                }
            });
        }
    }

    /// Подтверждение отмены установки.
    pub fn cancel_confirm(&mut self, ui: &mut Ui) {
        th::card().show(ui, |ui| {
            th::full_width(ui);
            th::label(
                ui,
                RichText::new(self.t(Msg::CancelConfirmTitle))
                    .text_style(TextStyle::Heading)
                    .color(th::WARN),
            );
            th::label(
                ui,
                RichText::new(self.t(Msg::CancelConfirmBody)).color(th::TEXT),
            );
            ui.add_space(8.0);
            let rtl = self.lang.is_rtl();
            th::row(ui, rtl, |ui| {
                if th::primary_button(ui, &self.t(Msg::CancelConfirmYes)).clicked() {
                    self.cancel_install();
                }
                if th::secondary_button(ui, &self.t(Msg::Cancel)).clicked() {
                    self.wizard.cancel_confirm = false;
                }
            });
        });
    }

    /// Название этапа.
    pub fn stage_name(&self, stage: Stage) -> String {
        let msg = match stage {
            Stage::Prepare => Msg::StagePrepare,
            Stage::Download => Msg::StageDownload,
            Stage::Install => Msg::StageInstall,
            Stage::Start => Msg::StageStart,
            Stage::Pair => Msg::StagePair,
            Stage::Verify => Msg::StageVerify,
        };
        self.t(msg)
    }

    /// Состояние этапа.
    pub fn stage_state_text(&self, state: StageState) -> String {
        let msg = match state {
            StageState::Pending => Msg::StageWaiting,
            StageState::Running => Msg::StageRunning,
            StageState::Done => Msg::StageDone,
            StageState::Failed => Msg::StageFailed,
        };
        self.t(msg)
    }
}
