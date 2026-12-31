//! Экраны мастера установки Kassentra IDC.

pub mod bidi;
pub mod screens;
pub mod state;
pub mod strings;
pub mod theme;

#[cfg(test)]
mod fontcheck;

use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

use eframe::egui::{Align, Context, FontId, Layout, RichText, Ui, Vec2};

use crate::api::{Cancel, Engine, Event, ServerCheck};

use self::screens::shots::Shots;
use self::state::{Screen, Wizard};
use self::strings::{Lang, Msg};
use self::theme as th;

/// Версия мастера.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Сборка: метка при сборке или `local`.
pub const BUILD: &str = match option_env!("IDC_SETUP_VERSION") {
    Some(value) => value,
    None => "local",
};

/// Поля слева и справа от содержимого.
const MARGIN: i8 = 28;

/// Шаги мастера.
const STEP_MSGS: [Msg; 6] = [
    Msg::StepWelcome,
    Msg::StepComponents,
    Msg::StepConnect,
    Msg::StepInstall,
    Msg::StepPairing,
    Msg::StepDone,
];

/// Мастер установки.
pub struct SetupApp {
    pub wizard: Wizard,
    pub engine: Arc<dyn Engine>,
    pub events_tx: Sender<Event>,
    pub events_rx: Receiver<Event>,
    pub checks_tx: Sender<(String, ServerCheck)>,
    pub checks_rx: Receiver<(String, ServerCheck)>,
    pub ctx: Context,
    pub lang: Lang,
    /// Открыт ли выпадающий список языков.
    pub lang_menu_open: bool,
    pub logo: Option<eframe::egui::TextureHandle>,
    pub cancel: Option<Box<dyn Cancel>>,
    /// Показать путь к журналу на экране ошибки.
    pub show_log_path: bool,
    /// До какого времени показывать «Скопировано».
    pub copied_until: f64,
    /// Режим снимков.
    pub shots: Option<Shots>,
    /// Настоящий движок ещё не подключён.
    pub pending: bool,
    /// Закрыть окно.
    close: bool,
}

impl SetupApp {
    /// Собирает приложение: шрифты, тема, знак, состояние по проверке системы.
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        engine: Arc<dyn Engine>,
        lang: Lang,
        shots: Option<Shots>,
        uninstall: bool,
    ) -> Self {
        th::install(&cc.egui_ctx);
        // Иврит без шрифта в окне не показываем.
        let lang = if lang == Lang::He && !strings::HEBREW_ENABLED {
            Lang::En
        } else {
            lang
        };
        let detected = engine.detect();
        // Движок-заглушка не сообщает ни компонентов, ни препятствий.
        let pending = detected.components.is_empty() && detected.blockers.is_empty();
        let (events_tx, events_rx) = channel();
        let (checks_tx, checks_rx) = channel();
        let logo = match image::load_from_memory(th::LOGO_PNG) {
            Ok(picture) => {
                let pixels = picture.to_rgba8();
                let size = [pixels.width() as usize, pixels.height() as usize];
                let color = eframe::egui::ColorImage::from_rgba_unmultiplied(size, pixels.as_raw());
                Some(cc.egui_ctx.load_texture(
                    "kassentra-mark",
                    color,
                    eframe::egui::TextureOptions::LINEAR,
                ))
            }
            Err(_) => None,
        };
        let mut wizard = Wizard::new(detected);
        if uninstall {
            // Сразу открыть подтверждение удаления.
            wizard.uninstall_confirm = true;
            wizard.action = crate::api::Action::Uninstall { forget: false };
            wizard.maintenance_action = Some(crate::api::Action::Uninstall { forget: false });
        }
        Self {
            wizard,
            engine,
            events_tx,
            events_rx,
            checks_tx,
            checks_rx,
            ctx: cc.egui_ctx.clone(),
            lang,
            lang_menu_open: false,
            logo,
            cancel: None,
            show_log_path: false,
            copied_until: 0.0,
            shots,
            pending,
            close: false,
        }
    }

    /// Текст для показа: для иврита порядок знаков справа налево.
    pub fn shown(&self, text: &str) -> String {
        if self.lang.is_rtl() {
            bidi::visual(text)
        } else {
            text.to_string()
        }
    }

    /// Текст по ключу с порядком показа.
    pub fn t(&self, msg: Msg) -> String {
        self.shown(strings::t(msg, self.lang))
    }

    /// Текст с подстановкой.
    pub fn fill(&self, msg: Msg, args: &[(&str, &str)]) -> String {
        self.shown(&strings::fill(msg, self.lang, args))
    }

    /// Забирает события движка: экраны никогда не ждут.
    fn pump(&mut self) {
        while let Ok(event) = self.events_rx.try_recv() {
            self.wizard.apply_event(event);
        }
        while let Ok((address, check)) = self.checks_rx.try_recv() {
            self.wizard.set_server_check(&address, check);
        }
        // Ответ проверки приходит из другого потока: без этого его не видно, пока не шевельнёшь мышью.
        if self.wizard.checking {
            self.ctx
                .request_repaint_after(std::time::Duration::from_millis(200));
        }
    }

    /// Проверка адреса сервера.
    pub fn check_server(&mut self, index: usize) {
        let Some(address) = self.wizard.servers.get(index).cloned() else {
            return;
        };
        if address.trim().is_empty() {
            return;
        }
        self.wizard.checking = true;
        let reply = self.checks_tx.clone();
        let engine = self.engine.clone();
        engine.check_server(address.trim(), reply);
    }

    /// Запуск установки: движок работает в своём потоке.
    pub fn start_install(&mut self) {
        self.wizard.prepare_install();
        let action = self.wizard.action;
        let plan = self.wizard.plan();
        let events = self.events_tx.clone();
        let ctx = self.ctx.clone();
        let engine = self.engine.clone();
        self.cancel = Some(engine.start(
            action,
            plan,
            events,
            Box::new(move || ctx.request_repaint()),
        ));
    }

    /// Отмена установки.
    pub fn cancel_install(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        self.wizard.cancel_confirm = false;
    }

    /// Копирование в буфер обмена.
    pub fn copy(&mut self, text: &str) {
        self.ctx.copy_text(text.to_string());
        self.copied_until = self.ctx.input(|input| input.time) + 2.5;
        self.ctx
            .request_repaint_after(std::time::Duration::from_millis(2600));
    }

    /// Подпись «Скопировано» рядом с кнопкой, пока не вышло время.
    pub fn copied_note(&self, ui: &mut Ui) {
        if ui.input(|input| input.time) < self.copied_until {
            th::label(ui, RichText::new(self.t(Msg::PairingCopied)).color(th::OK));
        }
    }

    /// Переход к следующему экрану.
    fn next_screen(&mut self) {
        if !self.wizard.next() {
            return;
        }
        if self.wizard.screen == Screen::Install {
            self.start_install();
        }
    }

    /// Клавиатура: Esc возвращает назад или закрывает подтверждение.
    fn handle_keys(&mut self, ui: &mut Ui) {
        if !ui
            .ctx()
            .input(|input| input.key_pressed(eframe::egui::Key::Escape))
        {
            return;
        }
        if self.lang_menu_open {
            self.lang_menu_open = false;
        } else if self.wizard.cancel_confirm {
            self.wizard.cancel_confirm = false;
        } else if self.wizard.uninstall_confirm {
            self.wizard.uninstall_confirm = false;
        } else {
            self.wizard.back();
        }
    }

    /// Закрытие окна во время установки — через то же подтверждение.
    fn handle_close_request(&mut self, ui: &mut Ui) {
        if !self.wizard.install.started || self.wizard.install.finished || self.shots.is_some() {
            return;
        }
        if ui.ctx().input(|input| input.viewport().close_requested()) {
            ui.ctx()
                .send_viewport_cmd(eframe::egui::ViewportCommand::CancelClose);
            self.wizard.cancel_confirm = true;
        }
    }

    /// Шапка: знак, название, переключатель языка.
    fn header(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if let Some(logo) = self.logo.clone() {
                ui.add(
                    eframe::egui::Image::from_texture(
                        eframe::egui::load::SizedTexture::from_handle(&logo),
                    )
                    .max_height(46.0),
                );
            }
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    th::label(
                        ui,
                        RichText::new(self.t(Msg::BrandKassentra))
                            .font(th::bold(22.0))
                            .color(th::TEXT),
                    );
                    th::label(
                        ui,
                        RichText::new(self.t(Msg::BrandIdc))
                            .font(th::bold(22.0))
                            .color(eframe::egui::Color32::from_rgb(0x25, 0xe3, 0xfd)),
                    );
                });
                th::label(
                    ui,
                    RichText::new(self.t(Msg::BrandTagline))
                        .size(11.0)
                        .color(th::MUTED),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                self.language_picker(ui);
                // C391: always in English, so anyone who cannot read the current language finds the menu.
                th::label(ui, RichText::new("Language").size(12.0).color(th::MUTED));
            });
        });
    }

    /// Шаги мастера: номер (или галочка) и подпись под ним.
    fn steps(&mut self, ui: &mut Ui) {
        let current = match self.wizard.screen {
            Screen::Welcome => 0,
            Screen::Components => 1,
            Screen::Connect => 2,
            Screen::Install => 3,
            Screen::Pairing => 4,
            // Ошибка показывается на шаге установки, а не как «Готово».
            Screen::Done if self.wizard.failure.is_some() => 3,
            Screen::Done => 5,
        };
        // Ровные колонки на всю ширину: подписи не сжимают друг друга.
        let size = Vec2::new(ui.available_width(), 42.0);
        let (response, painter) = ui.allocate_painter(size, eframe::egui::Sense::hover());
        let rect = response.rect;
        let column = rect.width() / STEP_MSGS.len() as f32;
        // C392: in Hebrew the steps run from right to left.
        let rtl = self.lang.is_rtl();
        let dir = if rtl { -1.0 } else { 1.0 };
        let center = |index: usize| {
            let slot = if rtl {
                STEP_MSGS.len() - 1 - index
            } else {
                index
            };
            eframe::egui::pos2(
                rect.left() + column * (slot as f32 + 0.5),
                rect.top() + 12.0,
            )
        };
        for (index, msg) in STEP_MSGS.iter().enumerate() {
            let passed = index < current;
            let active = index == current;
            let at = center(index);
            if index + 1 < STEP_MSGS.len() {
                let color = if passed { th::OK } else { th::LINE };
                painter.line_segment(
                    [
                        at + Vec2::new(17.0 * dir, 0.0),
                        center(index + 1) - Vec2::new(17.0 * dir, 0.0),
                    ],
                    eframe::egui::Stroke::new(1.5, color),
                );
            }
            if passed {
                painter.circle_filled(at, 11.0, th::OK);
                let mark = eframe::egui::Rect::from_center_size(at, Vec2::splat(22.0));
                th::check_mark(&painter, mark, th::BG);
            } else {
                let (fill, text) = if active {
                    (th::ACCENT, th::ON_ACCENT)
                } else {
                    (th::CARD, th::MUTED)
                };
                painter.circle_filled(at, 11.0, fill);
                painter.text(
                    at,
                    eframe::egui::Align2::CENTER_CENTER,
                    (index + 1).to_string(),
                    FontId::new(12.0, eframe::egui::FontFamily::Proportional),
                    text,
                );
            }
            painter.text(
                at + Vec2::new(0.0, 15.0),
                eframe::egui::Align2::CENTER_TOP,
                self.t(*msg),
                FontId::new(12.0, eframe::egui::FontFamily::Proportional),
                if active { th::TEXT } else { th::MUTED },
            );
        }
    }

    /// Подвал: версия слева, кнопки справа.
    fn footer(&mut self, ui: &mut Ui) {
        let version = VERSION.to_string();
        let build = BUILD.to_string();
        let left = self.fill(
            Msg::FooterVersion,
            &[("version", &version), ("build", &build)],
        );
        if self.lang.is_rtl() {
            // C392: inside a row, so the right-to-left layout keeps the row height (it took the whole panel).
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    th::label(ui, RichText::new(left).size(11.0).color(th::MUTED));
                    self.footer_buttons(ui);
                });
            });
        } else {
            ui.horizontal(|ui| {
                th::label(ui, RichText::new(left).size(11.0).color(th::MUTED));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    self.footer_buttons(ui);
                });
            });
        }
    }

    /// Кнопки подвала. Для иврита «Назад» и «Далее» меняются местами.
    fn footer_buttons(&mut self, ui: &mut Ui) {
        if self.pending {
            if th::primary_button(ui, &self.t(Msg::Close)).clicked() {
                self.close = true;
            }
            return;
        }
        match self.wizard.screen {
            Screen::Done => {
                if th::primary_button(ui, &self.t(Msg::Close)).clicked() {
                    self.close = true;
                }
            }
            Screen::Install | Screen::Pairing => {
                if th::secondary_button(ui, &self.t(Msg::Cancel)).clicked() {
                    self.wizard.cancel_confirm = true;
                }
            }
            _ => {
                if th::secondary_button(ui, &self.t(Msg::Cancel)).clicked() {
                    self.close = true;
                }
                let can_next = self.wizard.can_next();
                let next = self.t(Msg::Next);
                let can_back = self.wizard.can_back();
                let back = self.t(Msg::Back);
                if self.lang.is_rtl() {
                    if th::secondary_button_enabled(ui, &back, can_back).clicked() {
                        self.wizard.back();
                    }
                    if th::primary_button_enabled(ui, &next, can_next).clicked() {
                        self.next_screen();
                    }
                } else {
                    if th::primary_button_enabled(ui, &next, can_next).clicked() {
                        self.next_screen();
                    }
                    if th::secondary_button_enabled(ui, &back, can_back).clicked() {
                        self.wizard.back();
                    }
                }
            }
        }
    }

    /// Экран текущего шага.
    fn screen_current(&mut self, ui: &mut Ui) {
        match self.wizard.screen {
            Screen::Welcome => self.screen_welcome(ui),
            Screen::Connect => self.screen_connect(ui),
            Screen::Install => self.screen_install(ui),
            Screen::Pairing => self.screen_pairing(ui),
            Screen::Done => self.screen_done(ui),
            Screen::Components => {}
        }
    }

    /// Выпадающий выбор языка: мышь и клавиатура.
    fn language_picker(&mut self, ui: &mut Ui) {
        const MENU_WIDTH: f32 = 198.0;
        let options = Lang::selectable();
        if options.is_empty() {
            return;
        }
        let current = self.lang;
        let response = ui.add(
            eframe::egui::Button::new(
                RichText::new(bidi::visual(current.native_name())).color(th::TEXT),
            )
            .fill(th::CARD)
            .stroke(eframe::egui::Stroke::new(1.0, th::LINE))
            .corner_radius(eframe::egui::CornerRadius::same(6))
            .min_size(Vec2::new(MENU_WIDTH, 28.0)),
        );
        let rect = response.rect;
        let arrow = eframe::egui::pos2(rect.right() - 14.0, rect.center().y);
        ui.painter().add(eframe::egui::Shape::convex_polygon(
            vec![
                eframe::egui::pos2(arrow.x - 4.0, arrow.y - 2.0),
                eframe::egui::pos2(arrow.x + 4.0, arrow.y - 2.0),
                eframe::egui::pos2(arrow.x, arrow.y + 3.0),
            ],
            th::MUTED,
            eframe::egui::Stroke::NONE,
        ));
        let (enter, space, down, up, escape, tab) = ui.input(|input| {
            (
                input.key_pressed(eframe::egui::Key::Enter),
                input.key_pressed(eframe::egui::Key::Space),
                input.key_pressed(eframe::egui::Key::ArrowDown),
                input.key_pressed(eframe::egui::Key::ArrowUp),
                input.key_pressed(eframe::egui::Key::Escape),
                input.key_pressed(eframe::egui::Key::Tab),
            )
        });
        let was_open = self.lang_menu_open;
        let mut open = was_open;
        if response.clicked() {
            open = !was_open;
            response.request_focus();
        } else if !was_open && response.has_focus() && (enter || space || down || up) {
            open = true;
            response.request_focus();
        }
        if was_open {
            let index = options
                .iter()
                .position(|lang| *lang == self.lang)
                .unwrap_or(0);
            if down {
                self.lang = options[(index + 1) % options.len()];
            } else if up {
                self.lang = options[(index + options.len() - 1) % options.len()];
            }
            if escape || tab || enter || space || response.clicked() {
                open = false;
            }
        }
        if open {
            let position = eframe::egui::pos2(rect.right() - MENU_WIDTH, rect.bottom() + 4.0);
            let current_lang = self.lang;
            let mut chosen: Option<Lang> = None;
            let area = eframe::egui::Area::new(eframe::egui::Id::unique("language-menu"))
                .order(eframe::egui::Order::Foreground)
                .fixed_pos(position)
                .show(ui.ctx(), |ui| {
                    eframe::egui::Frame::default()
                        .fill(th::CARD)
                        .stroke(eframe::egui::Stroke::new(1.0, th::LINE))
                        .corner_radius(eframe::egui::CornerRadius::same(10))
                        .inner_margin(6)
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                            ui.set_min_width(MENU_WIDTH - 12.0);
                            // C392: no grow on hover (the labels jumped); hover shows as a quiet fill.
                            let widgets = &mut ui.visuals_mut().widgets;
                            for w in [&mut widgets.hovered, &mut widgets.active] {
                                w.expansion = 0.0;
                                w.bg_stroke = eframe::egui::Stroke::NONE;
                            }
                            let hover = ui.ctx().pointer_hover_pos();
                            for option in &options {
                                let selected = *option == current_lang;
                                let next = eframe::egui::Rect::from_min_size(
                                    ui.cursor().min,
                                    Vec2::new(MENU_WIDTH - 12.0, 28.0),
                                );
                                let hovered = !selected && hover.is_some_and(|p| next.contains(p));
                                let text = RichText::new(bidi::visual(option.native_name()))
                                    .color(if selected { th::ON_ACCENT } else { th::TEXT });
                                let button = eframe::egui::Button::new(text)
                                    .fill(if selected {
                                        th::ACCENT
                                    } else if hovered {
                                        th::LINE
                                    } else {
                                        th::CARD
                                    })
                                    .stroke(eframe::egui::Stroke::NONE)
                                    .corner_radius(eframe::egui::CornerRadius::same(6))
                                    .min_size(Vec2::new(MENU_WIDTH - 12.0, 28.0));
                                if ui.add(button).clicked() {
                                    chosen = Some(*option);
                                }
                            }
                        });
                });
            if let Some(option) = chosen {
                self.lang = option;
                open = false;
            }
            let pressed = ui.input(|input| {
                if input.pointer.any_pressed() {
                    input.pointer.interact_pos()
                } else {
                    None
                }
            });
            if let Some(pos) = pressed {
                if !rect.contains(pos) && !area.response.rect.contains(pos) {
                    open = false;
                }
            }
        }
        self.lang_menu_open = open;
    }
}

impl eframe::App for SetupApp {
    fn ui(&mut self, ui: &mut eframe::egui::Ui, _frame: &mut eframe::Frame) {
        self.pump();
        self.shots_step(ui);
        self.handle_keys(ui);
        self.handle_close_request(ui);
        let rtl = self.lang.is_rtl();

        eframe::egui::Panel::top("header")
            .resizable(false)
            .frame(eframe::egui::Frame::default().fill(eframe::egui::Color32::TRANSPARENT))
            .show(ui, |ui| {
                let rect = ui.max_rect();
                ui.painter().add(eframe::egui::Shape::gradient_rect(
                    eframe::egui::Rect::from_min_size(
                        rect.min,
                        eframe::egui::vec2(rect.width(), 220.0),
                    ),
                    eframe::egui::epaint::Direction::TopDown,
                    [th::GLOW, th::BG],
                ));
                eframe::egui::Frame::default()
                    .inner_margin(eframe::egui::Margin::symmetric(MARGIN, 0))
                    .show(ui, |ui| {
                        ui.add_space(12.0);
                        self.header(ui);
                        ui.add_space(6.0);
                        self.steps(ui);
                        ui.add_space(8.0);
                    });
            });

        eframe::egui::Panel::bottom("footer")
            .resizable(false)
            .frame(eframe::egui::Frame::default().fill(eframe::egui::Color32::TRANSPARENT))
            .show(ui, |ui| {
                eframe::egui::Frame::default()
                    .inner_margin(eframe::egui::Margin::symmetric(MARGIN, 0))
                    .show(ui, |ui| {
                        ui.add_space(10.0);
                        self.footer(ui);
                        ui.add_space(10.0);
                    });
            });

        // Закреплённый блок экрана компонентов: согласие, итог и ключ — над подвалом.
        let pairing = self.wizard.screen == Screen::Pairing && !self.wizard.cancel_confirm;
        if self.wizard.screen == Screen::Components || pairing {
            eframe::egui::Panel::bottom("pinned")
                .resizable(false)
                .frame(eframe::egui::Frame::default().fill(eframe::egui::Color32::TRANSPARENT))
                .show(ui, |ui| {
                    eframe::egui::Frame::default()
                        .inner_margin(eframe::egui::Margin::symmetric(MARGIN, 0))
                        .show(ui, |ui| {
                            ui.add_space(6.0);
                            if rtl {
                                ui.with_layout(Layout::top_down(Align::RIGHT), |ui| {
                                    if pairing {
                                        self.pairing_status(ui);
                                    } else {
                                        self.components_pinned(ui);
                                    }
                                });
                            } else if pairing {
                                self.pairing_status(ui);
                            } else {
                                self.components_pinned(ui);
                            }
                            ui.add_space(10.0);
                        });
                });
        }

        eframe::egui::CentralPanel::default()
            .frame(
                eframe::egui::Frame::default()
                    .fill(th::BG)
                    .inner_margin(eframe::egui::Margin::symmetric(MARGIN, 0)),
            )
            .show(ui, |ui| {
                if self.wizard.screen == Screen::Components {
                    if rtl {
                        ui.with_layout(Layout::top_down(Align::RIGHT), |ui| {
                            self.screen_components(ui);
                        });
                    } else {
                        self.screen_components(ui);
                    }
                    return;
                }
                eframe::egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if rtl {
                            ui.with_layout(Layout::top_down(Align::RIGHT), |ui| {
                                ui.add_space(6.0);
                                self.screen_current(ui);
                            });
                        } else {
                            ui.add_space(6.0);
                            self.screen_current(ui);
                        }
                    });
            });

        if self.close {
            self.close = false;
            ui.ctx()
                .send_viewport_cmd(eframe::egui::ViewportCommand::Close);
        }
    }

    fn clear_color(&self, _visuals: &eframe::egui::Visuals) -> [f32; 4] {
        th::BG.to_normalized_gamma_f32()
    }
}
