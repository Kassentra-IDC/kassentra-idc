//! Фирменная тёмная тема Kassentra IDC: цвета, шрифты, карточки, свои галочки.

use std::sync::Arc;

use eframe::egui::{
    Align, Color32, CornerRadius, FontData, FontFamily, FontId, Layout, Margin, Painter, Pos2,
    Rect, Response, RichText, Sense, Shape, Stroke, Style, TextStyle, Theme, Ui, Vec2, Visuals,
    WidgetText,
};

/// Шрифт интерфейса и заголовков (Exo 2).
pub const FONT_SEMIBOLD: &[u8] = include_bytes!("../../assets/kassentra_display_semibold.ttf");
pub const FONT_BOLD: &[u8] = include_bytes!("../../assets/kassentra_display_bold.ttf");
pub const FONT_HEBREW: &[u8] = include_bytes!("../../assets/DejaVuSans-Hebrew.ttf");
/// Знак приложения.
pub const LOGO_PNG: &[u8] = include_bytes!("../../assets/kassentra-mark.png");

/// Фон окна.
pub const BG: Color32 = Color32::from_rgb(0x05, 0x0c, 0x17);
/// Мягкое свечение сверху.
pub const GLOW: Color32 = Color32::from_rgb(0x0b, 0x21, 0x40);
/// Карточка.
pub const CARD: Color32 = Color32::from_rgb(0x0b, 0x17, 0x26);
/// Приподнятая карточка.
pub const RAISED: Color32 = Color32::from_rgb(0x10, 0x20, 0x36);
/// Линии.
pub const LINE: Color32 = Color32::from_rgb(0x1b, 0x2e, 0x47);
/// Основной текст.
pub const TEXT: Color32 = Color32::from_rgb(0xea, 0xf3, 0xff);
/// Приглушённый текст.
pub const MUTED: Color32 = Color32::from_rgb(0x85, 0x99, 0xb5);
/// Акцент.
pub const ACCENT: Color32 = Color32::from_rgb(0x22, 0xd3, 0xee);
/// Второй акцент.
pub const ACCENT2: Color32 = Color32::from_rgb(0x3b, 0x82, 0xf6);
/// Текст на акценте.
pub const ON_ACCENT: Color32 = Color32::from_rgb(0x03, 0x12, 0x1f);
/// Успех.
pub const OK: Color32 = Color32::from_rgb(0x34, 0xd3, 0x99);
/// Предупреждение.
pub const WARN: Color32 = Color32::from_rgb(0xfb, 0xbf, 0x24);
/// Ошибка.
pub const ERR: Color32 = Color32::from_rgb(0xfb, 0x71, 0x85);

/// Скругление карточек.
pub const RADIUS: u8 = 18;
/// Скругление мелких элементов.
pub const RADIUS_SM: u8 = 10;
/// Зазор между карточками.
pub const CARD_GAP: f32 = 14.0;

const DISPLAY: &str = "kassentra-display";
const DISPLAY_BOLD: &str = "kassentra-display-bold";

/// Ставит фирменные шрифты и тёмную тему.
pub fn install(ctx: &eframe::egui::Context) {
    let bold_family = FontFamily::Name(DISPLAY_BOLD.into());

    let mut fonts = eframe::egui::epaint::text::FontDefinitions::empty();
    fonts.font_data.insert(
        DISPLAY.into(),
        Arc::new(FontData::from_static(FONT_SEMIBOLD)),
    );
    fonts.font_data.insert(
        DISPLAY_BOLD.into(),
        Arc::new(FontData::from_static(FONT_BOLD)),
    );
    fonts
        .families
        .insert(FontFamily::Proportional, vec![DISPLAY.into()]);
    fonts
        .families
        .insert(FontFamily::Monospace, vec![DISPLAY.into()]);
    fonts
        .families
        .insert(bold_family.clone(), vec![DISPLAY_BOLD.into()]);
    // В подмножестве DejaVu Sans оставлен только блок иврита.
    let hebrew = "dejavu-hebrew";
    fonts
        .font_data
        .insert(hebrew.into(), Arc::new(FontData::from_static(FONT_HEBREW)));
    for family in fonts.families.values_mut() {
        family.push(hebrew.into());
    }
    ctx.set_fonts(fonts);

    let mut style = Style::default();
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(15.0, FontFamily::Proportional));
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(15.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new(12.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(14.0, FontFamily::Monospace),
    );
    style
        .text_styles
        .insert(TextStyle::Heading, FontId::new(26.0, bold_family));
    style.spacing.item_spacing = Vec2::new(10.0, 8.0);
    style.spacing.button_padding = Vec2::new(16.0, 9.0);
    ctx.set_style_of(Theme::Dark, style.clone());
    ctx.set_style_of(Theme::Light, style);

    let mut visuals = Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = BG;
    visuals.extreme_bg_color = CARD;
    visuals.faint_bg_color = RAISED;
    visuals.override_text_color = Some(TEXT);
    visuals.weak_text_color = Some(MUTED);
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill = ACCENT.linear_multiply(0.25);
    visuals.selection.stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.noninteractive.bg_fill = CARD;
    visuals.widgets.noninteractive.weak_bg_fill = CARD;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, LINE);
    visuals.widgets.inactive.bg_fill = RAISED;
    visuals.widgets.inactive.weak_bg_fill = RAISED;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, LINE);
    visuals.widgets.hovered.bg_fill = RAISED;
    visuals.widgets.hovered.weak_bg_fill = RAISED;
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.active.bg_fill = RAISED;
    visuals.widgets.active.weak_bg_fill = RAISED;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.open.bg_fill = RAISED;
    visuals.widgets.open.weak_bg_fill = RAISED;
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, LINE);
    for widget in [
        &mut visuals.widgets.noninteractive,
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        widget.corner_radius = CornerRadius::same(RADIUS_SM);
    }
    // C394: buttons do not grow on hover or press, so rows (the footer line, the header) never jump.
    for w in [
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        w.expansion = 0.0;
    }
    ctx.set_visuals(visuals);
}

/// Карточка фирменного вида.
pub fn card() -> eframe::egui::Frame {
    eframe::egui::Frame::default()
        .fill(CARD)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(CornerRadius::same(RADIUS))
        .inner_margin(Margin::same(16))
}

/// Приподнятая карточка.
pub fn raised_card() -> eframe::egui::Frame {
    eframe::egui::Frame::default()
        .fill(RAISED)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(CornerRadius::same(RADIUS_SM))
        .inner_margin(Margin::same(12))
}

/// Компактная карточка: список компонентов.
pub fn compact_card() -> eframe::egui::Frame {
    eframe::egui::Frame::default()
        .fill(CARD)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(CornerRadius::same(RADIUS_SM))
        .inner_margin(Margin::same(12))
}

/// Растянуть содержимое карточки на всю ширину окна.
/// Вызывать первым в карточке: рамка берёт ширину по содержимому.
pub fn full_width(ui: &mut Ui) {
    let width = ui.available_width();
    ui.set_min_width(width);
}

/// Главная кнопка.
pub fn primary_button(ui: &mut Ui, label: &str) -> Response {
    primary_button_enabled(ui, label, true)
}

/// Главная кнопка; её можно выключить.
pub fn primary_button_enabled(ui: &mut Ui, label: &str, enabled: bool) -> Response {
    let text = if enabled { ON_ACCENT } else { MUTED };
    ui.add_enabled(
        enabled,
        eframe::egui::Button::new(RichText::new(label).color(text))
            .fill(if enabled { ACCENT } else { RAISED })
            .stroke(Stroke::new(1.0, if enabled { ACCENT } else { LINE }))
            .corner_radius(CornerRadius::same(RADIUS_SM))
            .min_size(Vec2::new(104.0, 36.0)),
    )
}

/// Простая кнопка.
pub fn secondary_button(ui: &mut Ui, label: &str) -> Response {
    secondary_button_enabled(ui, label, true)
}

/// Простая кнопка; её можно выключить.
pub fn secondary_button_enabled(ui: &mut Ui, label: &str, enabled: bool) -> Response {
    ui.add_enabled(
        enabled,
        eframe::egui::Button::new(RichText::new(label).color(if enabled { TEXT } else { MUTED }))
            .fill(RAISED)
            .stroke(Stroke::new(1.0, LINE))
            .corner_radius(CornerRadius::same(RADIUS_SM))
            .min_size(Vec2::new(104.0, 36.0)),
    )
}

/// Жирный фирменный шрифт.
pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(DISPLAY_BOLD.into()))
}

/// Кнопка без рамки, для мелких действий.
pub fn quiet_button(ui: &mut Ui, label: &str) -> Response {
    ui.add(
        eframe::egui::Button::new(RichText::new(label).color(ACCENT))
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(RADIUS_SM))
            .min_size(Vec2::new(80.0, 28.0)),
    )
}

/// Своя галочка: встроенная в egui рассчитана на другой набор шрифтов.
pub fn checkbox(ui: &mut Ui, checked: bool, label: impl Into<WidgetText>) -> bool {
    const SIZE: f32 = 18.0;
    let mut value = checked;
    ui.horizontal(|ui| {
        let (response, painter) = ui.allocate_painter(Vec2::splat(SIZE), Sense::click());
        if response.clicked() {
            value = !checked;
        }
        let rect = response.rect;
        painter.rect_filled(
            rect,
            CornerRadius::same(5),
            if checked { ACCENT } else { RAISED },
        );
        painter.rect_stroke(
            rect,
            CornerRadius::same(5),
            Stroke::new(1.5, if checked { ACCENT } else { MUTED }),
            eframe::egui::epaint::StrokeKind::Middle,
        );
        if checked {
            check_mark(&painter, rect, ON_ACCENT);
        }
        // Подпись нажимается так же, как квадратик.
        let text = eframe::egui::Label::new(label)
            .selectable(false)
            .sense(Sense::click());
        if ui.add(text).clicked() {
            value = !checked;
        }
    });
    value
}

/// Галочка двумя линиями.
pub fn check_mark(painter: &Painter, rect: Rect, color: Color32) {
    let center = rect.center();
    let step = rect.width() * 0.22;
    let stroke = Stroke::new(2.0, color);
    painter.add(Shape::line_segment(
        [
            Pos2::new(center.x - step, center.y),
            Pos2::new(center.x - step * 0.2, center.y + step * 0.8),
        ],
        stroke,
    ));
    painter.add(Shape::line_segment(
        [
            Pos2::new(center.x - step * 0.2, center.y + step * 0.8),
            Pos2::new(center.x + step, center.y - step * 0.8),
        ],
        stroke,
    ));
}

/// Точка-маркер списка.
pub fn bullet(painter: &Painter, center: Pos2, radius: f32, color: Color32) {
    painter.add(Shape::circle_filled(center, radius, color));
}

/// Строка: слева направо обычно, справа налево для иврита.
pub fn row(ui: &mut Ui, rtl: bool, add_contents: impl FnOnce(&mut Ui)) {
    if rtl {
        // C392: inside a row, so the right-to-left layout keeps the row height and does not centre in the page.
        ui.horizontal(|ui| {
            ui.with_layout(Layout::right_to_left(Align::Center), add_contents);
        });
    } else {
        ui.horizontal(add_contents);
    }
}

/// Размер файла в человеческом виде.
pub fn format_size(bytes: u64, lang: crate::ui::strings::Lang) -> String {
    use crate::ui::strings::Lang;
    let mb = bytes as f64 / (1024.0 * 1024.0);
    if mb >= 1.0 {
        match lang {
            Lang::Ru | Lang::Uk => format!("{} МБ", decimal(mb)),
            Lang::En | Lang::He => format!("{:.1} MB", mb),
            Lang::Es | Lang::PtBr | Lang::De | Lang::Fr => format!("{} MB", decimal(mb)),
        }
    } else {
        let kb = bytes as f64 / 1024.0;
        match lang {
            Lang::Ru | Lang::Uk => format!("{:.0} КБ", kb),
            _ => format!("{:.0} KB", kb),
        }
    }
}

/// Число с запятой: в русском тексте дробная часть через запятую.
fn decimal(value: f64) -> String {
    format!("{value:.1}").replace('.', ",")
}

/// C393: a label for Hebrew text. The text is already in display order (bidi::visual), so egui would wrap it from
/// the end of the sentence; here each paragraph's rows are put back from top to bottom and aligned to the right.
/// Text without Hebrew, or that fits in one row, is a plain label.
pub fn label(ui: &mut Ui, text: impl Into<eframe::egui::WidgetText>) -> eframe::egui::Response {
    let text: eframe::egui::WidgetText = text.into();
    if !text
        .text()
        .chars()
        .any(|c| ('\u{0590}'..='\u{05FF}').contains(&c))
    {
        return ui.label(text);
    }
    let width = ui.available_width();
    let galley = text.clone().into_galley(
        ui,
        Some(eframe::egui::TextWrapMode::Wrap),
        width,
        eframe::egui::TextStyle::Body,
    );
    if galley.rows.len() < 2 {
        return ui.label(text);
    }
    let mut g: eframe::egui::Galley = (*galley).clone();
    let n = g.rows.len();
    let mut start = 0;
    for i in 0..n {
        if g.rows[i].ends_with_newline || i + 1 == n {
            let ys: Vec<f32> = g.rows[start..=i].iter().map(|r| r.pos.y).collect();
            let len = ys.len();
            for (k, r) in g.rows[start..=i].iter_mut().enumerate() {
                r.pos.y = ys[len - 1 - k];
            }
            start = i + 1;
        }
    }
    for r in g.rows.iter_mut() {
        r.pos.x = (width - r.row.size.x).max(0.0);
    }
    g.rect = eframe::egui::Rect::from_min_size(
        eframe::egui::Pos2::ZERO,
        Vec2::new(width, g.rect.height()),
    );
    g.mesh_bounds = g.rect.expand(4.0);
    let (rect, response) = ui.allocate_exact_size(g.rect.size(), eframe::egui::Sense::hover());
    let color = ui.visuals().text_color();
    ui.painter().galley(rect.min, Arc::new(g), color);
    response
}
