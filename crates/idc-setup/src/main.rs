//! Мастер установки Kassentra IDC.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod api;
#[cfg(target_os = "linux")]
mod console;
mod demo;
mod engine;
mod ui;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;

use crate::api::Engine;
use crate::demo::{DemoEngine, DemoState};
use crate::ui::screens::shots::Shots;
use crate::ui::strings::Lang;
use crate::ui::SetupApp;

/// Что задали в командной строке.
struct Args {
    /// Работать на демо-движке.
    demo: bool,
    demo_state: DemoState,
    /// Язык интерфейса: из командной строки или по системе.
    lang: Lang,
    /// Каталог для снимков экранов.
    shots: Option<PathBuf>,
    /// Сразу открыть подтверждение удаления.
    uninstall: bool,
    #[cfg(target_os = "linux")]
    console: console::Options,
}

fn main() -> Result<()> {
    // Первым делом: процесс, запущенный для шага SSH, здесь же и завершается, без окна.
    let real = engine::create();
    let args = parse_args()?;
    let uninstall = args.uninstall;
    let engine = engine(&args, real);
    #[cfg(target_os = "linux")]
    if args.console.enabled() {
        console::launch(engine.as_ref(), &args.console, args.lang);
    }
    let shots = args.shots.map(Shots::build);
    let lang = args.lang;
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("Kassentra IDC Setup")
            // Имя ярлыка: по нему рабочий стол Linux находит значок.
            .with_app_id("kassentra-idc-setup")
            .with_inner_size(eframe::egui::vec2(840.0, 620.0))
            .with_min_inner_size(eframe::egui::vec2(800.0, 590.0))
            .with_resizable(true)
            .with_icon(icon_data()),
        ..Default::default()
    };

    eframe::run_native(
        "Kassentra IDC Setup",
        options,
        Box::new(move |cc| Ok(Box::new(SetupApp::new(cc, engine, lang, shots, uninstall)))),
    )
    .map_err(|error| anyhow::anyhow!("окно не открылось: {error}"))
}

/// Выбор движка: демо или настоящий.
fn engine(args: &Args, real: Box<dyn Engine>) -> Arc<dyn Engine> {
    if args.demo {
        return Arc::new(DemoEngine::new(args.demo_state, args.lang));
    }
    Arc::from(real)
}

/// Разбор командной строки.
fn parse_args() -> Result<Args> {
    let mut args = Args {
        demo: false,
        demo_state: DemoState::Fresh,
        lang: Lang::detect(),
        shots: None,
        uninstall: false,
        #[cfg(target_os = "linux")]
        console: Default::default(),
    };
    let mut rest = std::env::args().skip(1);
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--demo" => {
                args.demo = true;
            }
            "--demo-state" => {
                let value = rest
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--demo-state требует значения"))?;
                args.demo_state = DemoState::parse(&value).ok_or_else(|| {
                    anyhow::anyhow!(
                        "неизвестное состояние демо: {value} (fresh, installed, blocked, fail)"
                    )
                })?;
                args.demo = true;
            }
            "--lang" => {
                let value = rest
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--lang требует значения"))?;
                args.lang = Lang::from_code(&value).ok_or_else(|| {
                    anyhow::anyhow!("неизвестный язык: {value} (ru, en, uk, es, pt-BR, de, fr, he)")
                })?;
            }
            "--shots" => {
                let value = rest
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--shots требует каталога"))?;
                args.shots = Some(PathBuf::from(value));
                args.demo = true;
            }
            #[cfg(target_os = "linux")]
            "--console" => args.console.force = true,
            #[cfg(target_os = "linux")]
            "--yes" => args.console.yes = true,
            #[cfg(target_os = "linux")]
            "--server" => args
                .console
                .servers
                .push(rest.next().ok_or_else(|| anyhow::anyhow!("--server URL"))?),
            #[cfg(target_os = "linux")]
            "--with-adb" => args.console.adb = true,
            #[cfg(target_os = "linux")]
            "--rollback" => args.console.rollback = true,
            #[cfg(target_os = "linux")]
            "--forget" => args.console.forget = true,
            "--uninstall" => {
                #[cfg(target_os = "linux")]
                {
                    args.console.uninstall = true;
                }
                args.uninstall = true;
            }
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            other => return Err(anyhow::anyhow!("неизвестный аргумент: {other}")),
        }
    }
    Ok(args)
}

/// Подсказка по ключам.
fn print_help() {
    println!("Kassentra IDC Setup");
    #[cfg(target_os = "linux")]
    println!("  --console\n  --yes --server URL [--server URL] [--with-adb]\n  --uninstall [--forget] --yes\n  --rollback --yes");
    println!("  --demo                 работать на демо-движке");
    println!("  --demo-state STATE     fresh | installed | blocked | fail");
    println!("  --lang ru|en|uk|es|pt-BR|de|fr|he  язык интерфейса (по умолчанию — язык системы)");
    println!("  --shots DIR            показать все экраны и сохранить PNG, затем выйти");
    println!("  --uninstall            сразу открыть подтверждение удаления");
}

/// Знак окна из логотипа.
fn icon_data() -> Arc<eframe::egui::IconData> {
    let Some(picture) = image::load_from_memory(ui::theme::LOGO_PNG).ok() else {
        return Arc::new(eframe::egui::IconData::default());
    };
    let pixels = picture.to_rgba8();
    let (width, height) = pixels.dimensions();
    if width == 0 || height == 0 {
        return Arc::new(eframe::egui::IconData::default());
    }
    let target = 64u32;
    let scaled_height = ((height as f64 * target as f64 / width as f64).round() as u32).max(1);
    let scaled = image::imageops::resize(
        &pixels,
        target,
        scaled_height,
        image::imageops::FilterType::Triangle,
    );
    // размеры знака должны быть кратны четырём
    let pad_width = target.div_ceil(4) * 4;
    let pad_height = scaled_height.div_ceil(4) * 4;
    let mut canvas = image::RgbaImage::new(pad_width, pad_height);
    let offset_x = (pad_width - target) / 2;
    let offset_y = (pad_height - scaled_height) / 2;
    for (x, y, pixel) in scaled.enumerate_pixels() {
        canvas.put_pixel(x + offset_x, y + offset_y, *pixel);
    }
    Arc::new(eframe::egui::IconData {
        rgba: canvas.into_raw(),
        width: pad_width,
        height: pad_height,
    })
}
