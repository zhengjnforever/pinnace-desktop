#![cfg_attr(all(target_os = "windows", not(debug_assertions)), windows_subsystem = "windows")]

mod cloudflare;
mod config;
mod discovery;
mod keymap;
mod media;
mod session;
mod ui;
mod updater;

use std::fs;
use std::sync::Arc;

use egui::{FontData, FontDefinitions, FontFamily};

use crate::config::AppConfig;
use crate::ui::PinnaceApp;

fn install_cjk_fonts(ctx: &egui::Context) {
    let candidates: &[&str] = if cfg!(target_os = "macos") {
        &[
            "/System/Library/Fonts/PingFang.ttc",
            "/System/Library/Fonts/Hiragino Sans GB.ttc",
            "/System/Library/Fonts/STHeiti Light.ttc",
            "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
        ]
    } else if cfg!(target_os = "windows") {
        &[
            "C:\\Windows\\Fonts\\msyh.ttc",
            "C:\\Windows\\Fonts\\simhei.ttf",
            "C:\\Windows\\Fonts\\simsun.ttc",
        ]
    } else {
        &[
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
        ]
    };

    for path in candidates {
        if let Ok(bytes) = fs::read(path) {
            let mut fonts = FontDefinitions::default();
            fonts.font_data.insert("cjk".to_owned(), Arc::new(FontData::from_owned(bytes)));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .push("cjk".to_owned());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("cjk".to_owned());
            ctx.set_fonts(fonts);
            tracing::info!("loaded system CJK font: {path}");
            return;
        }
    }
    tracing::warn!("no system CJK font found; Chinese characters may not render");
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--smoke-test" {
        return session::run_smoke_test(&args[2]);
    }

    let config_path = AppConfig::default_path();
    let config = AppConfig::load_or_create(&config_path)?;

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([720.0, 480.0])
            .with_title("Pinnace Desktop — 跨平台远程控制 Mac"),
        ..Default::default()
    };

    eframe::run_native(
        "Pinnace Desktop",
        options,
        Box::new(move |cc| {
            install_cjk_fonts(&cc.egui_ctx);
            Ok(Box::new(PinnaceApp::new(cc, config_path, config)))
        }),
    )
    .map_err(|e| anyhow::anyhow!("eframe exited with error: {e}"))
}
