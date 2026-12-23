#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;

use app::GuardApp;

fn main() -> eframe::Result<()> {
    let native_options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([980.0, 680.0])
            .with_min_inner_size([820.0, 520.0])
            .with_title("局域网 IP 防冲突"),
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    eframe::run_native(
        "局域网 IP 防冲突",
        native_options,
        Box::new(|cc| Ok(Box::new(GuardApp::new(cc)))),
    )
}
