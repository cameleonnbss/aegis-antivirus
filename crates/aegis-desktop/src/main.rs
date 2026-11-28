//! Aegis Desktop — application de bureau native.
//!
//! Le binaire ne prend aucune décision de sécurité : il affiche et pilote le
//! service local (`aegis-service`) par son API HTTP, sur la boucle locale.

#![forbid(unsafe_code)]

mod api;
mod app;
mod backend;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let port = std::env::args()
        .collect::<Vec<_>>()
        .windows(2)
        .find(|pair| pair[0] == "--port")
        .and_then(|pair| pair[1].parse::<u16>().ok())
        .unwrap_or(8787);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([940.0, 620.0])
            .with_title("Aegis"),
        ..Default::default()
    };

    eframe::run_native(
        "Aegis",
        options,
        Box::new(move |cc| Ok(Box::new(app::AegisApp::new(cc, port)))),
    )
}
