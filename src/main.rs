#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Точка входа настольного клиента VPN Aggregator.

mod app;
mod desktop;
mod ui;

fn main() -> eframe::Result {
    desktop::launch(
        std::env::args_os().skip(1),
        "",
        || std::process::exit(desktop::install_driver_from_setup()),
        ui::run,
        desktop::instance::Key::activate,
    )
}
