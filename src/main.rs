#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod gui;
mod models;
mod registry;
mod uac;
mod updater;

use gui::TaxUpdaterApp;

fn main() -> eframe::Result<()> {
    updater::cleanup_old_executable();

    let no_elevate = std::env::args().any(|a| a == "--no-elevate");
    let mut is_admin = uac::is_elevated();
    let mut uac_declined = false;

    if !is_admin && !no_elevate {
        match uac::relaunch_as_admin() {
            Ok(()) => {
                // Tiến trình mới với quyền Admin đang khởi chạy, thoát tiến trình hiện tại.
                return Ok(());
            }
            Err(_) => {
                // Người dùng hủy UAC hoặc lỗi nâng quyền -> mở GUI với cảnh báo rõ ràng.
                uac_declined = true;
                is_admin = uac::is_elevated();
            }
        }
    }

    let app_title = "Tax Updater - Quản lý HTKK & iTaxViewer | Tác giả: Tài Giáp";

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(app_title)
            .with_icon(std::sync::Arc::new(
                eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png"))
                    .unwrap_or_else(|_| eframe::egui::IconData::default()),
            ))
            .with_inner_size([840.0, 620.0])
            .with_min_inner_size([680.0, 500.0]),
        ..Default::default()
    };

    eframe::run_native(
        app_title,
        options,
        Box::new(move |cc| Ok(Box::new(TaxUpdaterApp::new(cc, is_admin, uac_declined)))),
    )
}
