use crate::models::{
    compare_versions, InstalledToolInfo, LogEntry, LogLevel, Manifest, ToolKind, ToolManifest,
    WorkerEvent, APP_VERSION, DEFAULT_MANIFEST_URL,
};
use crate::registry::detect_installed_tool;
use crate::uac;
use crate::updater;
use eframe::egui;
use std::cmp::Ordering;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

pub struct TaxUpdaterApp {
    is_admin: bool,
    manifest_url: String,
    manifest: Option<Manifest>,
    htkk_info: InstalledToolInfo,
    itax_info: InstalledToolInfo,
    logs: Vec<LogEntry>,
    busy: bool,
    progress_stage: String,
    progress_downloaded: u64,
    progress_total: Option<u64>,
    tx: Sender<WorkerEvent>,
    rx: Receiver<WorkerEvent>,
}

impl TaxUpdaterApp {
    pub fn new(cc: &eframe::CreationContext<'_>, is_admin: bool, uac_declined: bool) -> Self {
        setup_vietnamese_fonts(&cc.egui_ctx);

        let (tx, rx) = mpsc::channel();
        let htkk_info = detect_installed_tool(ToolKind::Htkk);
        let itax_info = detect_installed_tool(ToolKind::ITaxViewer);

        let mut app = Self {
            is_admin,
            manifest_url: DEFAULT_MANIFEST_URL.to_string(),
            manifest: None,
            htkk_info,
            itax_info,
            logs: Vec::new(),
            busy: false,
            progress_stage: String::new(),
            progress_downloaded: 0,
            progress_total: None,
            tx,
            rx,
        };

        app.push_log(
            LogLevel::Info,
            format!("Khởi động Tax Updater v{APP_VERSION}."),
        );
        if is_admin {
            app.push_log(LogLevel::Success, "Đang chạy với quyền Administrator.");
        } else if uac_declined {
            app.push_log(
                LogLevel::Warning,
                "Người dùng đã từ chối nâng quyền UAC. Một số thao tác cài đặt/gỡ bỏ có thể bị từ chối truy cập.",
            );
        } else {
            app.push_log(
                LogLevel::Warning,
                "Ứng dụng chưa có quyền Administrator. Nên nâng quyền UAC trước khi cài đặt/cập nhật.",
            );
        }

        // Tự động tải manifest nếu URL đã được cấu hình (không còn placeholder)
        if !app.manifest_url.contains("<OWNER>") {
            app.spawn_fetch_manifest();
        } else {
            app.push_log(
                LogLevel::Warning,
                "URL manifest đang dùng mẫu mặc định (<OWNER>/<REPO>). Vui lòng nhập URL Raw GitHub thực tế và nhấn 'Tải Manifest'.",
            );
        }

        app
    }

    fn push_log(&mut self, level: LogLevel, message: impl Into<String>) {
        self.logs.push(LogEntry::new(level, message));
        if self.logs.len() > 1000 {
            let drain = self.logs.len() - 1000;
            self.logs.drain(0..drain);
        }
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                WorkerEvent::Log(level, msg) => self.push_log(level, msg),
                WorkerEvent::Progress {
                    downloaded,
                    total,
                    stage,
                } => {
                    self.progress_downloaded = downloaded;
                    self.progress_total = total;
                    self.progress_stage = stage;
                }
                WorkerEvent::ManifestLoaded(res) => {
                    self.busy = false;
                    self.progress_stage.clear();
                    match res {
                        Ok(m) => {
                            if compare_versions(APP_VERSION, &m.app.version) == Ordering::Less {
                                self.push_log(
                                    LogLevel::Warning,
                                    format!(
                                        "Có phiên bản Tax Updater mới: v{} (hiện tại: v{}).",
                                        m.app.version, APP_VERSION
                                    ),
                                );
                            }
                            self.manifest = Some(m);
                        }
                        Err(e) => {
                            self.push_log(LogLevel::Error, e);
                        }
                    }
                }
                WorkerEvent::InstalledRefreshed { htkk, itaxviewer } => {
                    self.htkk_info = htkk;
                    self.itax_info = itaxviewer;
                }
                WorkerEvent::TaskFinished { success, message } => {
                    self.busy = false;
                    self.progress_stage.clear();
                    self.progress_downloaded = 0;
                    self.progress_total = None;
                    self.push_log(
                        if success {
                            LogLevel::Success
                        } else {
                            LogLevel::Error
                        },
                        message,
                    );
                }
                WorkerEvent::SelfUpdateRestarting => {
                    std::process::exit(0);
                }
            }
            ctx.request_repaint();
        }
    }

    fn spawn_fetch_manifest(&mut self) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.progress_stage = "Đang tải manifest.json...".to_string();
        let url = self.manifest_url.clone();
        let tx = self.tx.clone();

        thread::spawn(move || {
            let res = updater::fetch_manifest(&url, &tx);
            let _ = tx.send(WorkerEvent::ManifestLoaded(res));
        });
    }

    fn spawn_install_tool(&mut self, kind: ToolKind, tool: ToolManifest) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.progress_stage = format!("Đang chuẩn bị cài đặt {}...", kind.display_name());
        let tx = self.tx.clone();

        thread::spawn(move || {
            let res = updater::install_or_update_tool(kind, &tool, &tx);
            let _ = tx.send(match res {
                Ok(()) => WorkerEvent::TaskFinished {
                    success: true,
                    message: format!("Hoàn tất cài đặt/cập nhật {}.", kind.display_name()),
                },
                Err(e) => WorkerEvent::TaskFinished {
                    success: false,
                    message: format!("Lỗi khi cài đặt {}: {e}", kind.display_name()),
                },
            });
        });
    }

    fn spawn_update_all(&mut self, htkk: Option<ToolManifest>, itax: Option<ToolManifest>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.progress_stage = "Đang cập nhật các công cụ...".to_string();
        let tx = self.tx.clone();

        thread::spawn(move || {
            if let Some(t) = htkk {
                if let Err(e) = updater::install_or_update_tool(ToolKind::Htkk, &t, &tx) {
                    let _ = tx.send(WorkerEvent::TaskFinished {
                        success: false,
                        message: format!("Dừng cập nhật do lỗi HTKK: {e}"),
                    });
                    return;
                }
            }
            if let Some(t) = itax {
                if let Err(e) = updater::install_or_update_tool(ToolKind::ITaxViewer, &t, &tx) {
                    let _ = tx.send(WorkerEvent::TaskFinished {
                        success: false,
                        message: format!("Lỗi khi cập nhật iTaxViewer: {e}"),
                    });
                    return;
                }
            }
            let _ = tx.send(WorkerEvent::TaskFinished {
                success: true,
                message: "Đã hoàn tất cập nhật toàn bộ công cụ.".to_string(),
            });
        });
    }

    fn spawn_uninstall_tool(&mut self, kind: ToolKind, info: InstalledToolInfo) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.progress_stage = format!("Đang gỡ cài đặt {}...", kind.display_name());
        let tx = self.tx.clone();

        thread::spawn(move || {
            let res = updater::uninstall_tool(kind, &info, &tx);
            let _ = tx.send(match res {
                Ok(()) => WorkerEvent::TaskFinished {
                    success: true,
                    message: format!("Đã hoàn tất gỡ cài đặt {}.", kind.display_name()),
                },
                Err(e) => WorkerEvent::TaskFinished {
                    success: false,
                    message: format!("Lỗi khi gỡ cài đặt {}: {e}", kind.display_name()),
                },
            });
        });
    }

    fn spawn_self_update(&mut self) {
        if self.busy {
            return;
        }
        let Some(m) = self.manifest.clone() else {
            return;
        };
        self.busy = true;
        self.progress_stage = "Đang tự cập nhật ứng dụng...".to_string();
        let tx = self.tx.clone();

        thread::spawn(move || {
            if let Err(e) = updater::perform_self_update(&m.app, &tx) {
                let _ = tx.send(WorkerEvent::TaskFinished {
                    success: false,
                    message: format!("Tự cập nhật thất bại: {e}"),
                });
            }
        });
    }

    fn refresh_local_tools(&mut self) {
        self.htkk_info = detect_installed_tool(ToolKind::Htkk);
        self.itax_info = detect_installed_tool(ToolKind::ITaxViewer);
        self.push_log(LogLevel::Info, "Đã quét lại trạng thái phần mềm trong hệ thống.");
    }
}

impl eframe::App for TaxUpdaterApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events(ctx);
        if self.busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            // Header
            ui.horizontal(|ui| {
                ui.heading("Trình Quản Lý & Cập Nhật Bộ Công Cụ Thuế");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.is_admin {
                        ui.colored_label(
                            egui::Color32::from_rgb(34, 139, 34),
                            "● Quyền Administrator",
                        );
                    } else {
                        if ui.button("Nâng quyền UAC").clicked() {
                            match uac::relaunch_as_admin() {
                                Ok(()) => std::process::exit(0),
                                Err(e) => self.push_log(LogLevel::Error, e),
                            }
                        }
                        ui.colored_label(
                            egui::Color32::from_rgb(200, 50, 50),
                            "▲ Chưa có quyền Admin",
                        );
                    }
                    ui.label(format!("Phiên bản: v{APP_VERSION}"));
                });
            });

            if !self.is_admin {
                ui.add_space(4.0);
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(65, 35, 20))
                    .inner_margin(8.0)
                    .rounding(4.0)
                    .show(ui, |ui| {
                        ui.colored_label(
                            egui::Color32::from_rgb(255, 200, 120),
                            "Cảnh báo: Ứng dụng đang chạy không có quyền Administrator. Việc cài đặt/gỡ phần mềm vào Program Files hoặc Registry có thể thất bại.",
                        );
                    });
            }

            ui.add_space(8.0);

            // Manifest URL bar
            ui.horizontal(|ui| {
                ui.label("Manifest URL:");
                let resp = ui.add_enabled(
                    !self.busy,
                    egui::TextEdit::singleline(&mut self.manifest_url)
                        .desired_width(ui.available_width() - 250.0),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    self.spawn_fetch_manifest();
                }

                if ui
                    .add_enabled(!self.busy, egui::Button::new("Tải Manifest"))
                    .clicked()
                {
                    self.spawn_fetch_manifest();
                }

                if ui
                    .add_enabled(!self.busy, egui::Button::new("Quét lại máy"))
                    .clicked()
                {
                    self.refresh_local_tools();
                }
            });

            // Self-update banner
            let self_update_version = self
                .manifest
                .as_ref()
                .filter(|m| compare_versions(APP_VERSION, &m.app.version) == Ordering::Less)
                .map(|m| m.app.version.clone());

            if let Some(new_ver) = self_update_version {
                ui.add_space(6.0);
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(25, 55, 85))
                    .inner_margin(8.0)
                    .rounding(4.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.colored_label(
                                egui::Color32::from_rgb(140, 210, 255),
                                format!(
                                    "Đã có phiên bản Tax Updater mới: v{new_ver} (hiện tại: v{APP_VERSION}).",
                                ),
                            );
                            if ui
                                .add_enabled(!self.busy, egui::Button::new("Tự cập nhật ứng dụng"))
                                .clicked()
                            {
                                self.spawn_self_update();
                            }
                        });
                    });
            }

            ui.add_space(8.0);

            // Tool cards
            let htkk_remote = self.manifest.as_ref().map(|m| m.htkk.clone());
            let itax_remote = self.manifest.as_ref().map(|m| m.itaxviewer.clone());

            let htkk_info = self.htkk_info.clone();
            let itax_info = self.itax_info.clone();

            ui.columns(2, |cols| {
                self.render_tool_card(
                    &mut cols[0],
                    ToolKind::Htkk,
                    &htkk_info,
                    htkk_remote.as_ref(),
                );
                self.render_tool_card(
                    &mut cols[1],
                    ToolKind::ITaxViewer,
                    &itax_info,
                    itax_remote.as_ref(),
                );
            });

            ui.add_space(8.0);

            // Update All & Progress
            ui.horizontal(|ui| {
                let can_update_all = !self.busy && self.manifest.is_some();
                if ui
                    .add_enabled(can_update_all, egui::Button::new("Cập nhật tất cả (HTKK + iTaxViewer)"))
                    .clicked()
                {
                    self.spawn_update_all(htkk_remote, itax_remote);
                }

                if self.busy {
                    ui.spinner();
                    ui.label(&self.progress_stage);
                }
            });

            if self.busy && !self.progress_stage.is_empty() {
                ui.add_space(4.0);
                let frac = match self.progress_total {
                    Some(t) if t > 0 => (self.progress_downloaded as f32 / t as f32).clamp(0.0, 1.0),
                    _ => 0.0,
                };
                let text = match self.progress_total {
                    Some(t) if t > 0 => format!(
                        "{:.1}% ({:.2} / {:.2} MB)",
                        frac * 100.0,
                        self.progress_downloaded as f64 / (1024.0 * 1024.0),
                        t as f64 / (1024.0 * 1024.0)
                    ),
                    _ => format!(
                        "{:.2} MB",
                        self.progress_downloaded as f64 / (1024.0 * 1024.0)
                    ),
                };
                ui.add(egui::ProgressBar::new(frac).text(text));
            }

            ui.add_space(8.0);
            ui.separator();

            // Log panel
            ui.horizontal(|ui| {
                ui.strong("Nhật ký hoạt động (Real-time Log)");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Xóa log").clicked() {
                        self.logs.clear();
                    }
                });
            });

            egui::Frame::dark_canvas(ui.style())
                .inner_margin(6.0)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for entry in &self.logs {
                                let (tag, color) = match entry.level {
                                    LogLevel::Info => ("INFO", egui::Color32::LIGHT_GRAY),
                                    LogLevel::Success => ("OK  ", egui::Color32::from_rgb(100, 220, 120)),
                                    LogLevel::Warning => ("WARN", egui::Color32::from_rgb(240, 200, 90)),
                                    LogLevel::Error => ("ERR ", egui::Color32::from_rgb(255, 110, 110)),
                                };
                                ui.horizontal_wrapped(|ui| {
                                    ui.monospace(format!("[{}] [{}]", entry.timestamp, tag));
                                    ui.colored_label(color, &entry.message);
                                });
                            }
                        });
                });
        });
    }
}

impl TaxUpdaterApp {
    fn render_tool_card(
        &mut self,
        ui: &mut egui::Ui,
        kind: ToolKind,
        installed: &InstalledToolInfo,
        remote: Option<&ToolManifest>,
    ) {
        egui::Frame::group(ui.style())
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.set_min_height(135.0);
                ui.heading(kind.display_name());
                ui.add_space(4.0);

                // Trạng thái trên máy
                let local_ver_str = match (installed.installed, installed.version.as_deref()) {
                    (true, Some(v)) => format!("Đã cài đặt: v{v}"),
                    (true, None) => "Đã cài đặt (không rõ số phiên bản)".to_string(),
                    (false, _) => "Chưa cài đặt trên máy".to_string(),
                };
                ui.label(local_ver_str);

                if let Some(dn) = &installed.display_name {
                    ui.small(format!("Tên đăng ký: {dn}"));
                }
                if let Some(loc) = &installed.install_location {
                    ui.small(format!("Thư mục: {loc}"));
                }
                if kind == ToolKind::Htkk {
                    ui.small("Tự động sao lưu & khôi phục DataFiles tại C:\\HTKK_Backup\\");
                }

                ui.add_space(4.0);

                // Trạng thái từ manifest
                if let Some(r) = remote {
                    ui.label(format!(
                        "Phiên bản mới nhất: v{} ({})",
                        r.version,
                        r.package_type.to_uppercase()
                    ));

                    let (status_text, status_color) = match (installed.installed, installed.version.as_deref()) {
                        (false, _) => ("Chưa cài đặt", egui::Color32::from_rgb(240, 180, 70)),
                        (true, Some(lv)) => match compare_versions(lv, &r.version) {
                            Ordering::Less => ("Có bản cập nhật mới", egui::Color32::from_rgb(100, 190, 255)),
                            Ordering::Equal | Ordering::Greater => {
                                ("Đã ở phiên bản mới nhất", egui::Color32::from_rgb(100, 220, 120))
                            }
                        },
                        (true, None) => ("Cần kiểm tra / cài lại", egui::Color32::from_rgb(240, 180, 70)),
                    };
                    ui.colored_label(status_color, status_text);
                } else {
                    ui.weak("Chưa có dữ liệu từ manifest.json");
                }

                ui.add_space(8.0);

                ui.horizontal(|ui| {
                    let action_label = if installed.installed {
                        "Cập nhật / Cài lại"
                    } else {
                        "Cài đặt"
                    };
                    if ui
                        .add_enabled(
                            !self.busy && remote.is_some(),
                            egui::Button::new(action_label),
                        )
                        .clicked()
                    {
                        if let Some(r) = remote {
                            self.spawn_install_tool(kind, r.clone());
                        }
                    }

                    let can_uninstall = installed.installed
                        && (installed.quiet_uninstall_string.is_some()
                            || installed.uninstall_string.is_some());
                    if ui
                        .add_enabled(!self.busy && can_uninstall, egui::Button::new("Gỡ cài đặt"))
                        .clicked()
                    {
                        self.spawn_uninstall_tool(kind, installed.clone());
                    }
                });
            });
    }
}

/// Nạp font hệ thống Windows (Segoe UI / Arial) để hiển thị đầy đủ dấu tiếng Việt.
fn setup_vietnamese_fonts(ctx: &egui::Context) {
    let candidates = [
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\tahoma.ttf",
    ];

    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert(
                "win_ui".to_owned(),
                egui::FontData::from_owned(bytes),
            );
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "win_ui".to_owned());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("win_ui".to_owned());
            ctx.set_fonts(fonts);
            break;
        }
    }
}
