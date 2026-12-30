use crate::models::{
    compare_versions, GdtDirectConfirm, GdtToolInfo, InstallOptions, InstalledToolInfo, LogEntry,
    LogLevel, Manifest, PendingToolAction, PendingToolActionKind, RunningProcessInfo, ToolKind,
    ToolManifest, WorkerEvent, APP_VERSION, DEFAULT_MANIFEST_URL,
};
use crate::registry::detect_installed_tool;
use crate::uac;
use crate::updater::{self, InstallOutcome, ToolOpError};
use eframe::egui;
use std::cmp::Ordering;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

pub struct TaxUpdaterApp {
    is_admin: bool,
    auto_started: bool,
    header_icon: Option<egui::TextureHandle>,
    manifest: Option<Manifest>,
    gdt_tools: Vec<GdtToolInfo>,
    gdt_status_message: Option<(bool, String)>,
    pending_gdt_confirm: Option<GdtDirectConfirm>,
    htkk_info: InstalledToolInfo,
    itax_info: InstalledToolInfo,
    pending_htkk_confirm: Option<(PendingToolAction, String)>,
    pending_running_confirm: Option<(PendingToolAction, String, Vec<RunningProcessInfo>)>,
    pending_auth_confirm: Option<(PendingToolAction, String, String, String)>,
    reboot_required_message: Option<String>,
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

        let header_icon = load_header_icon(&cc.egui_ctx);
        let (tx, rx) = mpsc::channel();

        let mut app = Self {
            is_admin,
            auto_started: false,
            header_icon,
            manifest: None,
            gdt_tools: Vec::new(),
            gdt_status_message: None,
            pending_gdt_confirm: None,
            htkk_info: InstalledToolInfo::default(),
            itax_info: InstalledToolInfo::default(),
            pending_htkk_confirm: None,
            pending_running_confirm: None,
            pending_auth_confirm: None,
            reboot_required_message: None,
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
                "Người dùng đã từ chối nâng quyền UAC. Các thao tác cài đặt, tạo thư mục staging an toàn hoặc gỡ bỏ có thể bị từ chối truy cập.",
            );
        } else {
            app.push_log(
                LogLevel::Warning,
                "Ứng dụng chưa có quyền Administrator. Nên nâng quyền UAC trước khi cài đặt/cập nhật.",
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

    fn clear_busy(&mut self) {
        self.busy = false;
        self.progress_stage.clear();
        self.progress_downloaded = 0;
        self.progress_total = None;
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
                            self.push_log(
                                LogLevel::Warning,
                                format!("Không thể tải manifest từ GitHub ({e}). Vẫn giữ kết quả quét cục bộ trên máy."),
                            );
                        }
                    }
                }
                WorkerEvent::GdtCheckFinished(res) => {
                    self.clear_busy();
                    match res {
                        Ok(tools) => self.handle_gdt_check_result(tools),
                        Err(e) => {
                            let msg = format!("Kiểm tra từ Cổng Thuế thất bại: {e}");
                            self.gdt_status_message = Some((false, msg.clone()));
                            self.push_log(LogLevel::Error, msg);
                        }
                    }
                }
                WorkerEvent::InstalledRefreshed { htkk, itaxviewer } => {
                    self.htkk_info = htkk;
                    self.itax_info = itaxviewer;
                }
                WorkerEvent::ToolProcessesRunning {
                    action,
                    tool_name,
                    processes,
                } => {
                    self.clear_busy();
                    self.pending_running_confirm = Some((action, tool_name, processes));
                }
                WorkerEvent::HtkkDataFilesMissing {
                    action,
                    checked_paths,
                } => {
                    self.clear_busy();
                    self.pending_htkk_confirm = Some((action, checked_paths));
                }
                WorkerEvent::AuthenticodeConfirmNeeded {
                    action,
                    tool_name,
                    file_path,
                    detail,
                } => {
                    self.clear_busy();
                    self.pending_auth_confirm = Some((action, tool_name, file_path, detail));
                }
                WorkerEvent::TaskFinished {
                    level,
                    message,
                    reboot_required,
                } => {
                    self.clear_busy();
                    if reboot_required {
                        self.reboot_required_message = Some(message.clone());
                    }
                    self.push_log(level, message);
                    self.refresh_local_tools();
                }
                WorkerEvent::SelfUpdateRestarting => {
                    std::process::exit(0);
                }
            }
            ctx.request_repaint();
        }
    }

    fn spawn_startup_scan_and_manifest(&mut self) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.progress_stage = "Đang quét phần mềm trên máy & kiểm tra cập nhật...".to_string();
        let tx = self.tx.clone();

        thread::spawn(move || {
            let _ = tx.send(WorkerEvent::Log(
                LogLevel::Info,
                "Đang quét trạng thái HTKK và iTaxViewer trên máy...".to_string(),
            ));

            let htkk = detect_installed_tool(ToolKind::Htkk);
            let itaxviewer = detect_installed_tool(ToolKind::ITaxViewer);

            for (kind, info) in [
                (ToolKind::Htkk, &htkk),
                (ToolKind::ITaxViewer, &itaxviewer),
            ] {
                let name = kind.display_name();
                if info.installed {
                    let ver = info
                        .version
                        .as_deref()
                        .map(|v| format!("v{v}"))
                        .unwrap_or_else(|| "không rõ phiên bản".to_string());
                    let source = info
                        .detection_source
                        .as_deref()
                        .unwrap_or("Không rõ nguồn");
                    let path = info
                        .install_location
                        .as_deref()
                        .unwrap_or("Không rõ đường dẫn");
                    let _ = tx.send(WorkerEvent::Log(
                        LogLevel::Success,
                        format!("[Quét hệ thống] {name} ({ver}) — Nguồn: {source} — Đường dẫn: {path}"),
                    ));
                } else {
                    let _ = tx.send(WorkerEvent::Log(
                        LogLevel::Info,
                        format!("[Quét hệ thống] {name}: Không tìm thấy trong Registry hoặc thư mục cài đặt."),
                    ));
                }
            }

            let _ = tx.send(WorkerEvent::InstalledRefreshed { htkk, itaxviewer });

            let res = updater::fetch_manifest(DEFAULT_MANIFEST_URL, &tx);
            let _ = tx.send(WorkerEvent::ManifestLoaded(res));
        });
    }

    fn spawn_check_gdt_portal(&mut self) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.gdt_status_message = None;
        self.progress_stage = "Đang kiểm tra phiên bản từ Cổng Dịch vụ công Thuế...".to_string();
        let tx = self.tx.clone();

        thread::spawn(move || {
            let res = updater::check_gdt_portal(&tx);
            let _ = tx.send(WorkerEvent::GdtCheckFinished(res));
        });
    }

    fn gdt_tool_matches_manifest(&self, gdt: &GdtToolInfo) -> Option<ToolManifest> {
        let mt = self.manifest.as_ref().map(|m| match gdt.kind {
            ToolKind::Htkk => &m.htkk,
            ToolKind::ITaxViewer => &m.itaxviewer,
        })?;
        if mt
            .download_url
            .trim()
            .eq_ignore_ascii_case(gdt.download_url.trim())
            && updater::is_valid_real_sha256(&mt.sha256)
        {
            Some(mt.clone())
        } else {
            None
        }
    }

    /// Chỉ báo kết quả quét Cổng Thuế lên log và từng thẻ HTKK / iTaxViewer —
    /// TUYỆT ĐỐI không tự động khởi chạy tải/cài đặt hoặc bật popup ép cài.
    fn handle_gdt_check_result(&mut self, tools: Vec<GdtToolInfo>) {
        self.gdt_tools = tools.clone();
        self.pending_gdt_confirm = None;

        let mut all_up_to_date = true;
        let mut has_unmanifested_newer = false;
        let mut summary_parts: Vec<String> = Vec::new();

        for gdt in &tools {
            let name = gdt.kind.display_name();
            let local_info = match gdt.kind {
                ToolKind::Htkk => &self.htkk_info,
                ToolKind::ITaxViewer => &self.itax_info,
            };
            let local_installed = local_info.installed;
            let local_version = local_info.version.clone();
            let matches_manifest = self.gdt_tool_matches_manifest(gdt).is_some();

            let up_to_date_on_machine = local_installed
                && local_version
                    .as_deref()
                    .map(|lv| compare_versions(lv, &gdt.version) != Ordering::Less)
                    .unwrap_or(false);

            if up_to_date_on_machine {
                let lv = local_version.as_deref().unwrap_or("");
                self.push_log(
                    LogLevel::Success,
                    format!(
                        "[Cổng Thuế] {name}: Đã ở phiên bản mới nhất trên Cổng Thuế (trên máy: v{lv}, Cổng Thuế: v{}).",
                        gdt.version
                    ),
                );
                summary_parts.push(format!("{name}: mới nhất (v{})", gdt.version));
                continue;
            }

            all_up_to_date = false;

            if matches_manifest {
                self.push_log(
                    LogLevel::Info,
                    format!(
                        "[Cổng Thuế] {name} v{} khớp URL & SHA-256 trên manifest.json. Bấm nút cài trên thẻ {name} nếu muốn cập nhật.",
                        gdt.version
                    ),
                );
                summary_parts.push(format!("{name}: v{} (khớp manifest)", gdt.version));
            } else {
                has_unmanifested_newer = true;
                self.push_log(
                    LogLevel::Warning,
                    format!(
                        "[Cổng Thuế] Phát hiện {name} v{} mới hơn chưa có SHA-256 trên manifest.json. Bấm 'Cài từ Cổng Thuế' trên thẻ {name} để xác nhận cài trực tiếp.",
                        gdt.version
                    ),
                );
                summary_parts.push(format!("{name}: v{} (chưa có trên manifest)", gdt.version));
            }
        }

        if all_up_to_date && !tools.is_empty() {
            self.gdt_status_message = Some((
                true,
                "Đã ở phiên bản mới nhất trên Cổng Thuế.".to_string(),
            ));
        } else if !summary_parts.is_empty() {
            self.gdt_status_message = Some((
                !has_unmanifested_newer,
                format!(
                    "Kết quả Cổng Thuế: {}. Bấm nút trên từng thẻ để cài đặt.",
                    summary_parts.join(" | ")
                ),
            ));
        }
    }

    fn dispatch_pending_action(&mut self, action: PendingToolAction) {
        if self.busy {
            return;
        }
        let opts = action.options;
        match action.kind {
            PendingToolActionKind::InstallOrUpdate {
                htkk,
                itaxviewer_after,
            } => self.spawn_update_all_with_opts(Some(htkk), itaxviewer_after, opts),
            PendingToolActionKind::InstallManifestSingle { kind, tool } => {
                self.spawn_install_tool_with_opts(kind, tool, opts)
            }
            PendingToolActionKind::InstallDirectFromGdt(gdt) => {
                self.spawn_install_direct_from_gdt(gdt, opts)
            }
            PendingToolActionKind::Uninstall { kind, info } => {
                self.spawn_uninstall_tool_with_opts(kind, info, opts)
            }
        }
    }

    fn handle_tool_op_error(
        tx: &Sender<WorkerEvent>,
        action: PendingToolAction,
        tool_name: &str,
        err: ToolOpError,
        context_prefix: &str,
    ) {
        match err {
            ToolOpError::RunningProcesses { processes } => {
                let _ = tx.send(WorkerEvent::ToolProcessesRunning {
                    action,
                    tool_name: tool_name.to_string(),
                    processes,
                });
            }
            ToolOpError::MissingHtkkDataFiles { checked_paths } => {
                let _ = tx.send(WorkerEvent::HtkkDataFilesMissing {
                    action,
                    checked_paths,
                });
            }
            ToolOpError::AuthenticodeWarning { file_path, detail } => {
                let _ = tx.send(WorkerEvent::AuthenticodeConfirmNeeded {
                    action,
                    tool_name: tool_name.to_string(),
                    file_path,
                    detail,
                });
            }
            ToolOpError::UserCancelled { message, .. } => {
                let _ = tx.send(WorkerEvent::TaskFinished {
                    level: LogLevel::Warning,
                    message,
                    reboot_required: false,
                });
            }
            ToolOpError::Failed(e) => {
                let _ = tx.send(WorkerEvent::TaskFinished {
                    level: LogLevel::Error,
                    message: format!("{context_prefix}: {e}"),
                    reboot_required: false,
                });
            }
        }
    }

    fn spawn_install_direct_from_gdt(&mut self, gdt: GdtToolInfo, opts: InstallOptions) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.progress_stage = format!(
            "Đang chuẩn bị cài trực tiếp {} v{} từ Cổng Thuế...",
            gdt.kind.display_name(),
            gdt.version
        );
        let tx = self.tx.clone();

        thread::spawn(move || {
            let action = PendingToolAction {
                kind: PendingToolActionKind::InstallDirectFromGdt(gdt.clone()),
                options: opts,
            };
            match updater::install_direct_from_gdt_with_options(&gdt, opts, &tx) {
                Ok(InstallOutcome::Verified { installed_version }) => {
                    let _ = tx.send(WorkerEvent::TaskFinished {
                        level: LogLevel::Success,
                        message: format!(
                            "Hoàn tất cài đặt trực tiếp {} v{installed_version} từ Cổng Thuế (đã xác minh phiên bản).",
                            gdt.kind.display_name(),
                        ),
                        reboot_required: false,
                    });
                }
                Ok(InstallOutcome::RebootRequired { message, .. }) => {
                    let _ = tx.send(WorkerEvent::TaskFinished {
                        level: LogLevel::Warning,
                        message,
                        reboot_required: true,
                    });
                }
                Ok(InstallOutcome::Unverified { message }) => {
                    let _ = tx.send(WorkerEvent::TaskFinished {
                        level: LogLevel::Warning,
                        message,
                        reboot_required: false,
                    });
                }
                Err(err) => {
                    let prefix = format!(
                        "Lỗi khi cài đặt trực tiếp {} v{} từ Cổng Thuế",
                        gdt.kind.display_name(),
                        gdt.version
                    );
                    Self::handle_tool_op_error(&tx, action, gdt.kind.display_name(), err, &prefix);
                }
            }
        });
    }

    fn spawn_install_tool(&mut self, kind: ToolKind, tool: ToolManifest) {
        self.spawn_install_tool_with_opts(kind, tool, InstallOptions::default());
    }

    fn spawn_install_tool_with_opts(
        &mut self,
        kind: ToolKind,
        tool: ToolManifest,
        opts: InstallOptions,
    ) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.progress_stage = format!("Đang chuẩn bị cài đặt {}...", kind.display_name());
        let tx = self.tx.clone();

        thread::spawn(move || {
            let action = PendingToolAction {
                kind: PendingToolActionKind::InstallManifestSingle {
                    kind,
                    tool: tool.clone(),
                },
                options: opts,
            };
            match updater::install_or_update_tool_with_options(kind, &tool, opts, &tx) {
                Ok(InstallOutcome::Verified { installed_version }) => {
                    let _ = tx.send(WorkerEvent::TaskFinished {
                        level: LogLevel::Success,
                        message: format!(
                            "Hoàn tất cài đặt/cập nhật {} v{installed_version} (đã xác minh phiên bản).",
                            kind.display_name()
                        ),
                        reboot_required: false,
                    });
                }
                Ok(InstallOutcome::RebootRequired { message, .. }) => {
                    let _ = tx.send(WorkerEvent::TaskFinished {
                        level: LogLevel::Warning,
                        message,
                        reboot_required: true,
                    });
                }
                Ok(InstallOutcome::Unverified { message }) => {
                    let _ = tx.send(WorkerEvent::TaskFinished {
                        level: LogLevel::Warning,
                        message,
                        reboot_required: false,
                    });
                }
                Err(err) => {
                    let prefix = format!("Lỗi khi cài đặt {}", kind.display_name());
                    Self::handle_tool_op_error(&tx, action, kind.display_name(), err, &prefix);
                }
            }
        });
    }

    fn spawn_update_all(&mut self, htkk: Option<ToolManifest>, itax: Option<ToolManifest>) {
        self.spawn_update_all_with_opts(htkk, itax, InstallOptions::default());
    }

    fn spawn_update_all_with_opts(
        &mut self,
        htkk: Option<ToolManifest>,
        itax: Option<ToolManifest>,
        opts: InstallOptions,
    ) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.progress_stage = "Đang cập nhật các công cụ...".to_string();
        let tx = self.tx.clone();

        thread::spawn(move || {
            let mut warnings: Vec<String> = Vec::new();
            let mut any_reboot = false;

            if let Some(t) = htkk {
                let action = PendingToolAction {
                    kind: PendingToolActionKind::InstallOrUpdate {
                        htkk: t.clone(),
                        itaxviewer_after: itax.clone(),
                    },
                    options: opts,
                };
                match updater::install_or_update_tool_with_options(ToolKind::Htkk, &t, opts, &tx) {
                    Ok(InstallOutcome::Verified { .. }) => {}
                    Ok(InstallOutcome::RebootRequired { message, .. }) => {
                        any_reboot = true;
                        warnings.push(message);
                    }
                    Ok(InstallOutcome::Unverified { message }) => {
                        warnings.push(message);
                    }
                    Err(err) => {
                        Self::handle_tool_op_error(
                            &tx,
                            action,
                            ToolKind::Htkk.display_name(),
                            err,
                            "Dừng cập nhật do lỗi HTKK",
                        );
                        return;
                    }
                }
            }
            if let Some(t) = itax {
                let itax_opts = InstallOptions {
                    allow_skip_backup: false,
                    allow_force_close: opts.allow_force_close,
                    allow_unverified_authenticode: opts.allow_unverified_authenticode,
                };
                let action = PendingToolAction {
                    kind: PendingToolActionKind::InstallManifestSingle {
                        kind: ToolKind::ITaxViewer,
                        tool: t.clone(),
                    },
                    options: itax_opts,
                };
                match updater::install_or_update_tool_with_options(
                    ToolKind::ITaxViewer,
                    &t,
                    itax_opts,
                    &tx,
                ) {
                    Ok(InstallOutcome::Verified { .. }) => {}
                    Ok(InstallOutcome::RebootRequired { message, .. }) => {
                        any_reboot = true;
                        warnings.push(message);
                    }
                    Ok(InstallOutcome::Unverified { message }) => {
                        warnings.push(message);
                    }
                    Err(err) => {
                        Self::handle_tool_op_error(
                            &tx,
                            action,
                            ToolKind::ITaxViewer.display_name(),
                            err,
                            "Lỗi khi cập nhật iTaxViewer",
                        );
                        return;
                    }
                }
            }

            if warnings.is_empty() {
                let _ = tx.send(WorkerEvent::TaskFinished {
                    level: LogLevel::Success,
                    message: "Đã hoàn tất cập nhật toàn bộ công cụ (đã xác minh phiên bản)."
                        .to_string(),
                    reboot_required: false,
                });
            } else {
                let _ = tx.send(WorkerEvent::TaskFinished {
                    level: LogLevel::Warning,
                    message: warnings.join(" | "),
                    reboot_required: any_reboot,
                });
            }
        });
    }

    fn spawn_uninstall_tool(&mut self, kind: ToolKind, info: InstalledToolInfo) {
        self.spawn_uninstall_tool_with_opts(kind, info, InstallOptions::default());
    }

    fn spawn_uninstall_tool_with_opts(
        &mut self,
        kind: ToolKind,
        info: InstalledToolInfo,
        opts: InstallOptions,
    ) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.progress_stage = format!("Đang gỡ cài đặt {}...", kind.display_name());
        let tx = self.tx.clone();

        thread::spawn(move || {
            let action = PendingToolAction {
                kind: PendingToolActionKind::Uninstall {
                    kind,
                    info: info.clone(),
                },
                options: opts,
            };
            match updater::uninstall_tool_with_options(kind, &info, opts, &tx) {
                Ok(()) => {
                    let _ = tx.send(WorkerEvent::TaskFinished {
                        level: LogLevel::Success,
                        message: format!("Đã hoàn tất gỡ cài đặt {}.", kind.display_name()),
                        reboot_required: false,
                    });
                }
                Err(err) => {
                    let prefix = format!("Lỗi khi gỡ cài đặt {}", kind.display_name());
                    Self::handle_tool_op_error(&tx, action, kind.display_name(), err, &prefix);
                }
            }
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
                    level: LogLevel::Error,
                    message: format!("Tự cập nhật thất bại: {e}"),
                    reboot_required: false,
                });
            }
        });
    }

    fn log_tool_detection(&mut self, kind: ToolKind, info: &InstalledToolInfo) {
        let name = kind.display_name();
        if info.installed {
            let ver = info
                .version
                .as_deref()
                .map(|v| format!("v{v}"))
                .unwrap_or_else(|| "không rõ phiên bản".to_string());
            let source = info
                .detection_source
                .as_deref()
                .unwrap_or("Không rõ nguồn");
            let path = info
                .install_location
                .as_deref()
                .unwrap_or("Không rõ đường dẫn");
            self.push_log(
                LogLevel::Success,
                format!("[Quét hệ thống] {name} ({ver}) — Nguồn: {source} — Đường dẫn: {path}"),
            );
        } else {
            self.push_log(
                LogLevel::Info,
                format!("[Quét hệ thống] {name}: Không tìm thấy trong Registry hoặc thư mục cài đặt."),
            );
        }
    }

    fn refresh_local_tools(&mut self) {
        self.htkk_info = detect_installed_tool(ToolKind::Htkk);
        self.itax_info = detect_installed_tool(ToolKind::ITaxViewer);
        self.push_log(LogLevel::Info, "Đã quét lại trạng thái phần mềm trong hệ thống:");
        let htkk = self.htkk_info.clone();
        let itax = self.itax_info.clone();
        self.log_tool_detection(ToolKind::Htkk, &htkk);
        self.log_tool_detection(ToolKind::ITaxViewer, &itax);
    }
}

impl eframe::App for TaxUpdaterApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.auto_started {
            self.auto_started = true;
            self.spawn_startup_scan_and_manifest();
        }
        self.drain_events(ctx);
        if self.busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }

        // Hộp thoại 1: Yêu cầu lưu tờ khai & đóng phần mềm trước khi sao lưu DataFiles
        if let Some((pending_action, tool_name, processes)) = self.pending_running_confirm.clone() {
            let mut close_pop = false;
            let mut retry_action: Option<PendingToolAction> = None;

            egui::Window::new(format!("{tool_name} đang chạy"))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_max_width(520.0);
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(85, 55, 15))
                        .inner_margin(10.0)
                        .rounding(4.0)
                        .show(ui, |ui| {
                            ui.colored_label(
                                egui::Color32::from_rgb(255, 220, 140),
                                format!(
                                    "Phát hiện {tool_name} đang chạy. Vui lòng lưu lại tờ khai/công việc và tự đóng {tool_name} trước khi sao lưu DataFiles và cập nhật để tránh mất dữ liệu đang nhập!"
                                ),
                            );
                        });
                    ui.add_space(6.0);
                    for p in &processes {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(format!("• PID {}: {}", p.pid, p.exe_path))
                                    .small(),
                            )
                            .wrap_mode(egui::TextWrapMode::Wrap),
                        );
                    }
                    ui.add_space(10.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Kiểm tra lại / Tiếp tục").clicked() {
                            let mut next = pending_action.clone();
                            next.options.allow_force_close = false;
                            retry_action = Some(next);
                            close_pop = true;
                        }
                        if ui
                            .button(
                                egui::RichText::new("Buộc đóng & Tiếp tục")
                                    .color(egui::Color32::from_rgb(255, 140, 120)),
                            )
                            .clicked()
                        {
                            let mut next = pending_action.clone();
                            next.options.allow_force_close = true;
                            retry_action = Some(next);
                            close_pop = true;
                        }
                        if ui.button("Hủy").clicked() {
                            close_pop = true;
                        }
                    });
                });

            if close_pop {
                self.pending_running_confirm = None;
                if let Some(next) = retry_action {
                    self.dispatch_pending_action(next);
                } else {
                    self.push_log(
                        LogLevel::Info,
                        format!("Đã hủy thao tác để người dùng lưu dữ liệu và đóng {tool_name}."),
                    );
                }
            }
        } else if let Some((pending_action, checked_paths)) = self.pending_htkk_confirm.clone() {
            // Hộp thoại 2: Cảnh báo thiếu DataFiles HTKK
            egui::Window::new("Cảnh báo mất dữ liệu HTKK")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_max_width(480.0);
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(90, 20, 20))
                        .inner_margin(10.0)
                        .rounding(4.0)
                        .show(ui, |ui| {
                            ui.colored_label(
                                egui::Color32::from_rgb(255, 180, 180),
                                "Hệ thống phát hiện HTKK đang cài đặt trên máy nhưng KHÔNG tìm thấy thư mục dữ liệu DataFiles!",
                            );
                        });
                    ui.add_space(6.0);
                    ui.label("Việc tiếp tục gỡ cài đặt hoặc cài đè có thể làm mất dữ liệu tờ khai cũ nếu bạn chưa tự sao lưu.");
                    ui.add_space(4.0);
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(format!("Các đường dẫn đã kiểm tra: {checked_paths}"))
                                .small(),
                        )
                        .wrap_mode(egui::TextWrapMode::Wrap),
                    );
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Hủy thao tác (Khuyên dùng)").clicked() {
                            self.pending_htkk_confirm = None;
                            self.push_log(
                                LogLevel::Warning,
                                "Đã hủy thao tác HTKK để bảo toàn dữ liệu theo lựa chọn của người dùng.",
                            );
                        }
                        if ui
                            .button(
                                egui::RichText::new("Tôi hiểu rủi ro, vẫn tiếp tục không sao lưu")
                                    .color(egui::Color32::from_rgb(255, 130, 130)),
                            )
                            .clicked()
                        {
                            self.pending_htkk_confirm = None;
                            let mut next = pending_action.clone();
                            next.options.allow_skip_backup = true;
                            self.dispatch_pending_action(next);
                        }
                    });
                });
        } else if let Some((pending_action, tool_name, file_path, detail)) =
            self.pending_auth_confirm.clone()
        {
            // Hộp thoại 3: Cảnh báo chữ ký số Authenticode (chưa ký / hết hạn) khi cài trực tiếp từ Cổng Thuế
            let mut close_pop = false;
            let mut proceed = false;

            egui::Window::new(format!("Cảnh báo chữ ký số — {tool_name}"))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_max_width(520.0);
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(85, 55, 15))
                        .inner_margin(10.0)
                        .rounding(4.0)
                        .show(ui, |ui| {
                            ui.colored_label(
                                egui::Color32::from_rgb(255, 220, 140),
                                &detail,
                            );
                        });
                    ui.add_space(6.0);
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(format!("Tệp bộ cài: {file_path}")).small(),
                        )
                        .wrap_mode(egui::TextWrapMode::Wrap),
                    );
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Hủy (Khuyên dùng)").clicked() {
                            close_pop = true;
                        }
                        if ui
                            .button(
                                egui::RichText::new("Tôi hiểu rủi ro, tiếp tục cài đặt")
                                    .color(egui::Color32::from_rgb(255, 160, 110)),
                            )
                            .clicked()
                        {
                            proceed = true;
                            close_pop = true;
                        }
                    });
                });

            if close_pop {
                self.pending_auth_confirm = None;
                if proceed {
                    let mut next = pending_action;
                    next.options.allow_unverified_authenticode = true;
                    self.dispatch_pending_action(next);
                } else {
                    self.push_log(
                        LogLevel::Warning,
                        format!("Đã hủy cài đặt {tool_name} do cảnh báo chữ ký số Authenticode."),
                    );
                }
            }
        } else if !self.busy {
            if let Some(confirm) = self.pending_gdt_confirm.clone() {
                let tool_name = confirm.tool.kind.display_name();
                let mut close_pop = false;
                let mut accept_direct = false;

                egui::Window::new(format!("Xác nhận cài {tool_name} từ Cổng Thuế"))
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ctx, |ui| {
                        ui.set_max_width(500.0);
                        ui.label(format!(
                            "Phiên bản phát hiện trên Cổng Dịch vụ công Thuế: v{} ({})",
                            confirm.tool.version,
                            confirm.tool.package_type.to_uppercase()
                        ));
                        ui.label(format!("Tên tệp: {}", confirm.tool.filename));
                        if let Some(lv) = &confirm.local_version {
                            ui.label(format!("Phiên bản đang cài trên máy: v{lv}"));
                        } else {
                            ui.label("Phiên bản đang cài trên máy: Chưa cài đặt / không rõ");
                        }
                        if let Some(mv) = &confirm.manifest_version {
                            ui.label(format!("Phiên bản hiện có trên manifest.json: v{mv}"));
                        }
                        ui.add_space(6.0);
                        egui::Frame::none()
                            .fill(egui::Color32::from_rgb(85, 55, 15))
                            .inner_margin(10.0)
                            .rounding(4.0)
                            .show(ui, |ui| {
                                ui.colored_label(
                                    egui::Color32::from_rgb(255, 220, 140),
                                    "Cảnh báo: Phiên bản này chưa kịp cập nhật mã SHA-256 đối chiếu trên manifest.json. Ứng dụng vẫn sẽ chặn HTML, kiểm tra dung lượng > 1 MB, kiểm tra magic bytes ZIP/RAR, giải nén thử 100% trong thư mục chỉ Admin được ghi và kiểm tra chữ ký số Authenticode trước khi gỡ bản cũ hoặc sao lưu DataFiles.",
                                );
                            });
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Tải & Cài trực tiếp").clicked() {
                                accept_direct = true;
                                close_pop = true;
                            }
                            if ui.button("Hủy").clicked() {
                                close_pop = true;
                            }
                        });
                    });

                if close_pop {
                    self.pending_gdt_confirm = None;
                    if accept_direct {
                        self.spawn_install_direct_from_gdt(confirm.tool, InstallOptions::default());
                    } else {
                        self.push_log(
                            LogLevel::Info,
                            format!(
                                "[Cổng Thuế] Người dùng đã hủy cài trực tiếp {tool_name} v{}.",
                                confirm.tool.version
                            ),
                        );
                    }
                }
            }
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            // Header
            ui.horizontal(|ui| {
                if let Some(tex) = &self.header_icon {
                    ui.image((tex.id(), egui::vec2(32.0, 32.0)));
                }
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
                            "Cảnh báo: Ứng dụng đang chạy không có quyền Administrator. Thao tác cài đặt/gỡ phần mềm và tạo thư mục staging an toàn cần quyền Admin.",
                        );
                    });
            }

            if let Some(ref reboot_msg) = self.reboot_required_message.clone() {
                ui.add_space(4.0);
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(85, 55, 15))
                    .inner_margin(8.0)
                    .rounding(4.0)
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.colored_label(
                                egui::Color32::from_rgb(255, 220, 140),
                                format!("Cần khởi động lại máy tính để hoàn tất: {reboot_msg}"),
                            );
                        });
                    });
            }

            ui.add_space(6.0);

            // Self-update banner
            let self_update_version = self
                .manifest
                .as_ref()
                .filter(|m| compare_versions(APP_VERSION, &m.app.version) == Ordering::Less)
                .map(|m| m.app.version.clone());

            if let Some(new_ver) = self_update_version {
                ui.add_space(4.0);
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

            // Action bar
            ui.horizontal_wrapped(|ui| {
                let can_update_all = !self.busy && self.manifest.is_some();
                if ui
                    .add_enabled(
                        can_update_all,
                        egui::Button::new("Cập nhật tất cả (HTKK + iTaxViewer)"),
                    )
                    .clicked()
                {
                    self.spawn_update_all(htkk_remote, itax_remote);
                }

                if ui
                    .add_enabled(!self.busy, egui::Button::new("Kiểm tra từ Cổng Thuế"))
                    .clicked()
                {
                    self.spawn_check_gdt_portal();
                }

                if ui
                    .add_enabled(!self.busy, egui::Button::new("Quét lại máy"))
                    .clicked()
                {
                    self.refresh_local_tools();
                }

                if self.busy {
                    ui.spinner();
                    ui.label(&self.progress_stage);
                }
            });

            if let Some((ok, status_msg)) = &self.gdt_status_message {
                ui.add_space(3.0);
                let color = if *ok {
                    egui::Color32::from_rgb(100, 220, 120)
                } else {
                    egui::Color32::from_rgb(240, 200, 90)
                };
                ui.colored_label(color, status_msg);
            }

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
        let card_width = (ui.available_width() - 20.0).max(200.0);
        egui::Frame::group(ui.style())
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.set_min_width(card_width);
                ui.set_max_width(card_width);
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                ui.set_min_height(165.0);
                ui.heading(kind.display_name());
                ui.add_space(4.0);

                let local_ver_str = match (installed.installed, installed.version.as_deref()) {
                    (true, Some(v)) => format!("Đã cài đặt: v{v}"),
                    (true, None) => "Đã cài đặt (không rõ số phiên bản)".to_string(),
                    (false, _) => "Chưa cài đặt trên máy".to_string(),
                };
                ui.label(local_ver_str);

                let render_small_wrapped = |ui: &mut egui::Ui, text: String| {
                    ui.add(
                        egui::Label::new(egui::RichText::new(text).small())
                            .wrap_mode(egui::TextWrapMode::Wrap),
                    );
                };

                if let Some(dn) = &installed.display_name {
                    render_small_wrapped(ui, format!("Tên đăng ký: {dn}"));
                }
                if let Some(loc) = &installed.install_location {
                    render_small_wrapped(ui, format!("Thư mục: {loc}"));
                }
                if kind == ToolKind::Htkk {
                    render_small_wrapped(
                        ui,
                        "Tự động sao lưu & khôi phục DataFiles tại C:\\HTKK_Backup\\".to_string(),
                    );
                }

                ui.add_space(4.0);

                let gdt_opt = self.gdt_tools.iter().find(|t| t.kind == kind).cloned();
                let mut gdt_direct_candidate: Option<GdtToolInfo> = None;
                let gdt_matches_manifest = gdt_opt
                    .as_ref()
                    .and_then(|gdt| self.gdt_tool_matches_manifest(gdt))
                    .is_some();
                let gdt_newer_than_manifest = gdt_opt
                    .as_ref()
                    .map(|gdt| {
                        !gdt_matches_manifest
                            && remote
                                .map(|r| compare_versions(&r.version, &gdt.version) == Ordering::Less)
                                .unwrap_or(true)
                    })
                    .unwrap_or(false);
                let gdt_newer_than_local = gdt_opt
                    .as_ref()
                    .map(|gdt| {
                        !installed.installed
                            || installed
                                .version
                                .as_deref()
                                .map(|lv| compare_versions(lv, &gdt.version) == Ordering::Less)
                                .unwrap_or(true)
                    })
                    .unwrap_or(false);
                let gdt_overrides_up_to_date = gdt_newer_than_manifest && gdt_newer_than_local;
                let mut showed_gdt_newer_banner = false;

                if let Some(r) = remote {
                    ui.label(format!(
                        "Phiên bản mới nhất: v{} ({})",
                        r.version,
                        r.package_type.to_uppercase()
                    ));

                    match (installed.installed, installed.version.as_deref()) {
                        (false, _) => {
                            ui.colored_label(
                                egui::Color32::from_rgb(240, 180, 70),
                                "Chưa cài đặt",
                            );
                        }
                        (true, Some(lv)) => match compare_versions(lv, &r.version) {
                            Ordering::Less => {
                                ui.colored_label(
                                    egui::Color32::from_rgb(100, 190, 255),
                                    "Có bản cập nhật mới",
                                );
                            }
                            Ordering::Equal | Ordering::Greater => {
                                if let Some(gdt) = gdt_opt.as_ref().filter(|_| gdt_overrides_up_to_date)
                                {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(240, 200, 90),
                                        format!(
                                            "Cổng Thuế đã có bản mới hơn (v{}) — Chưa cập nhật lên manifest.json",
                                            gdt.version
                                        ),
                                    );
                                    render_small_wrapped(
                                        ui,
                                        "Bạn có thể bấm \"Cài từ Cổng Thuế\" để cài ngay (chưa có SHA-256 đối chiếu) hoặc chờ manifest cập nhật."
                                            .to_string(),
                                    );
                                    showed_gdt_newer_banner = true;
                                } else {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(100, 220, 120),
                                        "Đã ở phiên bản mới nhất",
                                    );
                                }
                            }
                        },
                        (true, None) => {
                            ui.colored_label(
                                egui::Color32::from_rgb(240, 180, 70),
                                "Cần kiểm tra / cài lại",
                            );
                        }
                    }
                } else {
                    ui.weak("Chưa có dữ liệu từ manifest.json");
                }

                if let Some(ref gdt) = gdt_opt {
                    let gdt_text = format!(
                        "Cổng Thuế: v{} ({})",
                        gdt.version,
                        gdt.package_type.to_uppercase()
                    );
                    let up_to_date = installed.installed
                        && installed
                            .version
                            .as_deref()
                            .map(|lv| compare_versions(lv, &gdt.version) != Ordering::Less)
                            .unwrap_or(false);
                    if up_to_date {
                        ui.colored_label(
                            egui::Color32::from_rgb(100, 220, 120),
                            format!("{gdt_text} — Đã ở phiên bản mới nhất trên Cổng Thuế"),
                        );
                    } else if gdt_matches_manifest {
                        ui.colored_label(
                            egui::Color32::from_rgb(100, 190, 255),
                            format!("{gdt_text} — Khớp manifest.json (đã có SHA-256)"),
                        );
                    } else {
                        if !showed_gdt_newer_banner {
                            ui.colored_label(
                                egui::Color32::from_rgb(240, 200, 90),
                                format!("{gdt_text} — Bản mới chưa có SHA-256 trên manifest.json"),
                            );
                        }
                        gdt_direct_candidate = Some(gdt.clone());
                    }
                }

                ui.add_space(8.0);

                ui.horizontal_wrapped(|ui| {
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

                    if let Some(gdt_direct) = gdt_direct_candidate {
                        if ui
                            .add_enabled(
                                !self.busy,
                                egui::Button::new(format!(
                                    "Cài từ Cổng Thuế (v{})",
                                    gdt_direct.version
                                )),
                            )
                            .clicked()
                        {
                            self.pending_gdt_confirm = Some(GdtDirectConfirm {
                                tool: gdt_direct,
                                local_version: installed.version.clone(),
                                manifest_version: remote.map(|r| r.version.clone()),
                            });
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

/// Nạp ảnh `assets/icon.png` làm texture hiển thị trong giao diện chính.
fn load_header_icon(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")).ok()?;
    let color_image = egui::ColorImage::from_rgba_unmultiplied(
        [icon.width as usize, icon.height as usize],
        &icon.rgba,
    );
    Some(ctx.load_texture(
        "app_header_icon",
        color_image,
        egui::TextureOptions::LINEAR,
    ))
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
            fonts
                .font_data
                .insert("win_ui".to_owned(), egui::FontData::from_owned(bytes));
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
