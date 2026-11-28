use crate::contracts::{TiPolicy, WindowsSandboxReport};
use crate::guards::apps::{evaluate_app_text, foreground_process_info, is_browser_process};
use crate::guards::privacy::{
    default_privacy_whitelist, enforce_privacy_usages, is_remote_session, read_active_consent_store,
    ActiveDeviceUsage, DeviceKind,
};
use crate::guards::sandbox::{execute_or_simulate_sandbox, spawn_downloads_watcher};
use crate::guards::terminal::{
    build_clickfix_telemetry, evaluate_clipboard_command, scan_and_kill_malicious_processes,
};
use crate::guards::{now_iso_utc, AlertRecord, GuardKind, ProtectedPids};
use crate::telemetry::{AgentConfig, ConnectionState, TelemetryClient};
use eframe::egui;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::hash_map::DefaultHasher;
use std::env;
use std::fs;
use std::hash::{Hash, Hasher};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::System;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{
    Icon as TrayIconImage, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, IsIconic, IsWindowVisible, PostMessageW, SetForegroundWindow, SetTimer,
    ShowWindow, SW_RESTORE, SW_SHOW, WM_CLOSE,
};

static UNREAD_ALERT_ACTIVE: AtomicBool = AtomicBool::new(false);

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SAFE_ICON_32_BYTES: &[u8] = include_bytes!("../assets/icon-safe-32.png");
const ALERT_ICON_32_BYTES: &[u8] = include_bytes!("../assets/icon-alert-32.png");
const SAFE_ICON_128_BYTES: &[u8] = include_bytes!("../assets/icon-safe-128.png");
const ALERT_ICON_128_BYTES: &[u8] = include_bytes!("../assets/icon-alert-128.png");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalPreferences {
    pub privacy_whitelist: Vec<String>,
    pub block_on_remote_session: bool,
}

impl Default for LocalPreferences {
    fn default() -> Self {
        Self {
            privacy_whitelist: default_privacy_whitelist(),
            block_on_remote_session: true,
        }
    }
}

pub fn load_preferences(data_dir: &std::path::Path) -> LocalPreferences {
    let path = data_dir.join("config.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_preferences(data_dir: &std::path::Path, prefs: &LocalPreferences) {
    let _ = fs::create_dir_all(data_dir);
    if let Ok(json) = serde_json::to_string_pretty(prefs) {
        let _ = fs::write(data_dir.join("config.json"), json);
    }
}

#[derive(Debug, Clone)]
pub struct SharedAppState {
    pub employee_id: String,
    pub device_id: String,
    pub guard_terminal_enabled: bool,
    pub guard_privacy_enabled: bool,
    pub guard_apps_enabled: bool,
    pub guard_sandbox_enabled: bool,
    pub block_on_remote_session: bool,
    pub remote_session_active: bool,
    pub foreground_app: String,
    pub active_devices: Vec<ActiveDeviceUsage>,
    pub privacy_whitelist: Vec<String>,
    pub policy: TiPolicy,
    pub connection_state: ConnectionState,
    pub pending_count: usize,
    pub alerts: Vec<AlertRecord>,
    pub sandbox_installed: bool,
    pub terminal_blocks: u64,
    pub privacy_blocks: u64,
    pub apps_blocks: u64,
    pub sandbox_blocks: u64,
    pub status_banner: String,
}

impl SharedAppState {
    pub fn new(cfg: &AgentConfig, prefs: LocalPreferences) -> Self {
        Self {
            employee_id: cfg.employee_id.clone(),
            device_id: cfg.device_id.clone(),
            guard_terminal_enabled: true,
            guard_privacy_enabled: true,
            guard_apps_enabled: true,
            guard_sandbox_enabled: true,
            block_on_remote_session: prefs.block_on_remote_session,
            remote_session_active: is_remote_session(),
            foreground_app: "Desconocida".into(),
            active_devices: Vec::new(),
            privacy_whitelist: prefs.privacy_whitelist,
            policy: TiPolicy::default(),
            connection_state: ConnectionState::Offline,
            pending_count: 0,
            alerts: Vec::new(),
            sandbox_installed: crate::guards::sandbox::is_windows_sandbox_installed(),
            terminal_blocks: 0,
            privacy_blocks: 0,
            apps_blocks: 0,
            sandbox_blocks: 0,
            status_banner: "Protección activa en tiempo real".into(),
        }
    }

    pub fn unread_count(&self) -> usize {
        self.alerts.iter().filter(|a| a.unread).count()
    }

    pub fn push_alert(&mut self, alert: AlertRecord) {
        match alert.guard {
            GuardKind::Terminal => self.terminal_blocks += 1,
            GuardKind::Privacy => self.privacy_blocks += 1,
            GuardKind::Apps => self.apps_blocks += 1,
            GuardKind::Sandbox => self.sandbox_blocks += 1,
        }
        self.status_banner = format!("{}: {}", alert.title, alert.action_taken);
        if alert.unread {
            crate::overlay::trigger_screen_alert(crate::overlay::OverlayPayload {
                guard_label: alert.guard.label().to_string(),
                title: alert.title.clone(),
                detail: alert.detail.clone(),
                action_taken: alert.action_taken.clone(),
            });
        }
        self.alerts.insert(0, alert);
        self.alerts.truncate(100);
        UNREAD_ALERT_ACTIVE.store(self.unread_count() > 0, Ordering::SeqCst);
    }

    pub fn mark_all_read(&mut self) {
        for a in &mut self.alerts {
            a.unread = false;
        }
        self.status_banner = "Protección activa en tiempo real".into();
        UNREAD_ALERT_ACTIVE.store(false, Ordering::SeqCst);
        crate::overlay::hide_overlay_window();
    }
}

pub enum WorkerCommand {
    SyncPolicyNow,
    SandboxPath(PathBuf),
    DemoClickFixClipboard,
    DemoEmailHomograph,
    DemoPrivacyIntruder,
    DemoSandboxExe,
    DemoSandboxPdf,
    Shutdown,
}

fn hash_text(s: &str) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

fn default_downloads_dir() -> PathBuf {
    env::var("USERPROFILE")
        .map(|p| PathBuf::from(p).join("Downloads"))
        .unwrap_or_else(|_| env::temp_dir())
}

fn process_sandbox_target(
    path: &std::path::Path,
    quarantine_root: &std::path::Path,
    telemetry: &TelemetryClient,
    state: &Arc<Mutex<SharedAppState>>,
    simulate_only: bool,
) {
    let (emp_id, dev_id) = {
        let s = state.lock().unwrap();
        (s.employee_id.clone(), s.device_id.clone())
    };

    match execute_or_simulate_sandbox(path, quarantine_root, &emp_id, &dev_id, simulate_only) {
        Ok((mut alert, report, _wsb)) => {
            let synced = telemetry.send_sandbox_report(&report);
            alert.synced = synced;
            let mut s = state.lock().unwrap();
            s.connection_state = telemetry.connection_state();
            s.pending_count = telemetry.pending_count();
            s.push_alert(alert);
        }
        Err(err) => {
            let mut s = state.lock().unwrap();
            s.status_banner = format!("Error en Sandbox: {err}");
        }
    }
}

pub fn spawn_guard_worker(
    state: Arc<Mutex<SharedAppState>>,
    telemetry: Arc<TelemetryClient>,
    cmd_rx: Receiver<WorkerCommand>,
) {
    thread::spawn(move || {
        let protected = ProtectedPids::current();
        let mut sys = System::new_all();
        let mut clipboard = arboard::Clipboard::new().ok();
        let mut last_clip_hash = hash_text("");

        let quarantine_root = telemetry.config().data_dir.join("Quarantine");
        let dangerous_exts_shared = Arc::new(Mutex::new(
            state.lock().unwrap().policy.dangerous_extensions.clone(),
        ));

        let (dl_tx, dl_rx) = mpsc::channel::<PathBuf>();
        let _watcher = spawn_downloads_watcher(
            default_downloads_dir(),
            dl_tx,
            Arc::clone(&dangerous_exts_shared),
        )
        .ok();

        let _ = telemetry.send_handshake();
        if let Some(pol) = telemetry.fetch_policy() {
            *dangerous_exts_shared.lock().unwrap() = pol.dangerous_extensions.clone();
            let mut s = state.lock().unwrap();
            s.policy = pol;
            s.connection_state = telemetry.connection_state();
        }
        telemetry.flush_pending();
        {
            let mut s = state.lock().unwrap();
            s.pending_count = telemetry.pending_count();
            s.connection_state = telemetry.connection_state();
        }

        let mut last_policy_sync = Instant::now();
        let mut last_proc_scan = Instant::now();

        loop {
            while let Ok(cmd) = cmd_rx.try_recv() {
                match cmd {
                    WorkerCommand::Shutdown => return,
                    WorkerCommand::SyncPolicyNow => {
                        if let Some(pol) = telemetry.fetch_policy() {
                            *dangerous_exts_shared.lock().unwrap() =
                                pol.dangerous_extensions.clone();
                            let mut s = state.lock().unwrap();
                            s.policy = pol;
                            s.status_banner = "Política TI sincronizada".into();
                        }
                        telemetry.flush_pending();
                        let mut s = state.lock().unwrap();
                        s.pending_count = telemetry.pending_count();
                        s.connection_state = telemetry.connection_state();
                    }
                    WorkerCommand::SandboxPath(path) => {
                        process_sandbox_target(&path, &quarantine_root, &telemetry, &state, false);
                    }
                    WorkerCommand::DemoClickFixClipboard => {
                        let trap = "powershell.exe -NoP -W Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=";
                        if let Some(cb) = clipboard.as_mut() {
                            let _ = cb.set_text(trap);
                            last_clip_hash = hash_text("FORCE_DEMO_TRIGGER");
                        } else if let Some(ind) = evaluate_clipboard_command(trap) {
                            let (emp_id, dev_id) = {
                                let s = state.lock().unwrap();
                                (s.employee_id.clone(), s.device_id.clone())
                            };
                            let evt =
                                build_clickfix_telemetry(&emp_id, &dev_id, "demo-clipboard", &ind);
                            let synced = telemetry.send_browser_event(&evt);
                            let mut s = state.lock().unwrap();
                            s.push_alert(AlertRecord {
                                id: format!("demo-cf-{}", chrono::Utc::now().timestamp_millis()),
                                timestamp: evt.timestamp,
                                guard: GuardKind::Terminal,
                                event_type: evt.event_type,
                                title: "Trampa ClickFix neutralizada (Demo)".into(),
                                detail: format!("Indicador '{ind}' eliminado del portapapeles"),
                                action_taken: "CLIPBOARD_CLEARED".into(),
                                synced,
                                unread: true,
                            });
                        }
                    }
                    WorkerCommand::DemoEmailHomograph => {
                        let (emp_id, dev_id, domains) = {
                            let s = state.lock().unwrap();
                            (
                                s.employee_id.clone(),
                                s.device_id.clone(),
                                s.policy.protected_domains.clone(),
                            )
                        };
                        if let Some((mut alert, evt)) = evaluate_app_text(
                            "Urgente factura: https://аpple-support.com/login",
                            "olk.exe (Demo)",
                            &domains,
                            &emp_id,
                            &dev_id,
                        ) {
                            if let Some(cb) = clipboard.as_mut() {
                                let _ = cb.set_text("");
                                last_clip_hash = hash_text("");
                            }
                            alert.synced = telemetry.send_browser_event(&evt);
                            let mut s = state.lock().unwrap();
                            s.connection_state = telemetry.connection_state();
                            s.pending_count = telemetry.pending_count();
                            s.push_alert(alert);
                        }
                    }
                    WorkerCommand::DemoPrivacyIntruder => {
                        let child = Command::new("ping.exe")
                            .args(["-n", "30", "127.0.0.1"])
                            .creation_flags(CREATE_NO_WINDOW)
                            .spawn();
                        thread::sleep(Duration::from_millis(120));
                        let sim_usage = ActiveDeviceUsage {
                            device: DeviceKind::Webcam,
                            app_id: r"C:\Windows\System32\ping.exe (Demo Espía)".into(),
                            exe_name: "ping.exe".into(),
                            is_non_packaged: true,
                        };
                        let (whitelist, block_remote, emp_id, dev_id) = {
                            let s = state.lock().unwrap();
                            (
                                s.privacy_whitelist.clone(),
                                s.block_on_remote_session,
                                s.employee_id.clone(),
                                s.device_id.clone(),
                            )
                        };
                        let hits = enforce_privacy_usages(
                            &[sim_usage],
                            &whitelist,
                            false,
                            block_remote,
                            &mut sys,
                            &protected,
                            &emp_id,
                            &dev_id,
                        );
                        if let Ok(mut c) = child {
                            let _ = c.wait();
                        }
                        for (mut alert, evt) in hits {
                            alert.synced = telemetry.send_browser_event(&evt);
                            let mut s = state.lock().unwrap();
                            s.connection_state = telemetry.connection_state();
                            s.pending_count = telemetry.pending_count();
                            s.push_alert(alert);
                        }
                    }
                    WorkerCommand::DemoSandboxExe => {
                        let demo_dir = env::temp_dir().join("aegisqro_demo_samples");
                        let _ = fs::create_dir_all(&demo_dir);
                        let exe_sample = demo_dir.join("factura_noviembre.exe");
                        let _ = fs::write(&exe_sample, vec![0x4Du8; 245760]);
                        process_sandbox_target(
                            &exe_sample,
                            &quarantine_root,
                            &telemetry,
                            &state,
                            false,
                        );
                    }
                    WorkerCommand::DemoSandboxPdf => {
                        let demo_dir = env::temp_dir().join("aegisqro_demo_samples");
                        let _ = fs::create_dir_all(&demo_dir);
                        let pdf_sample = demo_dir.join("estado_cuenta.pdf");
                        let _ = fs::write(&pdf_sample, b"%PDF-1.7\n% AegisQRO Demo Isolated PDF\n");
                        process_sandbox_target(
                            &pdf_sample,
                            &quarantine_root,
                            &telemetry,
                            &state,
                            false,
                        );
                    }
                }
            }

            let (term_on, apps_on, sbx_on, priv_on, whitelist, block_remote, domains, emp_id, dev_id) = {
                let s = state.lock().unwrap();
                (
                    s.guard_terminal_enabled,
                    s.guard_apps_enabled,
                    s.guard_sandbox_enabled,
                    s.guard_privacy_enabled,
                    s.privacy_whitelist.clone(),
                    s.block_on_remote_session,
                    s.policy.protected_domains.clone(),
                    s.employee_id.clone(),
                    s.device_id.clone(),
                )
            };

            let fg = foreground_process_info(&mut sys)
                .map(|(_, n)| n)
                .unwrap_or_else(|| "Windows".into());

            if let Some(cb) = clipboard.as_mut() {
                if let Ok(text) = cb.get_text() {
                    let trimmed = text.trim();
                    let h = hash_text(trimmed);
                    if !trimmed.is_empty() && h != last_clip_hash {
                        last_clip_hash = h;
                        let mut cleared = false;

                        if term_on {
                            if let Some(ind) = evaluate_clipboard_command(trimmed) {
                                let _ = cb.set_text("");
                                last_clip_hash = hash_text("");
                                cleared = true;
                                let evt =
                                    build_clickfix_telemetry(&emp_id, &dev_id, "clipboard", &ind);
                                let synced = telemetry.send_browser_event(&evt);
                                let mut s = state.lock().unwrap();
                                s.connection_state = telemetry.connection_state();
                                s.pending_count = telemetry.pending_count();
                                s.push_alert(AlertRecord {
                                    id: format!("clip-cf-{}", chrono::Utc::now().timestamp_millis()),
                                    timestamp: evt.timestamp,
                                    guard: GuardKind::Terminal,
                                    event_type: evt.event_type,
                                    title: "Comando ClickFix en portapapeles".into(),
                                    detail: format!("Neutralizado indicador '{ind}' (app: {fg})"),
                                    action_taken: "CLIPBOARD_CLEARED".into(),
                                    synced,
                                    unread: true,
                                });
                            }
                        }

                        if !cleared && apps_on && !is_browser_process(&fg) {
                            if let Some((mut alert, evt)) =
                                evaluate_app_text(trimmed, &fg, &domains, &emp_id, &dev_id)
                            {
                                let _ = cb.set_text("");
                                last_clip_hash = hash_text("");
                                alert.synced = telemetry.send_browser_event(&evt);
                                let mut s = state.lock().unwrap();
                                s.connection_state = telemetry.connection_state();
                                s.pending_count = telemetry.pending_count();
                                s.push_alert(alert);
                            }
                        }
                    }
                }
            }

            if last_proc_scan.elapsed() >= Duration::from_millis(500) {
                last_proc_scan = Instant::now();
                let remote = is_remote_session();

                if term_on {
                    let term_hits =
                        scan_and_kill_malicious_processes(&mut sys, &protected, &emp_id, &dev_id);
                    for (mut alert, evt) in term_hits {
                        alert.synced = telemetry.send_browser_event(&evt);
                        let mut s = state.lock().unwrap();
                        s.connection_state = telemetry.connection_state();
                        s.pending_count = telemetry.pending_count();
                        s.push_alert(alert);
                    }
                }

                let active_usages = read_active_consent_store();
                if priv_on && !active_usages.is_empty() {
                    let priv_hits = enforce_privacy_usages(
                        &active_usages,
                        &whitelist,
                        remote,
                        block_remote,
                        &mut sys,
                        &protected,
                        &emp_id,
                        &dev_id,
                    );
                    for (mut alert, evt) in priv_hits {
                        alert.synced = telemetry.send_browser_event(&evt);
                        let mut s = state.lock().unwrap();
                        s.connection_state = telemetry.connection_state();
                        s.pending_count = telemetry.pending_count();
                        s.push_alert(alert);
                    }
                }

                let mut s = state.lock().unwrap();
                s.foreground_app = fg;
                s.remote_session_active = remote;
                s.active_devices = active_usages;
            }

            while let Ok(path) = dl_rx.try_recv() {
                if sbx_on && path.exists() && !path.starts_with(&quarantine_root) {
                    process_sandbox_target(&path, &quarantine_root, &telemetry, &state, false);
                }
            }

            if last_policy_sync.elapsed() >= Duration::from_secs(15 * 60) {
                last_policy_sync = Instant::now();
                if let Some(pol) = telemetry.fetch_policy() {
                    *dangerous_exts_shared.lock().unwrap() = pol.dangerous_extensions.clone();
                    state.lock().unwrap().policy = pol;
                }
                telemetry.flush_pending();
                let mut s = state.lock().unwrap();
                s.pending_count = telemetry.pending_count();
                s.connection_state = telemetry.connection_state();
            }

            thread::sleep(Duration::from_millis(250));
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Alerts,
    WhitelistPolicy,
    DemoLab,
}

fn load_tray_icon(bytes: &[u8]) -> TrayIconImage {
    let img = image::load_from_memory(bytes)
        .expect("embedded icon png")
        .into_rgba8();
    let (w, h) = img.dimensions();
    TrayIconImage::from_rgba(img.into_raw(), w, h).expect("tray icon rgba")
}

pub fn load_egui_icon(bytes: &[u8]) -> Arc<egui::IconData> {
    let img = image::load_from_memory(bytes)
        .expect("embedded icon png")
        .into_rgba8();
    let (width, height) = img.dimensions();
    Arc::new(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

pub fn load_egui_icon_safe() -> Arc<egui::IconData> {
    load_egui_icon(SAFE_ICON_128_BYTES)
}

fn load_egui_texture(ctx: &egui::Context, name: &str, bytes: &[u8]) -> egui::TextureHandle {
    let img = image::load_from_memory(bytes)
        .expect("embedded shield png")
        .into_rgba8();
    let (w, h) = img.dimensions();
    let color_img = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &img.into_raw());
    ctx.load_texture(name, color_img, egui::TextureOptions::LINEAR)
}

struct MainThreadTray {
    tray: TrayIcon,
    safe_icon: TrayIconImage,
    alert_icon: TrayIconImage,
    showing_alert: bool,
}

thread_local! {
    static TRAY_SLOT: RefCell<Option<MainThreadTray>> = const { RefCell::new(None) };
}

pub fn sync_main_thread_tray() {
    let has_unread = UNREAD_ALERT_ACTIVE.load(Ordering::Relaxed);
    TRAY_SLOT.with(|slot| {
        if let Some(entry) = slot.borrow_mut().as_mut() {
            if entry.showing_alert != has_unread {
                entry.showing_alert = has_unread;
                let icon = if has_unread {
                    entry.alert_icon.clone()
                } else {
                    entry.safe_icon.clone()
                };
                let _ = entry.tray.set_icon(Some(icon));
                let tip = if has_unread {
                    "AegisQRO Windows — ¡Amenaza detenida!"
                } else {
                    "AegisQRO Windows — Entorno Seguro"
                };
                let _ = entry.tray.set_tooltip(Some(tip));
            }
        }
    });
}

fn clear_main_thread_tray() {
    TRAY_SLOT.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

unsafe extern "system" fn tray_sync_timer_proc(
    _hwnd: HWND,
    _msg: u32,
    _id: usize,
    _time: u32,
) {
    sync_main_thread_tray();
}

pub fn restore_and_focus_window(hwnd_raw: isize, egui_ctx: &egui::Context) {
    if hwnd_raw != 0 {
        let hwnd = hwnd_raw as HWND;
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            }
            let _ = BringWindowToTop(hwnd);
            let _ = SetForegroundWindow(hwnd);
        }
    }
    egui_ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    egui_ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    egui_ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    egui_ctx.request_repaint();
}

pub struct AegisWindowsApp {
    state: Arc<Mutex<SharedAppState>>,
    data_dir: PathBuf,
    cmd_tx: Sender<WorkerCommand>,
    tab: ActiveTab,
    whitelist_input: String,
    manual_file_path: String,
    _menu_items: (MenuItem, MenuItem, MenuItem),
    safe_window_icon: Arc<egui::IconData>,
    alert_window_icon: Arc<egui::IconData>,
    safe_shield_tex: egui::TextureHandle,
    alert_shield_tex: egui::TextureHandle,
    window_showing_alert: bool,
    allow_quit: Arc<AtomicBool>,
}

impl AegisWindowsApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        state: Arc<Mutex<SharedAppState>>,
        data_dir: PathBuf,
        cmd_tx: Sender<WorkerCommand>,
    ) -> Self {
        let mut visuals = egui::Visuals::light();
        visuals.panel_fill = egui::Color32::from_rgb(245, 245, 247);
        visuals.window_fill = egui::Color32::from_rgb(255, 255, 255);
        cc.egui_ctx.set_visuals(visuals);

        let main_hwnd: isize = match cc.window_handle() {
            Ok(wh) => match wh.as_raw() {
                RawWindowHandle::Win32(w) => w.hwnd.get(),
                _ => 0,
            },
            Err(_) => 0,
        };

        let safe_tray_icon = load_tray_icon(SAFE_ICON_32_BYTES);
        let alert_tray_icon = load_tray_icon(ALERT_ICON_32_BYTES);
        let safe_window_icon = load_egui_icon(SAFE_ICON_128_BYTES);
        let alert_window_icon = load_egui_icon(ALERT_ICON_128_BYTES);
        let safe_shield_tex =
            load_egui_texture(&cc.egui_ctx, "aegis_safe_shield", SAFE_ICON_128_BYTES);
        let alert_shield_tex =
            load_egui_texture(&cc.egui_ctx, "aegis_alert_shield", ALERT_ICON_128_BYTES);

        let menu = Menu::new();
        let open_item = MenuItem::new("Abrir Panel AegisQRO", true, None);
        let ack_item = MenuItem::new("Marcar como revisado (escudo verde)", true, None);
        let sep = PredefinedMenuItem::separator();
        let quit_item = MenuItem::new("Salir de AegisQRO", true, None);
        let _ = menu.append_items(&[&open_item, &ack_item, &sep, &quit_item]);

        let open_id = open_item.id().clone();
        let ack_id = ack_item.id().clone();
        let quit_id = quit_item.id().clone();

        if let Ok(tray) = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip("AegisQRO Windows — Entorno Seguro")
            .with_icon(safe_tray_icon.clone())
            .build()
        {
            TRAY_SLOT.with(|slot| {
                *slot.borrow_mut() = Some(MainThreadTray {
                    tray,
                    safe_icon: safe_tray_icon,
                    alert_icon: alert_tray_icon,
                    showing_alert: false,
                });
            });
            unsafe {
                SetTimer(std::ptr::null_mut(), 0, 500, Some(tray_sync_timer_proc));
            }
        }

        let allow_quit = Arc::new(AtomicBool::new(false));
        let allow_quit_menu = Arc::clone(&allow_quit);
        let state_menu = Arc::clone(&state);
        let cmd_menu = cmd_tx.clone();
        let ctx_menu = cc.egui_ctx.clone();

        let ctx_overlay_open = cc.egui_ctx.clone();
        let state_overlay_ack = Arc::clone(&state);
        let ctx_overlay_ack = cc.egui_ctx.clone();
        crate::overlay::init_overlay_window(
            ALERT_ICON_128_BYTES,
            Box::new(move || restore_and_focus_window(main_hwnd, &ctx_overlay_open)),
            Box::new(move || {
                state_overlay_ack.lock().unwrap().mark_all_read();
                sync_main_thread_tray();
                ctx_overlay_ack.request_repaint();
            }),
        );

        MenuEvent::set_event_handler(Some(move |evt: MenuEvent| {
            if evt.id() == &open_id {
                restore_and_focus_window(main_hwnd, &ctx_menu);
            } else if evt.id() == &ack_id {
                state_menu.lock().unwrap().mark_all_read();
                sync_main_thread_tray();
                ctx_menu.request_repaint();
            } else if evt.id() == &quit_id {
                allow_quit_menu.store(true, Ordering::SeqCst);
                let _ = cmd_menu.send(WorkerCommand::Shutdown);
                crate::overlay::destroy_overlay_window();
                clear_main_thread_tray();
                if main_hwnd != 0 && unsafe { IsWindowVisible(main_hwnd as HWND) == 0 } {
                    std::process::exit(0);
                }
                if main_hwnd != 0 {
                    unsafe {
                        let _ = PostMessageW(main_hwnd as HWND, WM_CLOSE, 0, 0);
                    }
                }
                ctx_menu.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }));

        let ctx_tray = cc.egui_ctx.clone();
        TrayIconEvent::set_event_handler(Some(move |evt: TrayIconEvent| {
            if matches!(
                evt,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            ) {
                restore_and_focus_window(main_hwnd, &ctx_tray);
            }
        }));

        Self {
            state,
            data_dir,
            cmd_tx,
            tab: ActiveTab::Alerts,
            whitelist_input: String::new(),
            manual_file_path: String::new(),
            _menu_items: (open_item, ack_item, quit_item),
            safe_window_icon,
            alert_window_icon,
            safe_shield_tex,
            alert_shield_tex,
            window_showing_alert: false,
            allow_quit,
        }
    }

    fn save_current_prefs(&self) {
        let s = self.state.lock().unwrap();
        save_preferences(
            &self.data_dir,
            &LocalPreferences {
                privacy_whitelist: s.privacy_whitelist.clone(),
                block_on_remote_session: s.block_on_remote_session,
            },
        );
    }

    fn sync_window_and_tray_icon(&mut self, ctx: &egui::Context) {
        sync_main_thread_tray();
        let has_unread = self.state.lock().unwrap().unread_count() > 0;
        if has_unread != self.window_showing_alert {
            self.window_showing_alert = has_unread;
            let win_icon = if has_unread {
                Arc::clone(&self.alert_window_icon)
            } else {
                Arc::clone(&self.safe_window_icon)
            };
            ctx.send_viewport_cmd(egui::ViewportCommand::Icon(Some(win_icon)));
        }
    }
}

impl eframe::App for AegisWindowsApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(400));
        self.sync_window_and_tray_icon(ctx);

        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_quit.load(Ordering::SeqCst)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        for file in dropped {
            if let Some(path) = file.path {
                let _ = self.cmd_tx.send(WorkerCommand::SandboxPath(path));
            }
        }

        let snap = self.state.lock().unwrap().clone();
        let unread_count = snap.unread_count();
        let is_alert = unread_count > 0;
        let accent = if is_alert {
            egui::Color32::from_rgb(218, 41, 28)
        } else {
            egui::Color32::from_rgb(30, 142, 62)
        };
        let shield_tex_id = if is_alert {
            self.alert_shield_tex.id()
        } else {
            self.safe_shield_tex.id()
        };

        // Top Bar estilo Fortinet + Apple igual a Chrome popup.html
        let hdr_resp = egui::TopBottomPanel::top("aegis_header")
            .frame(
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(18, 19, 22))
                    .inner_margin(egui::Margin::symmetric(16.0, 11.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.image((shield_tex_id, egui::vec2(22.0, 22.0)));
                    ui.colored_label(
                        egui::Color32::WHITE,
                        egui::RichText::new("AEGISQRO")
                            .strong()
                            .size(14.5),
                    );
                    ui.colored_label(
                        egui::Color32::from_rgb(161, 161, 166),
                        format!("WINDOWS · {} / {}", snap.employee_id, snap.device_id),
                    );

                    ui.add_space(6.0);
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgba_unmultiplied(255, 255, 255, 24))
                        .rounding(99.0)
                        .inner_margin(egui::Margin::symmetric(10.0, 4.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.colored_label(accent, "●");
                                ui.colored_label(
                                    egui::Color32::WHITE,
                                    egui::RichText::new(if is_alert {
                                        "AMENAZA DETENIDA"
                                    } else {
                                        "ENTORNO SEGURO"
                                    })
                                    .strong()
                                    .size(11.0),
                                );
                            });
                        });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Salir").clicked() {
                            self.allow_quit.store(true, Ordering::SeqCst);
                            let _ = self.cmd_tx.send(WorkerCommand::Shutdown);
                            crate::overlay::destroy_overlay_window();
                            clear_main_thread_tray();
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        if ui.button("Sincronizar TI").clicked() {
                            let _ = self.cmd_tx.send(WorkerCommand::SyncPolicyNow);
                        }

                        let (conn_text, conn_color) = match snap.connection_state {
                            ConnectionState::AwsOnline => {
                                ("AWS Online", egui::Color32::from_rgb(52, 211, 153))
                            }
                            ConnectionState::LocalMock => {
                                ("Mock Local", egui::Color32::from_rgb(251, 191, 36))
                            }
                            ConnectionState::Offline => {
                                ("Offline", egui::Color32::from_rgb(248, 113, 113))
                            }
                        };
                        ui.colored_label(
                            conn_color,
                            format!(
                                "{conn_text} | Cola: {} | Pol v{}",
                                snap.pending_count, snap.policy.version
                            ),
                        );
                    });
                });
            });

        let hdr_rect = hdr_resp.response.rect;
        ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::new("aegis_header_accent"),
        ))
        .hline(
            hdr_rect.x_range(),
            hdr_rect.bottom(),
            egui::Stroke::new(2.0_f32, accent),
        );

        egui::CentralPanel::default().show(ctx, |ui| {
            // Hero Status Card estilo extensión de Chrome con el escudo grande
            let (card_bg, card_border, title_col) = if is_alert {
                (
                    egui::Color32::from_rgb(255, 245, 245),
                    egui::Color32::from_rgba_unmultiplied(218, 41, 28, 90),
                    egui::Color32::from_rgb(218, 41, 28),
                )
            } else {
                (
                    egui::Color32::WHITE,
                    egui::Color32::from_rgba_unmultiplied(0, 0, 0, 22),
                    egui::Color32::from_rgb(29, 29, 31),
                )
            };

            egui::Frame::none()
                .fill(card_bg)
                .stroke(egui::Stroke::new(1.0_f32, card_border))
                .rounding(14.0)
                .inner_margin(egui::Margin::symmetric(16.0, 14.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.image((shield_tex_id, egui::vec2(48.0, 48.0)));
                        ui.add_space(8.0);
                        ui.vertical(|ui| {
                            ui.colored_label(
                                title_col,
                                egui::RichText::new(if is_alert {
                                    format!("Amenaza detenida ({unread_count} sin revisar)")
                                } else {
                                    "Entorno seguro".to_string()
                                })
                                .strong()
                                .size(16.0),
                            );
                            ui.label(
                                egui::RichText::new(if is_alert {
                                    snap.status_banner.clone()
                                } else {
                                    "Tu equipo Windows está protegido (terminal, correo, cámara/micrófono y Sandbox). El escudo cambiará a rojo si detectamos algún peligro.".to_string()
                                })
                                .size(12.5)
                                .color(egui::Color32::from_rgb(84, 96, 107)),
                            );
                        });

                        if is_alert {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let ack_btn = egui::Button::new(
                                    egui::RichText::new("Marcar como revisado (volver a escudo verde)")
                                        .color(egui::Color32::WHITE)
                                        .strong(),
                                )
                                .fill(egui::Color32::from_rgb(218, 41, 28))
                                .rounding(10.0);
                                if ui.add(ack_btn).clicked() {
                                    self.state.lock().unwrap().mark_all_read();
                                    sync_main_thread_tray();
                                }
                            });
                        }
                    });
                });

            ui.add_space(10.0);

            // 4 tarjetas de guardias
            ui.columns(4, |cols| {
                cols[0].group(|ui| {
                    ui.strong("Terminal & ClickFix");
                    let mut on = snap.guard_terminal_enabled;
                    if ui.checkbox(&mut on, "Bloqueo estricto").changed() {
                        self.state.lock().unwrap().guard_terminal_enabled = on;
                    }
                    ui.label(format!("Bloqueos: {}", snap.terminal_blocks));
                });

                cols[1].group(|ui| {
                    ui.strong("Cámara & Micrófono");
                    let mut on = snap.guard_privacy_enabled;
                    if ui.checkbox(&mut on, "ConsentStore Guard").changed() {
                        self.state.lock().unwrap().guard_privacy_enabled = on;
                    }
                    ui.label(format!(
                        "Activos: {} | RDP: {} | Bloqueos: {}",
                        snap.active_devices.len(),
                        if snap.remote_session_active { "SÍ" } else { "NO" },
                        snap.privacy_blocks
                    ));
                });

                cols[2].group(|ui| {
                    ui.strong("Correo & Apps");
                    let mut on = snap.guard_apps_enabled;
                    if ui.checkbox(&mut on, "Anti-Phishing").changed() {
                        self.state.lock().unwrap().guard_apps_enabled = on;
                    }
                    ui.label(format!("Foco: {} | Bloqueos: {}", snap.foreground_app, snap.apps_blocks));
                });

                cols[3].group(|ui| {
                    ui.strong("Sandbox (.EXE / .PDF)");
                    let mut on = snap.guard_sandbox_enabled;
                    if ui.checkbox(&mut on, "Auto-Cuarentena").changed() {
                        self.state.lock().unwrap().guard_sandbox_enabled = on;
                    }
                    ui.label(format!(
                        "VM: {} | Aislados: {}",
                        if snap.sandbox_installed { "Real" } else { "Simulada" },
                        snap.sandbox_blocks
                    ));
                });
            });

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.selectable_value(
                    &mut self.tab,
                    ActiveTab::Alerts,
                    format!("Bitácora ({})", snap.alerts.len()),
                );
                ui.selectable_value(
                    &mut self.tab,
                    ActiveTab::WhitelistPolicy,
                    "Whitelist & Política TI",
                );
                ui.selectable_value(&mut self.tab, ActiveTab::DemoLab, "Laboratorio Demo 90s");
            });
            ui.separator();

            match self.tab {
                ActiveTab::Alerts => {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        if snap.alerts.is_empty() {
                            ui.label("Sin incidentes registrados aún. Arrastra un .pdf o .exe aquí o prueba en 'Laboratorio Demo 90s'.");
                        }
                        for alert in &snap.alerts {
                            ui.group(|ui| {
                                ui.horizontal(|ui| {
                                    let badge_col = if alert.unread {
                                        egui::Color32::from_rgb(218, 41, 28)
                                    } else {
                                        egui::Color32::from_rgb(84, 96, 107)
                                    };
                                    ui.colored_label(
                                        badge_col,
                                        egui::RichText::new(alert.guard.label()).strong(),
                                    );
                                    ui.strong(&alert.title);
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.label(if alert.synced { "AWS ✓" } else { "En cola" });
                                            ui.label(&alert.timestamp);
                                        },
                                    );
                                });
                                ui.label(format!("{} — Acción: {}", alert.detail, alert.action_taken));
                            });
                        }
                    });
                }
                ActiveTab::WhitelistPolicy => {
                    ui.horizontal(|ui| {
                        let mut remote_strict = snap.block_on_remote_session;
                        if ui
                            .checkbox(
                                &mut remote_strict,
                                "Bloqueo estricto de cámara/micrófono en sesión remota (RDP)",
                            )
                            .changed()
                        {
                            self.state.lock().unwrap().block_on_remote_session = remote_strict;
                            self.save_current_prefs();
                        }
                    });
                    ui.add_space(6.0);
                    ui.strong("Whitelist de Cámara y Micrófono (ejecutables permitidos):");
                    ui.horizontal(|ui| {
                        ui.text_edit_singleline(&mut self.whitelist_input);
                        if ui.button("Agregar").clicked() {
                            let val = self.whitelist_input.trim().to_ascii_lowercase();
                            if !val.is_empty() {
                                {
                                    let mut s = self.state.lock().unwrap();
                                    if !s.privacy_whitelist.contains(&val) {
                                        s.privacy_whitelist.push(val);
                                    }
                                }
                                self.whitelist_input.clear();
                                self.save_current_prefs();
                            }
                        }
                    });
                    let mut to_remove: Option<usize> = None;
                    ui.horizontal_wrapped(|ui| {
                        for (idx, item) in snap.privacy_whitelist.iter().enumerate() {
                            if ui.button(format!("{item} ✕")).clicked() {
                                to_remove = Some(idx);
                            }
                        }
                    });
                    if let Some(idx) = to_remove {
                        self.state.lock().unwrap().privacy_whitelist.remove(idx);
                        self.save_current_prefs();
                    }

                    ui.separator();
                    ui.strong(format!("Dominios protegidos (Política TI v{}):", snap.policy.version));
                    ui.label(snap.policy.protected_domains.join(", "));
                    ui.strong("Extensiones en Sandbox (.pdf + peligrosas):");
                    ui.label(format!(".pdf, {}", snap.policy.dangerous_extensions.join(", ")));
                }
                ActiveTab::DemoLab => {
                    ui.label("Pruebas controladas para la demo en vivo (envían telemetría real a AWS / Mock):");
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("1. Probar ClickFix (Portapapeles)").clicked() {
                            let _ = self.cmd_tx.send(WorkerCommand::DemoClickFixClipboard);
                        }
                        if ui.button("2. Probar Phishing en Correo (Homógrafo)").clicked() {
                            let _ = self.cmd_tx.send(WorkerCommand::DemoEmailHomograph);
                        }
                        if ui.button("3. Simular Cámara Espía (Mata proceso real)").clicked() {
                            let _ = self.cmd_tx.send(WorkerCommand::DemoPrivacyIntruder);
                        }
                        if ui.button("4. Detonar factura_noviembre.exe en Sandbox").clicked() {
                            let _ = self.cmd_tx.send(WorkerCommand::DemoSandboxExe);
                        }
                        if ui.button("5. Abrir estado_cuenta.pdf en Sandbox").clicked() {
                            let _ = self.cmd_tx.send(WorkerCommand::DemoSandboxPdf);
                        }
                    });
                    ui.add_space(8.0);
                    ui.strong("Enviar archivo manualmente a Cuarentena + Sandbox (también puedes arrastrar y soltar):");
                    ui.horizontal(|ui| {
                        ui.text_edit_singleline(&mut self.manual_file_path);
                        if ui.button("Aislar archivo").clicked() {
                            let p = PathBuf::from(self.manual_file_path.trim());
                            if p.exists() {
                                let _ = self.cmd_tx.send(WorkerCommand::SandboxPath(p));
                            } else {
                                self.state.lock().unwrap().status_banner =
                                    "Ruta no encontrada para aislar en Sandbox".into();
                            }
                        }
                    });
                }
            }
        });
    }
}

pub fn build_demo_cli_report(telemetry: &TelemetryClient) -> Result<serde_json::Value, String> {
    let cfg = telemetry.config().clone();
    let policy = telemetry.fetch_policy().unwrap_or_default();

    let clickfix_ind =
        evaluate_clipboard_command("powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=")
            .ok_or("ClickFix check failed")?;
    let cf_evt =
        build_clickfix_telemetry(&cfg.employee_id, &cfg.device_id, "demo-cli", &clickfix_ind);
    let cf_synced = telemetry.send_browser_event(&cf_evt);

    let (_, app_evt) = evaluate_app_text(
        "Factura https://аpple-support.com/login",
        "olk.exe",
        &policy.protected_domains,
        &cfg.employee_id,
        &cfg.device_id,
    )
    .ok_or("App homograph check failed")?;
    let app_synced = telemetry.send_browser_event(&app_evt);

    let protected = ProtectedPids::current();
    let mut sys = System::new_all();
    let mut child = Command::new("ping.exe")
        .args(["-n", "30", "127.0.0.1"])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("No se pudo lanzar proceso de prueba ping.exe: {e}"))?;
    thread::sleep(Duration::from_millis(120));
    let sim_usage = ActiveDeviceUsage {
        device: DeviceKind::Webcam,
        app_id: r"C:\Windows\System32\ping.exe".into(),
        exe_name: "ping.exe".into(),
        is_non_packaged: true,
    };
    let priv_hits = enforce_privacy_usages(
        &[sim_usage],
        &default_privacy_whitelist(),
        false,
        true,
        &mut sys,
        &protected,
        &cfg.employee_id,
        &cfg.device_id,
    );
    let _ = child.wait();
    let (priv_alert, priv_evt) = priv_hits
        .into_iter()
        .next()
        .ok_or("Privacy guard did not trigger")?;
    let priv_synced = telemetry.send_browser_event(&priv_evt);

    let demo_dir = env::temp_dir().join(format!("aegisqro_cli_demo_{}", std::process::id()));
    let quarantine = demo_dir.join("Quarantine");
    let _ = fs::create_dir_all(&demo_dir);

    let exe_path = demo_dir.join("factura_noviembre.exe");
    fs::write(&exe_path, vec![0x4Du8; 1024]).map_err(|e| e.to_string())?;
    let (_, exe_rep, _) = execute_or_simulate_sandbox(
        &exe_path,
        &quarantine,
        &cfg.employee_id,
        &cfg.device_id,
        true,
    )?;
    let exe_synced = telemetry.send_sandbox_report(&exe_rep);

    let pdf_path = demo_dir.join("estado_cuenta.pdf");
    fs::write(&pdf_path, b"%PDF-1.7 demo").map_err(|e| e.to_string())?;
    let (_, pdf_rep, _) = execute_or_simulate_sandbox(
        &pdf_path,
        &quarantine,
        &cfg.employee_id,
        &cfg.device_id,
        true,
    )?;
    let pdf_synced = telemetry.send_sandbox_report(&pdf_rep);

    let _ = fs::remove_dir_all(&demo_dir);

    Ok(serde_json::json!({
        "timestamp": now_iso_utc(),
        "policy_version": policy.version,
        "clickfix_synced": cf_synced,
        "app_homograph_synced": app_synced,
        "privacy_action": priv_alert.action_taken,
        "privacy_synced": priv_synced,
        "sandbox_exe_verdict": exe_rep.verdict,
        "sandbox_exe_synced": exe_synced,
        "sandbox_pdf_verdict": pdf_rep.verdict,
        "sandbox_pdf_synced": pdf_synced,
        "pending_queue": telemetry.pending_count()
    }))
}

#[allow(dead_code)]
fn _assert_report_type(_: &WindowsSandboxReport) {}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, WS_OVERLAPPED,
    };

    #[test]
    fn mark_all_read_clears_unread_flag_and_atomic() {
        let cfg = AgentConfig {
            api_endpoints: vec!["http://127.0.0.1:18099/v1".into()],
            api_key: "k".into(),
            employee_id: "emp_042".into(),
            device_id: "win_qro_01".into(),
            data_dir: env::temp_dir(),
        };
        let mut state = SharedAppState::new(&cfg, LocalPreferences::default());
        state.push_alert(AlertRecord {
            id: "1".into(),
            timestamp: now_iso_utc(),
            guard: GuardKind::Terminal,
            event_type: "CLICKFIX_TERMINAL_BLOCKED".into(),
            title: "Test".into(),
            detail: "Detail".into(),
            action_taken: "BLOCKED".into(),
            synced: false,
            unread: true,
        });
        assert!(UNREAD_ALERT_ACTIVE.load(Ordering::SeqCst));
        assert_eq!(state.unread_count(), 1);

        state.mark_all_read();
        assert_eq!(state.unread_count(), 0);
        assert!(!UNREAD_ALERT_ACTIVE.load(Ordering::SeqCst));
    }

    #[test]
    fn restore_and_focus_window_unhides_hidden_win32_window() {
        let class_name: Vec<u16> = "STATIC\0".encode_utf16().collect();
        let title: Vec<u16> = "AegisTestHidden\0".encode_utf16().collect();
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPED,
                0,
                0,
                100,
                100,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        assert!(!hwnd.is_null());
        assert_eq!(unsafe { IsWindowVisible(hwnd) }, 0);

        restore_and_focus_window(hwnd as isize, &egui::Context::default());
        assert_ne!(unsafe { IsWindowVisible(hwnd) }, 0);

        unsafe {
            DestroyWindow(hwnd);
        }
    }
}
