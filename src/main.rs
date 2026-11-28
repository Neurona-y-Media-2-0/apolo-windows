#![windows_subsystem = "windows"]

use aegisqro_windows::guards::sandbox::{
    build_sandbox_report, collect_sandbox_telemetry, compute_file_info,
    evaluate_download_in_sandbox, is_pdf_path, SandboxEvaluation,
};
use aegisqro_windows::telemetry::{AgentConfig, TelemetryClient};
use aegisqro_windows::ui::{
    build_demo_cli_report, load_egui_icon_safe, load_preferences, spawn_guard_worker,
    AegisWindowsApp, SharedAppState,
};
use eframe::egui;
use std::env;
use std::path::Path;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};

fn main() {
    let args: Vec<String> = env::args().collect();
    let cfg = AgentConfig::from_env();
    let telemetry = Arc::new(TelemetryClient::new(cfg.clone()));

    if args.len() >= 2 {
        unsafe {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
        match args[1].as_str() {
            "--guest-monitor" => {
                let target = args
                    .get(2)
                    .map(String::as_str)
                    .unwrap_or("factura_noviembre.exe");
                let path = Path::new(target);
                let is_pdf = is_pdf_path(path);
                let info = compute_file_info(path).unwrap_or_else(|_| {
                    aegisqro_windows::contracts::SandboxFileInfo {
                        filename: path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("sample.exe")
                            .to_string(),
                        sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                            .to_string(),
                        size_bytes: 0,
                    }
                });
                let st = collect_sandbox_telemetry(15000, is_pdf, &info.filename);
                let rep = build_sandbox_report(&cfg.employee_id, &cfg.device_id, info, st, is_pdf);
                let synced = telemetry.send_sandbox_report(&rep);
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                println!("synced={synced}");
                return;
            }
            "--scan-file" => {
                let target = args
                    .get(2)
                    .expect("Uso: AegisQRO.exe --scan-file <ruta>");
                let qdir = cfg.data_dir.join("Quarantine");
                match evaluate_download_in_sandbox(
                    Path::new(target),
                    &qdir,
                    &cfg.employee_id,
                    &cfg.device_id,
                    false,
                ) {
                    Ok(SandboxEvaluation::CleanAllowed { filename, .. }) => {
                        println!(
                            "[AegisQRO] Verificado en Sandbox sin amenazas: {filename} (permitido)"
                        );
                    }
                    Ok(SandboxEvaluation::ThreatIsolated {
                        alert,
                        report: rep,
                        wsb_path: wsb,
                    }) => {
                        let synced = telemetry.send_sandbox_report(&rep);
                        println!(
                            "[AegisQRO] {} | wsb={} | synced={synced}",
                            alert.title,
                            wsb.display()
                        );
                    }
                    Err(err) => {
                        eprintln!("[AegisQRO] Error: {err}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            "--demo-cli" => match build_demo_cli_report(&telemetry) {
                Ok(summary) => {
                    println!("{}", serde_json::to_string_pretty(&summary).unwrap());
                    return;
                }
                Err(err) => {
                    eprintln!("[AegisQRO] Demo CLI error: {err}");
                    std::process::exit(1);
                }
            },
            _ => {}
        }
    }

    let prefs = load_preferences(&cfg.data_dir);
    let state = Arc::new(Mutex::new(SharedAppState::new(&cfg, prefs)));
    let (cmd_tx, cmd_rx) = mpsc::channel();

    spawn_guard_worker(Arc::clone(&state), Arc::clone(&telemetry), cmd_rx);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([980.0, 680.0])
            .with_min_inner_size([760.0, 540.0])
            .with_icon(load_egui_icon_safe())
            .with_title("AegisQRO Windows — Endpoint Protection"),
        ..Default::default()
    };

    let data_dir = cfg.data_dir.clone();
    if let Err(err) = eframe::run_native(
        "AegisQRO Windows",
        options,
        Box::new(move |cc| Ok(Box::new(AegisWindowsApp::new(cc, state, data_dir, cmd_tx)))),
    ) {
        eprintln!("[AegisQRO] Error iniciando UI nativa: {err}");
    }
}
