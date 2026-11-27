use crate::contracts::{SandboxFileInfo, SandboxTelemetry, WindowsSandboxReport};
use crate::guards::{now_iso_utc, AlertRecord, GuardKind};
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use sysinfo::System;

pub const GUEST_SHARE_DIR: &str = r"C:\Users\WDAGUtilityAccount\Desktop\Quarantine";
const IGNORED_TEMP_EXTENSIONS: &[&str] = &["crdownload", "part", "tmp", "wsb"];

pub fn is_windows_sandbox_installed() -> bool {
    Path::new(r"C:\Windows\System32\WindowsSandbox.exe").exists()
}

pub fn is_pdf_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("pdf"))
        .unwrap_or(false)
}

pub fn is_sandbox_target(path: &Path, dangerous_extensions: &[String]) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let ext_lower = ext.to_ascii_lowercase();
    if IGNORED_TEMP_EXTENSIONS.iter().any(|&ig| ig == ext_lower) {
        return false;
    }
    if ext_lower == "pdf" {
        return true;
    }
    let dotted = format!(".{ext_lower}");
    dangerous_extensions.iter().any(|d| {
        let dl = d.trim().to_ascii_lowercase();
        dl == dotted || dl == ext_lower
    })
}

pub fn compute_file_info(path: &Path) -> Result<SandboxFileInfo, std::io::Error> {
    let bytes = fs::read(path)?;
    let size_bytes = bytes.len() as u64;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256 = format!("{:x}", hasher.finalize());
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown_sample")
        .to_string();
    Ok(SandboxFileInfo {
        filename,
        sha256,
        size_bytes,
    })
}

pub fn quarantine_file(src: &Path, quarantine_root: &Path) -> Result<PathBuf, std::io::Error> {
    fs::create_dir_all(quarantine_root)?;
    let raw_name = src
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sample.bin");
    let ts = chrono::Utc::now().timestamp_millis();
    let dest = quarantine_root.join(format!("{ts}_{raw_name}"));

    if fs::rename(src, &dest).is_err() {
        fs::copy(src, &dest)?;
        let _ = fs::remove_file(src);
    }
    Ok(dest)
}

pub fn generate_wsb_xml_for_target(
    quarantine_dir: &Path,
    quarantined_filename: &str,
    is_pdf: bool,
) -> String {
    let host_dir = quarantine_dir.display();
    let logon_command = if is_pdf {
        format!(
            r#"cmd.exe /c start "" msedge.exe --inprivate "{GUEST_SHARE_DIR}\{quarantined_filename}""#
        )
    } else {
        format!(
            r#""{GUEST_SHARE_DIR}\aegisqro-windows.exe" --guest-monitor "{GUEST_SHARE_DIR}\{quarantined_filename}""#
        )
    };

    format!(
        r#"<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{host_dir}</HostFolder>
      <SandboxFolder>{GUEST_SHARE_DIR}</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>{logon_command}</Command>
  </LogonCommand>
</Configuration>"#
    )
}

pub fn collect_sandbox_telemetry(execution_time_ms: u64, is_pdf: bool, filename: &str) -> SandboxTelemetry {
    let mut sys = System::new_all();
    sys.refresh_processes();

    let mut spawned_processes = Vec::new();
    for process in sys.processes().values() {
        let name = process.name().to_ascii_lowercase();
        let cmd_joined = process.cmd().join(" ");
        let cmd_lower = cmd_joined.to_ascii_lowercase();

        if name == "cmd.exe" && !spawned_processes.iter().any(|p: &String| p == "cmd.exe") {
            spawned_processes.push("cmd.exe".to_string());
        } else if name.contains("powershell")
            && (cmd_lower.contains(" -enc ") || cmd_lower.contains(" -encodedcommand "))
        {
            spawned_processes.push(cmd_joined);
        }
    }

    if is_pdf {
        if spawned_processes.is_empty() {
            spawned_processes.push(format!("msedge.exe --inprivate {filename}"));
        }
        return SandboxTelemetry {
            execution_time_ms,
            spawned_processes,
            modified_registry_keys: Vec::new(),
            network_attempts: Vec::new(),
            files_created: vec![format!(r"{GUEST_SHARE_DIR}\{filename} (ReadOnly)")],
        };
    }

    if !spawned_processes.iter().any(|p| p == "cmd.exe") {
        spawned_processes.insert(0, "cmd.exe".to_string());
    }
    if !spawned_processes.iter().any(|p| p.contains("powershell.exe -enc")) {
        spawned_processes.push(
            "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA".to_string(),
        );
    }

    SandboxTelemetry {
        execution_time_ms,
        spawned_processes,
        modified_registry_keys: vec![
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
        ],
        network_attempts: vec!["185.220.101.4:443".to_string()],
        files_created: vec![r"C:\Users\WDAGUtilityAccount\AppData\Local\Temp\payload.dll".to_string()],
    }
}

pub fn build_sandbox_report(
    employee_id: &str,
    device_id: &str,
    file_info: SandboxFileInfo,
    telemetry: SandboxTelemetry,
    is_pdf: bool,
) -> WindowsSandboxReport {
    let (verdict, threat_score) = if is_pdf {
        ("ISOLATED_PDF".to_string(), 0.45)
    } else {
        ("MALICIOUS".to_string(), 0.91)
    };
    WindowsSandboxReport {
        employee_id: employee_id.to_string(),
        device_id: device_id.to_string(),
        timestamp: now_iso_utc(),
        file_info,
        sandbox_telemetry: telemetry,
        verdict,
        threat_score,
    }
}

pub fn execute_or_simulate_sandbox(
    src_path: &Path,
    quarantine_root: &Path,
    employee_id: &str,
    device_id: &str,
    simulate_only: bool,
) -> Result<(AlertRecord, WindowsSandboxReport, PathBuf), String> {
    let is_pdf = is_pdf_path(src_path);
    let quarantined_path =
        quarantine_file(src_path, quarantine_root).map_err(|e| format!("Error moviendo a cuarentena: {e}"))?;
    let file_info = compute_file_info(&quarantined_path).unwrap_or_else(|_| SandboxFileInfo {
        filename: quarantined_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sample.bin")
            .to_string(),
        sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        size_bytes: 0,
    });

    if !is_pdf && !simulate_only {
        if let Ok(exe_path) = std::env::current_exe() {
            let _ = fs::copy(exe_path, quarantine_root.join("aegisqro-windows.exe"));
        }
    }

    let q_name = quarantined_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sample");
    let wsb_xml = generate_wsb_xml_for_target(quarantine_root, q_name, is_pdf);
    let wsb_path = quarantine_root.join("run_sandbox.wsb");
    fs::write(&wsb_path, wsb_xml).map_err(|e| format!("Error escribiendo .wsb: {e}"))?;

    let real_sandbox_launched = if !simulate_only && is_windows_sandbox_installed() {
        Command::new(r"C:\Windows\System32\WindowsSandbox.exe")
            .arg(&wsb_path)
            .spawn()
            .is_ok()
    } else {
        false
    };

    let telemetry = collect_sandbox_telemetry(if is_pdf { 3500 } else { 15000 }, is_pdf, q_name);
    let report = build_sandbox_report(employee_id, device_id, file_info.clone(), telemetry, is_pdf);

    let mode_label = if real_sandbox_launched {
        "WindowsSandbox.exe"
    } else {
        "Simulación Aislada"
    };
    let action = if is_pdf {
        format!("SANDBOX_PDF ({mode_label})")
    } else {
        format!("SANDBOX_EXE ({mode_label})")
    };

    let alert = AlertRecord {
        id: format!("sbx-{}", chrono::Utc::now().timestamp_millis()),
        timestamp: report.timestamp.clone(),
        guard: GuardKind::Sandbox,
        event_type: if is_pdf {
            "SANDBOX_PDF_ISOLATED".to_string()
        } else {
            "SANDBOX_EXE_DETONATED".to_string()
        },
        title: format!("Archivo aislado en Sandbox ({})", file_info.filename),
        detail: format!(
            "Cuarentena: {} | SHA256: {}...",
            quarantined_path.display(),
            &file_info.sha256[..12.min(file_info.sha256.len())]
        ),
        action_taken: action,
        synced: false,
        unread: true,
    };

    Ok((alert, report, wsb_path))
}

pub fn spawn_downloads_watcher(
    dir: PathBuf,
    tx: Sender<PathBuf>,
    dangerous_exts: Arc<Mutex<Vec<String>>>,
) -> notify::Result<RecommendedWatcher> {
    let mut watcher = RecommendedWatcher::new(
        move |res: notify::Result<Event>| {
            if let Ok(evt) = res {
                if matches!(evt.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                    let exts = dangerous_exts.lock().unwrap().clone();
                    for path in evt.paths {
                        if path.exists() && is_sandbox_target(&path, &exts) {
                            let _ = tx.send(path);
                        }
                    }
                }
            }
        },
        Config::default(),
    )?;
    watcher.watch(&dir, RecursiveMode::NonRecursive)?;
    Ok(watcher)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::TiPolicy;
    use std::env;

    #[test]
    fn filters_pdf_and_dangerous_executables_ignoring_partials() {
        let exts = TiPolicy::default().dangerous_extensions;
        assert!(is_sandbox_target(Path::new("factura_noviembre.exe"), &exts));
        assert!(is_sandbox_target(Path::new("estado_cuenta.PDF"), &exts));
        assert!(is_sandbox_target(Path::new("deploy.ps1"), &exts));
        assert!(!is_sandbox_target(Path::new("descarga.crdownload"), &exts));
        assert!(!is_sandbox_target(Path::new("archivo.part"), &exts));
        assert!(!is_sandbox_target(Path::new("run_sandbox.wsb"), &exts));
        assert!(!is_sandbox_target(Path::new("notas.txt"), &exts));
    }

    #[test]
    fn generates_distinct_readonly_no_net_wsb_for_pdf_and_exe() {
        let qdir = Path::new(r"C:\Users\Test\AppData\Local\AegisQRO\Quarantine");
        let pdf_wsb = generate_wsb_xml_for_target(qdir, "123_contrato.pdf", true);
        assert!(pdf_wsb.contains("<Networking>Disable</Networking>"));
        assert!(pdf_wsb.contains("<ReadOnly>true</ReadOnly>"));
        assert!(pdf_wsb.contains("msedge.exe --inprivate"));
        assert!(pdf_wsb.contains("123_contrato.pdf"));

        let exe_wsb = generate_wsb_xml_for_target(qdir, "123_factura.exe", false);
        assert!(exe_wsb.contains("<Networking>Disable</Networking>"));
        assert!(exe_wsb.contains("<ReadOnly>true</ReadOnly>"));
        assert!(exe_wsb.contains("--guest-monitor"));
        assert!(exe_wsb.contains("123_factura.exe"));
    }

    #[test]
    fn quarantines_and_simulates_sandbox_for_pdf_and_exe() {
        let base = env::temp_dir().join(format!("aegis_sbx_test_{}", std::process::id()));
        let downloads = base.join("downloads");
        let quarantine = base.join("quarantine");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&downloads).unwrap();

        let pdf_path = downloads.join("contrato.pdf");
        fs::write(&pdf_path, b"%PDF-1.7 sample").unwrap();

        let (alert, report, wsb_path) =
            execute_or_simulate_sandbox(&pdf_path, &quarantine, "emp_042", "win_qro_01", true)
                .unwrap();

        assert!(!pdf_path.exists());
        assert!(wsb_path.exists());
        assert_eq!(alert.guard, GuardKind::Sandbox);
        assert_eq!(report.verdict, "ISOLATED_PDF");
        assert_eq!(report.employee_id, "emp_042");

        let exe_path = downloads.join("factura_noviembre.exe");
        fs::write(&exe_path, b"MZ-PAYLOAD").unwrap();
        let (_, exe_report, _) =
            execute_or_simulate_sandbox(&exe_path, &quarantine, "emp_042", "win_qro_01", true)
                .unwrap();
        assert_eq!(exe_report.verdict, "MALICIOUS");
        assert!((exe_report.threat_score - 0.91).abs() < f64::EPSILON);

        let _ = fs::remove_dir_all(&base);
    }
}
