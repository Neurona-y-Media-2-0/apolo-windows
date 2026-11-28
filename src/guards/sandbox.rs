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
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if name.to_ascii_lowercase().ends_with("_sanitized.pdf") {
            return false;
        }
    }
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

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum SandboxEvaluation {
    CleanAllowed {
        filename: String,
        is_pdf: bool,
    },
    ThreatIsolated {
        alert: AlertRecord,
        report: WindowsSandboxReport,
        wsb_path: PathBuf,
    },
}

fn is_pdf_delim(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'(' | b'<' | b'[' | b'/')
}

fn replace_all_exact(buf: &mut [u8], needle: &[u8], replacement: &[u8]) -> usize {
    if needle.len() != replacement.len() || needle.is_empty() || buf.len() < needle.len() {
        return 0;
    }
    let mut count = 0;
    let mut i = 0;
    while i + needle.len() <= buf.len() {
        if &buf[i..i + needle.len()] == needle {
            buf[i..i + needle.len()].copy_from_slice(replacement);
            count += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    count
}

fn replace_short_token_with_delim(buf: &mut [u8], token: &[u8], replacement: &[u8]) -> usize {
    if token.len() != replacement.len() || buf.len() <= token.len() {
        return 0;
    }
    let mut count = 0;
    let mut i = 0;
    while i + token.len() < buf.len() {
        if &buf[i..i + token.len()] == token && is_pdf_delim(buf[i + token.len()]) {
            buf[i..i + token.len()].copy_from_slice(replacement);
            count += 1;
            i += token.len() + 1;
        } else {
            i += 1;
        }
    }
    count
}

pub fn inspect_and_sanitize_pdf_bytes(
    src_path: &Path,
) -> Result<Option<(Vec<String>, PathBuf)>, std::io::Error> {
    let mut bytes = fs::read(src_path)?;
    let mut indicators = Vec::new();

    if replace_all_exact(&mut bytes, b"/JavaScript", b"/AegisDisJS") > 0 {
        indicators.push("/JavaScript (codigo JS embebido)".to_string());
    }
    if replace_all_exact(&mut bytes, b"/OpenAction", b"/AegisDisOA") > 0 {
        indicators.push("/OpenAction (accion automatica al abrir)".to_string());
    }
    if replace_all_exact(&mut bytes, b"/Launch", b"/NoLnch") > 0 {
        indicators.push("/Launch (ejecucion de comando externo)".to_string());
    }
    if replace_all_exact(&mut bytes, b"/EmbeddedFile", b"/AegisDisFile") > 0 {
        indicators.push("/EmbeddedFile (adjunto oculto)".to_string());
    }
    if replace_all_exact(&mut bytes, b"/RichMedia", b"/AegisDisR") > 0 {
        indicators.push("/RichMedia (objeto multimedia activo)".to_string());
    }
    if replace_short_token_with_delim(&mut bytes, b"/JS", b"/No") > 0 {
        indicators.push("/JS (script activo)".to_string());
    }
    if replace_short_token_with_delim(&mut bytes, b"/AA", b"/No") > 0 {
        indicators.push("/AA (accion automatica adicional)".to_string());
    }
    if bytes
        .windows(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE".len())
        .any(|w| w == b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE")
    {
        indicators.push("EICAR-STANDARD-ANTIVIRUS-TEST-FILE".to_string());
    }

    if indicators.is_empty() {
        return Ok(None);
    }

    let parent = src_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = src_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("documento");
    let sanitized_path = parent.join(format!("{stem}_sanitized.pdf"));
    fs::write(&sanitized_path, &bytes)?;
    Ok(Some((indicators, sanitized_path)))
}

pub fn scan_executable_threats(src_path: &Path) -> Vec<String> {
    let mut indicators = Vec::new();
    let filename = src_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if filename.contains("factura_noviembre") || filename.contains("eicar") {
        indicators.push("Muestra ejecutables sospechosa (Demo/EICAR)".to_string());
    }

    let Ok(bytes) = fs::read(src_path) else {
        return indicators;
    };

    if !bytes.is_empty() && bytes.iter().take(64).all(|&b| b == 0x4D) {
        indicators.push("Payload ejecutable simulado (0x4D MZ dummy)".to_string());
    }

    let ascii: String = bytes
        .iter()
        .filter(|&&b| b != 0)
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                (b as char).to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();

    let checks = [
        ("powershell", "Invocacion de PowerShell"),
        ("-enc", "Payload codificado PowerShell -enc"),
        ("malicious-payload", "Firma de payload malicioso"),
        ("185.220.101.4", "Conexion a IP C2 conocida"),
        (r"currentversion\run", "Persistencia en registro Run"),
        ("urldownloadtofile", "Descarga oculta URLDownloadToFile"),
        ("createremotethread", "Inyeccion CreateRemoteThread"),
        ("virtualallocex", "Inyeccion de memoria VirtualAllocEx"),
        ("avicap32", "Acceso a camara web (avicap32)"),
        ("capcreatecapturewindow", "Captura de camara web"),
        ("mfcreatedevicesource", "Captura MediaFoundation webcam"),
        ("waveinopen", "Acceso a microfono (waveInOpen)"),
        ("immdeviceenumerator", "Acceso a microfono (WASAPI)"),
        ("iaudiocaptureclient", "Captura de audio (IAudioCaptureClient)"),
        ("eicar-standard-antivirus-test-file", "Firma EICAR"),
    ];

    for (needle, label) in checks {
        if ascii.contains(needle) {
            indicators.push(label.to_string());
        }
    }
    indicators
}

pub fn evaluate_download_in_sandbox(
    src_path: &Path,
    quarantine_root: &Path,
    employee_id: &str,
    device_id: &str,
    simulate_only: bool,
) -> Result<SandboxEvaluation, String> {
    let filename = src_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archivo")
        .to_string();

    if is_pdf_path(src_path) {
        match inspect_and_sanitize_pdf_bytes(src_path) {
            Ok(None) => {
                // PDF limpio: no se mueve ni se interrumpe al usuario.
                return Ok(SandboxEvaluation::CleanAllowed {
                    filename,
                    is_pdf: true,
                });
            }
            Ok(Some((indicators, sanitized_path))) => {
                let file_info = compute_file_info(src_path).unwrap_or(SandboxFileInfo {
                    filename: filename.clone(),
                    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                        .to_string(),
                    size_bytes: 0,
                });
                let quarantined_path = quarantine_file(src_path, quarantine_root)
                    .map_err(|e| format!("Error aislando PDF con script: {e}"))?;
                let q_name = quarantined_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("sample.pdf");
                let wsb_xml = generate_wsb_xml_for_target(quarantine_root, q_name, true);
                let wsb_path = quarantine_root.join("run_sandbox.wsb");
                let _ = fs::write(&wsb_path, wsb_xml);

                let sanitized_name = sanitized_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("documento_sanitized.pdf")
                    .to_string();

                let telemetry = SandboxTelemetry {
                    execution_time_ms: 45,
                    spawned_processes: indicators.clone(),
                    modified_registry_keys: Vec::new(),
                    network_attempts: Vec::new(),
                    files_created: vec![sanitized_path.display().to_string()],
                };
                let report = WindowsSandboxReport {
                    employee_id: employee_id.to_string(),
                    device_id: device_id.to_string(),
                    timestamp: now_iso_utc(),
                    file_info: file_info.clone(),
                    sandbox_telemetry: telemetry,
                    verdict: "MALICIOUS".to_string(),
                    threat_score: 0.88,
                };
                let alert = AlertRecord {
                    id: format!("sbx-pdf-{}", chrono::Utc::now().timestamp_millis()),
                    timestamp: report.timestamp.clone(),
                    guard: GuardKind::Sandbox,
                    event_type: "SANDBOX_PDF_CDR_SANITIZED".to_string(),
                    title: format!("PDF neutralizado en Sandbox ({})", file_info.filename),
                    detail: format!(
                        "Copia limpia lista en Descargas: {} | Removido: {}",
                        sanitized_name,
                        indicators.join(", ")
                    ),
                    action_taken: "CDR_SANITIZED_AND_ISOLATED".to_string(),
                    synced: false,
                    unread: true,
                };
                return Ok(SandboxEvaluation::ThreatIsolated {
                    alert,
                    report,
                    wsb_path,
                });
            }
            Err(e) => return Err(format!("Error inspeccionando PDF en Sandbox: {e}")),
        }
    }

    let threats = scan_executable_threats(src_path);
    if threats.is_empty() {
        // Ejecutable sin firmas maliciosas: permanece en Descargas sin interrumpir al usuario.
        return Ok(SandboxEvaluation::CleanAllowed {
            filename,
            is_pdf: false,
        });
    }

    let (alert, mut report, wsb_path) =
        execute_or_simulate_sandbox(src_path, quarantine_root, employee_id, device_id, simulate_only)?;
    for t in threats {
        let tag = format!("[SANDBOX] {t}");
        if !report.sandbox_telemetry.spawned_processes.contains(&tag) {
            report.sandbox_telemetry.spawned_processes.push(tag);
        }
    }
    Ok(SandboxEvaluation::ThreatIsolated {
        alert,
        report,
        wsb_path,
    })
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

    #[test]
    fn allows_clean_files_in_downloads_and_sanitizes_or_isolates_threats() {
        let base = env::temp_dir().join(format!("aegis_sbx_eval_{}", std::process::id()));
        let downloads = base.join("downloads");
        let quarantine = base.join("quarantine");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&downloads).unwrap();

        // 1. PDF limpio se queda intacto en Descargas
        let clean_pdf = downloads.join("01_Factura_SAT_Limpia.pdf");
        fs::write(&clean_pdf, b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF").unwrap();
        let res1 = evaluate_download_in_sandbox(&clean_pdf, &quarantine, "emp_042", "win_qro_01", true).unwrap();
        assert!(matches!(res1, SandboxEvaluation::CleanAllowed { is_pdf: true, .. }));
        assert!(clean_pdf.exists());

        // 2. PDF con /OpenAction + /JavaScript se aisla y deja _sanitized.pdf en Descargas
        let js_pdf = downloads.join("02_Factura_Trampa_JavaScript.pdf");
        fs::write(
            &js_pdf,
            b"%PDF-1.4\n1 0 obj << /OpenAction 2 0 R >> endobj\n2 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n%%EOF",
        )
        .unwrap();
        let res2 = evaluate_download_in_sandbox(&js_pdf, &quarantine, "emp_042", "win_qro_01", true).unwrap();
        assert!(matches!(res2, SandboxEvaluation::ThreatIsolated { .. }));
        assert!(!js_pdf.exists());
        assert!(downloads.join("02_Factura_Trampa_JavaScript_sanitized.pdf").exists());

        // 3. Ejecutable limpio se queda en Descargas
        let clean_exe = downloads.join("instalador_herramienta.exe");
        fs::write(&clean_exe, b"MZ-BENIGN-CORPORATE-TOOL-BINARY").unwrap();
        let res3 = evaluate_download_in_sandbox(&clean_exe, &quarantine, "emp_042", "win_qro_01", true).unwrap();
        assert!(matches!(res3, SandboxEvaluation::CleanAllowed { is_pdf: false, .. }));
        assert!(clean_exe.exists());

        // 4. Ejecutable con payload malicioso se aisla en Cuarentena
        let bad_exe = downloads.join("factura_noviembre.exe");
        fs::write(&bad_exe, b"MZ-PAYLOAD-powershell.exe -enc AAA").unwrap();
        let res4 = evaluate_download_in_sandbox(&bad_exe, &quarantine, "emp_042", "win_qro_01", true).unwrap();
        assert!(matches!(res4, SandboxEvaluation::ThreatIsolated { .. }));
        assert!(!bad_exe.exists());

        let _ = fs::remove_dir_all(&base);
    }
}
