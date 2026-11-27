use crate::contracts::{BrowserEventDetails, BrowserTelemetryEvent};
use crate::guards::{is_safe_to_kill, now_iso_utc, AlertRecord, GuardKind, ProtectedPids};
use std::collections::HashSet;
use sysinfo::System;
use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION};
use winreg::enums::HKEY_CURRENT_USER;
use winreg::RegKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceKind {
    Webcam,
    Microphone,
}

impl DeviceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DeviceKind::Webcam => "Cámara",
            DeviceKind::Microphone => "Micrófono",
        }
    }

    pub fn event_type(self) -> &'static str {
        match self {
            DeviceKind::Webcam => "CAMERA_UNAUTHORIZED_BLOCKED",
            DeviceKind::Microphone => "MIC_UNAUTHORIZED_BLOCKED",
        }
    }

    pub fn url_prefix(self) -> &'static str {
        match self {
            DeviceKind::Webcam => "device://webcam",
            DeviceKind::Microphone => "device://mic",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveDeviceUsage {
    pub device: DeviceKind,
    pub app_id: String,
    pub exe_name: String,
    pub is_non_packaged: bool,
}

pub fn default_privacy_whitelist() -> Vec<String> {
    vec![
        "ms-teams.exe",
        "teams.exe",
        "zoom.exe",
        "obs64.exe",
        "chrome.exe",
        "msedge.exe",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// Convierte claves `NonPackaged` del Registro (`C:#Users#...#app.exe`) en `(ruta_completa, exe_lowercase)`.
pub fn decode_non_packaged_key(subkey_name: &str) -> (String, String) {
    let full_path = subkey_name.replace('#', "\\");
    let exe_name = full_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(subkey_name)
        .trim()
        .to_ascii_lowercase();
    (full_path, exe_name)
}

/// Extrae un identificador legible para apps empaquetadas UWP (`Microsoft.WindowsCamera_8wekyb3d8bbwe`).
pub fn decode_packaged_key(subkey_name: &str) -> String {
    subkey_name
        .split('_')
        .next()
        .unwrap_or(subkey_name)
        .trim()
        .to_ascii_lowercase()
}

pub fn is_session_active_values(start_time: Option<u64>, stop_time: Option<u64>) -> bool {
    matches!((start_time, stop_time), (Some(start), Some(0)) if start > 0)
}

pub fn is_remote_session() -> bool {
    unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

fn read_device_subkeys(device: DeviceKind, sub_path: &str) -> Vec<ActiveDeviceUsage> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(base) = hkcu.open_subkey(sub_path) else {
        return Vec::new();
    };

    let mut active = Vec::new();
    for name in base.enum_keys().flatten() {
        if name.eq_ignore_ascii_case("NonPackaged") {
            if let Ok(np_key) = base.open_subkey(&name) {
                for np_name in np_key.enum_keys().flatten() {
                    if let Ok(app_key) = np_key.open_subkey(&np_name) {
                        let start: Option<u64> = app_key.get_value("LastUsedTimeStart").ok();
                        let stop: Option<u64> = app_key.get_value("LastUsedTimeStop").ok();
                        if is_session_active_values(start, stop) {
                            let (full_path, exe_name) = decode_non_packaged_key(&np_name);
                            active.push(ActiveDeviceUsage {
                                device,
                                app_id: full_path,
                                exe_name,
                                is_non_packaged: true,
                            });
                        }
                    }
                }
            }
        } else if let Ok(app_key) = base.open_subkey(&name) {
            let start: Option<u64> = app_key.get_value("LastUsedTimeStart").ok();
            let stop: Option<u64> = app_key.get_value("LastUsedTimeStop").ok();
            if is_session_active_values(start, stop) {
                let exe_name = decode_packaged_key(&name);
                active.push(ActiveDeviceUsage {
                    device,
                    app_id: name,
                    exe_name,
                    is_non_packaged: false,
                });
            }
        }
    }
    active
}

pub fn read_active_consent_store() -> Vec<ActiveDeviceUsage> {
    let mut out = read_device_subkeys(
        DeviceKind::Webcam,
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam",
    );
    out.extend(read_device_subkeys(
        DeviceKind::Microphone,
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone",
    ));
    out
}

pub fn should_block_device_usage(
    usage: &ActiveDeviceUsage,
    whitelist: &[String],
    remote_session: bool,
    block_on_remote: bool,
) -> bool {
    if remote_session && block_on_remote {
        return true;
    }
    let exe_l = usage.exe_name.to_ascii_lowercase();
    let app_l = usage.app_id.to_ascii_lowercase();
    !whitelist.iter().any(|allowed| {
        let w = allowed.trim().to_ascii_lowercase();
        !w.is_empty() && (exe_l == w || app_l.contains(&w))
    })
}

pub fn build_privacy_telemetry(
    employee_id: &str,
    device_id: &str,
    usage: &ActiveDeviceUsage,
    remote_session: bool,
) -> BrowserTelemetryEvent {
    let tag = if remote_session {
        "PrivacyGuard-RDP"
    } else {
        "PrivacyGuard"
    };
    BrowserTelemetryEvent {
        employee_id: employee_id.to_string(),
        device_id: device_id.to_string(),
        timestamp: now_iso_utc(),
        event_type: usage.device.event_type().to_string(),
        details: BrowserEventDetails {
            original_url: format!("{}/{}", usage.device.url_prefix(), usage.exe_name),
            punycode_url: format!("{}/{}", usage.device.url_prefix(), usage.app_id),
            detected_script: tag.to_string(),
            similarity_score: if remote_session { 0.99 } else { 0.95 },
            action_taken: "BLOCKED".to_string(),
        },
    }
}

#[allow(clippy::too_many_arguments)]
pub fn enforce_privacy_usages(
    usages: &[ActiveDeviceUsage],
    whitelist: &[String],
    remote_session: bool,
    block_on_remote: bool,
    sys: &mut System,
    protected: &ProtectedPids,
    employee_id: &str,
    device_id: &str,
) -> Vec<(AlertRecord, BrowserTelemetryEvent)> {
    let blocked: Vec<&ActiveDeviceUsage> = usages
        .iter()
        .filter(|u| should_block_device_usage(u, whitelist, remote_session, block_on_remote))
        .collect();

    if blocked.is_empty() {
        return Vec::new();
    }

    sys.refresh_processes();
    let mut results = Vec::new();
    let mut killed_pids = HashSet::new();

    for usage in blocked {
        let target_exe = usage.exe_name.to_ascii_lowercase();
        let mut killed_any = false;

        for proc_item in sys.processes().values() {
            let pid = proc_item.pid().as_u32();
            let pname = proc_item.name().to_ascii_lowercase();
            let exe_matches = pname == target_exe
                || proc_item
                    .exe()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .map(|s| s.eq_ignore_ascii_case(&target_exe))
                    .unwrap_or(false);

            if exe_matches
                && is_safe_to_kill(pid, &pname, protected)
                && !killed_pids.contains(&pid)
                && proc_item.kill()
            {
                killed_pids.insert(pid);
                killed_any = true;
            }
        }

        let evt = build_privacy_telemetry(employee_id, device_id, usage, remote_session);
        let action = if killed_any { "KILLED" } else { "BLOCKED_ALERT" };
        let alert = AlertRecord {
            id: format!(
                "priv-{}-{}",
                usage.exe_name,
                chrono::Utc::now().timestamp_millis()
            ),
            timestamp: now_iso_utc(),
            guard: GuardKind::Privacy,
            event_type: evt.event_type.clone(),
            title: format!(
                "{} no autorizada ({})",
                usage.device.as_str(),
                usage.exe_name
            ),
            detail: if remote_session {
                format!("Acceso remoto detectado en {}", usage.app_id)
            } else {
                format!("Proceso fuera de whitelist: {}", usage.app_id)
            },
            action_taken: action.to_string(),
            synced: false,
            unread: true,
        };
        results.push((alert, evt));
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_non_packaged_and_packaged_consent_keys() {
        let (path, exe) =
            decode_non_packaged_key("C:#Users#Rogue#AppData#Local#Temp#spycam.exe");
        assert_eq!(path, r"C:\Users\Rogue\AppData\Local\Temp\spycam.exe");
        assert_eq!(exe, "spycam.exe");

        let pkg = decode_packaged_key("Microsoft.WindowsCamera_8wekyb3d8bbwe");
        assert_eq!(pkg, "microsoft.windowscamera");
    }

    #[test]
    fn detects_active_consent_store_timestamps() {
        assert!(is_session_active_values(Some(133700000000000000), Some(0)));
        assert!(!is_session_active_values(
            Some(133700000000000000),
            Some(133700000000000100)
        ));
        assert!(!is_session_active_values(Some(0), Some(0)));
        assert!(!is_session_active_values(None, Some(0)));
    }

    #[test]
    fn enforces_whitelist_and_remote_session_rules() {
        let whitelist = default_privacy_whitelist();
        let allowed_app = ActiveDeviceUsage {
            device: DeviceKind::Webcam,
            app_id: r"C:\Program Files\Zoom\bin\zoom.exe".into(),
            exe_name: "zoom.exe".into(),
            is_non_packaged: true,
        };
        let rogue_app = ActiveDeviceUsage {
            device: DeviceKind::Microphone,
            app_id: r"C:\Temp\silent_recorder.exe".into(),
            exe_name: "silent_recorder.exe".into(),
            is_non_packaged: true,
        };

        assert!(!should_block_device_usage(&allowed_app, &whitelist, false, true));
        assert!(should_block_device_usage(&rogue_app, &whitelist, false, true));
        // En sesión remota estricta bloquea incluso whitelist
        assert!(should_block_device_usage(&allowed_app, &whitelist, true, true));
    }
}
