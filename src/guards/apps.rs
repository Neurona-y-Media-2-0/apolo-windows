use crate::contracts::{BrowserEventDetails, BrowserTelemetryEvent};
use crate::guards::{now_iso_utc, AlertRecord, GuardKind};
use crate::homograph::{analyze_url_with, detect_url_spoofing};
use sysinfo::{Pid, System};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

const BROWSER_BINARIES: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
];

const COMMUNICATION_APPS: &[&str] = &[
    "olk.exe",
    "outlook.exe",
    "hxoutlook.exe",
    "thunderbird.exe",
    "ms-teams.exe",
    "teams.exe",
    "slack.exe",
    "whatsapp.exe",
    "telegram.exe",
    "discord.exe",
    "acrobat.exe",
    "acrord32.exe",
    "winword.exe",
    "excel.exe",
];

pub fn foreground_process_info(sys: &mut System) -> Option<(u32, String)> {
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.is_null() {
        return None;
    }
    let mut pid: u32 = 0;
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    if pid == 0 {
        return None;
    }
    sys.refresh_process(Pid::from_u32(pid));
    sys.process(Pid::from_u32(pid))
        .map(|p| (pid, p.name().to_string()))
}

pub fn is_browser_process(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    BROWSER_BINARIES.iter().any(|&b| b == lower)
}

pub fn is_communication_app(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    COMMUNICATION_APPS.iter().any(|&a| a == lower)
}

pub fn extract_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for raw_token in text.split_whitespace() {
        let token = raw_token
            .trim_start_matches(|c: char| matches!(c, '<' | '>' | '"' | '\'' | '(' | '['))
            .trim_end_matches(|c: char| {
                matches!(
                    c,
                    '<' | '>' | '"' | '\'' | '(' | ')' | '[' | ']' | '.' | ',' | ';' | '!' | '?'
                )
            });
        let lower = token.to_ascii_lowercase();
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("data:text/html")
        {
            urls.push(token.to_string());
        }
    }
    urls
}

/// Evalúa URLs dentro de texto copiado desde aplicaciones nativas (correo, mensajería, etc.).
pub fn evaluate_app_text(
    text: &str,
    foreground_exe: &str,
    protected_domains: &[String],
    employee_id: &str,
    device_id: &str,
) -> Option<(AlertRecord, BrowserTelemetryEvent)> {
    for url in extract_urls(text) {
        if let Some(spoof) = detect_url_spoofing(&url, protected_domains) {
            let evt = BrowserTelemetryEvent {
                employee_id: employee_id.to_string(),
                device_id: device_id.to_string(),
                timestamp: now_iso_utc(),
                event_type: spoof.event_type.clone(),
                details: BrowserEventDetails {
                    original_url: url.clone(),
                    punycode_url: url.clone(),
                    detected_script: spoof.script_label.clone(),
                    similarity_score: spoof.similarity_score,
                    action_taken: "BLOCKED".to_string(),
                },
            };
            let alert = AlertRecord {
                id: format!("app-{}", chrono::Utc::now().timestamp_millis()),
                timestamp: evt.timestamp.clone(),
                guard: GuardKind::Apps,
                event_type: evt.event_type.clone(),
                title: format!("Enlace peligroso en {foreground_exe}"),
                detail: format!("{} ({url})", spoof.reason),
                action_taken: "CLIPBOARD_CLEARED".to_string(),
                synced: false,
                unread: true,
            };
            return Some((alert, evt));
        }

        let res = analyze_url_with(&url, protected_domains);
        if res.is_suspicious {
            let evt = BrowserTelemetryEvent {
                employee_id: employee_id.to_string(),
                device_id: device_id.to_string(),
                timestamp: now_iso_utc(),
                event_type: res.event_type.clone(),
                details: BrowserEventDetails {
                    original_url: res.original_url.clone(),
                    punycode_url: res.punycode_url.clone(),
                    detected_script: res.detected_script.clone(),
                    similarity_score: res.similarity_score,
                    action_taken: "BLOCKED".to_string(),
                },
            };
            let alert = AlertRecord {
                id: format!("app-{}", chrono::Utc::now().timestamp_millis()),
                timestamp: evt.timestamp.clone(),
                guard: GuardKind::Apps,
                event_type: evt.event_type.clone(),
                title: format!("Phishing homógrafo en {foreground_exe}"),
                detail: format!("{} ({})", res.reason, res.original_url),
                action_taken: "CLIPBOARD_CLEARED".to_string(),
                synced: false,
                unread: true,
            };
            return Some((alert, evt));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::TiPolicy;

    #[test]
    fn extracts_urls_from_email_snippet() {
        let snippet = "Revisa tu factura urgente en <https://аpple-support.com/login>, o entra a https://bbva.mx.";
        let urls = extract_urls(snippet);
        assert_eq!(urls.len(), 2);
        assert_eq!(urls[0], "https://аpple-support.com/login");
        assert_eq!(urls[1], "https://bbva.mx");
    }

    #[test]
    fn detects_homograph_and_spoofing_in_native_email_app() {
        let domains = TiPolicy::default().protected_domains;
        let hit = evaluate_app_text(
            "Ingresa a https://аpple-support.com/verify",
            "olk.exe",
            &domains,
            "emp_042",
            "win_qro_01",
        );
        let (alert, evt) = hit.expect("should flag homograph in Outlook");
        assert_eq!(alert.guard, GuardKind::Apps);
        assert_eq!(evt.event_type, "APP_HOMOGRAPH_BLOCKED");
        assert_eq!(evt.details.detected_script, "Cyrillic");

        let sub = evaluate_app_text(
            "https://sat.gob.mx.buzon-fiscal.evil.org/login",
            "WhatsApp.exe",
            &domains,
            "emp_042",
            "win_qro_01",
        );
        assert_eq!(sub.unwrap().1.event_type, "APP_URL_SPOOFING_BLOCKED");
    }

    #[test]
    fn allows_clean_urls_and_classifies_apps() {
        let domains = TiPolicy::default().protected_domains;
        assert!(evaluate_app_text(
            "Reunión en https://bbva.mx/empresas",
            "outlook.exe",
            &domains,
            "emp_042",
            "win_qro_01"
        )
        .is_none());
        assert!(is_browser_process("Chrome.exe"));
        assert!(is_communication_app("olk.exe"));
    }
}
