use serde::{Deserialize, Serialize};

/// Evento compatible con `POST /v1/telemetry/browser` en `xotla-server`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BrowserTelemetryEvent {
    pub employee_id: String,
    pub device_id: String,
    pub timestamp: String,
    pub event_type: String,
    pub details: BrowserEventDetails,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BrowserEventDetails {
    pub original_url: String,
    pub punycode_url: String,
    pub detected_script: String,
    pub similarity_score: f64,
    pub action_taken: String,
}

/// Reporte compatible con `POST /v1/sandbox/windows` en `xotla-server`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WindowsSandboxReport {
    pub employee_id: String,
    pub device_id: String,
    pub timestamp: String,
    pub file_info: SandboxFileInfo,
    pub sandbox_telemetry: SandboxTelemetry,
    pub verdict: String,
    pub threat_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SandboxFileInfo {
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SandboxTelemetry {
    pub execution_time_ms: u64,
    pub spawned_processes: Vec<String>,
    pub modified_registry_keys: Vec<String>,
    pub network_attempts: Vec<String>,
    pub files_created: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UrlAnalysisResult {
    pub is_suspicious: bool,
    pub event_type: String,
    pub original_url: String,
    pub punycode_url: String,
    pub domain: String,
    pub matched_target: Option<String>,
    pub detected_script: String,
    pub similarity_score: f64,
    pub action_taken: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", content = "payload")]
pub enum PendingEnvelope {
    Browser(BrowserTelemetryEvent),
    Sandbox(WindowsSandboxReport),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TiPolicy {
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub trusted_download_hosts: Vec<String>,
    #[serde(default)]
    pub protected_domains: Vec<String>,
    #[serde(default)]
    pub dangerous_extensions: Vec<String>,
}

impl Default for TiPolicy {
    fn default() -> Self {
        Self {
            version: 0,
            trusted_download_hosts: vec!["apolo.internal".into(), "aegisqro.internal".into()],
            protected_domains: vec![
                "apple-support.com".into(),
                "sat.gob.mx".into(),
                "bbva.mx".into(),
                "banorte.com".into(),
                "apolo.internal".into(),
                "aegisqro.internal".into(),
            ],
            dangerous_extensions: vec![
                ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".wsf", ".js", ".jse", ".hta",
                ".scr", ".pif", ".reg", ".iso", ".img", ".vhd", ".lnk", ".jar", ".zip",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
        }
    }
}

fn is_valid_hostname(raw: &str) -> bool {
    let s = raw.trim();
    if !(3..=253).contains(&s.len()) || !s.contains('.') {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn is_valid_extension(raw: &str) -> bool {
    let s = raw.trim();
    s.starts_with('.')
        && (2..=11).contains(&s.len())
        && s[1..]
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn clean_list(items: &[String], validator: fn(&str) -> bool, allow_empty: bool) -> Option<Vec<String>> {
    if items.len() > 500 {
        return None;
    }
    let cleaned: Vec<String> = items
        .iter()
        .map(|x| x.trim().to_ascii_lowercase())
        .filter(|x| validator(x))
        .collect();
    if cleaned.is_empty() && !(allow_empty && items.is_empty()) {
        return None;
    }
    Some(cleaned)
}

impl TiPolicy {
    /// Valida y sanea la política siguiendo `docs/ADMIN_POLICY_CONTRACT.md`.
    /// Si todos los campos principales son inválidos, retorna `None`.
    pub fn sanitized(&self) -> Option<TiPolicy> {
        let trusted = clean_list(&self.trusted_download_hosts, is_valid_hostname, true);
        let protected = clean_list(&self.protected_domains, is_valid_hostname, false);
        if trusted.is_none() && protected.is_none() {
            return None;
        }
        let defaults = TiPolicy::default();
        let exts = clean_list(&self.dangerous_extensions, is_valid_extension, false)
            .unwrap_or(defaults.dangerous_extensions);

        Some(TiPolicy {
            version: self.version,
            trusted_download_hosts: trusted.unwrap_or(defaults.trusted_download_hosts),
            protected_domains: protected.unwrap_or(defaults.protected_domains),
            dangerous_extensions: exts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_telemetry_matches_contract() {
        let evt = BrowserTelemetryEvent {
            employee_id: "emp_042".into(),
            device_id: "win_qro_01".into(),
            timestamp: "2026-11-27T14:32:00Z".into(),
            event_type: "CLICKFIX_TERMINAL_BLOCKED".into(),
            details: BrowserEventDetails {
                original_url: "app://terminal/powershell.exe".into(),
                punycode_url: "app://terminal/powershell.exe".into(),
                detected_script: "ClickFix".into(),
                similarity_score: 0.96,
                action_taken: "BLOCKED".into(),
            },
        };
        let json = serde_json::to_value(&evt).unwrap();
        assert_eq!(json["employee_id"], "emp_042");
        assert_eq!(json["device_id"], "win_qro_01");
        assert_eq!(json["event_type"], "CLICKFIX_TERMINAL_BLOCKED");
        assert_eq!(json["details"]["action_taken"], "BLOCKED");
    }

    #[test]
    fn policy_sanitized_rejects_malformed_and_accepts_valid() {
        let bad = TiPolicy {
            version: 1,
            trusted_download_hosts: vec!["not-a-host".into()],
            protected_domains: vec!["https://bad.url".into(), "*.wildcard.com".into()],
            dangerous_extensions: vec!["exe".into()],
        };
        assert!(bad.sanitized().is_none());

        let good = TiPolicy {
            version: 4,
            trusted_download_hosts: vec![],
            protected_domains: vec!["SAT.GOB.MX".into(), "invalid".into(), "bbva.mx".into()],
            dangerous_extensions: vec![".EXE".into(), ".pdf".into(), "bad".into()],
        };
        let clean = good.sanitized().unwrap();
        assert_eq!(clean.version, 4);
        assert!(clean.trusted_download_hosts.is_empty());
        assert_eq!(clean.protected_domains, vec!["sat.gob.mx", "bbva.mx"]);
        assert_eq!(clean.dangerous_extensions, vec![".exe", ".pdf"]);
    }
}
