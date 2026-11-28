use crate::contracts::{
    BrowserTelemetryEvent, PendingEnvelope, TiPolicy, WindowsSandboxReport,
};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_PENDING_EVENTS: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    AwsOnline,
    LocalMock,
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub api_endpoints: Vec<String>,
    pub api_key: String,
    pub employee_id: String,
    pub device_id: String,
    pub data_dir: PathBuf,
}

impl AgentConfig {
    pub fn from_env() -> Self {
        let endpoints = match env::var("APOLO_API_URL").or_else(|_| env::var("AEGIS_API_URL")) {
            Ok(custom) if !custom.trim().is_empty() => vec![custom],
            _ => vec![
                "http://54.146.211.248:8080/v1".to_string(),
                "http://127.0.0.1:8080/v1".to_string(),
            ],
        };
        let local_app_data = env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| env::temp_dir());

        Self {
            api_endpoints: endpoints,
            api_key: env::var("APOLO_API_KEY")
                .or_else(|_| env::var("AEGIS_API_KEY"))
                // Token de equipo esperado por AWS xotla-server
                .unwrap_or_else(|_| "aegis-qro-team-token-2026".to_string()),
            employee_id: env::var("APOLO_EMPLOYEE_ID")
                .or_else(|_| env::var("AEGIS_EMPLOYEE_ID"))
                .unwrap_or_else(|_| "emp_042".to_string()),
            device_id: env::var("APOLO_DEVICE_ID")
                .or_else(|_| env::var("AEGIS_DEVICE_ID"))
                .unwrap_or_else(|_| "win_qro_01".to_string()),
            data_dir: local_app_data.join("Apolo"),
        }
    }
}

pub struct TelemetryClient {
    config: AgentConfig,
    http: ureq::Agent,
    queue_lock: Arc<Mutex<()>>,
    last_state: Arc<Mutex<ConnectionState>>,
}

impl TelemetryClient {
    pub fn new(config: AgentConfig) -> Self {
        let _ = fs::create_dir_all(&config.data_dir);
        let http = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(3))
            .build();
        Self {
            config,
            http,
            queue_lock: Arc::new(Mutex::new(())),
            last_state: Arc::new(Mutex::new(ConnectionState::Offline)),
        }
    }

    pub fn config(&self) -> &AgentConfig {
        &self.config
    }

    pub fn connection_state(&self) -> ConnectionState {
        self.last_state.lock().unwrap().clone()
    }

    fn queue_path(&self) -> PathBuf {
        self.config.data_dir.join("pending_telemetry.json")
    }

    pub fn pending_count(&self) -> usize {
        let _g = self.queue_lock.lock().unwrap();
        self.read_queue_unlocked().len()
    }

    fn read_queue_unlocked(&self) -> Vec<PendingEnvelope> {
        let path = self.queue_path();
        match fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    fn write_queue_unlocked(&self, items: &[PendingEnvelope]) {
        let _ = fs::create_dir_all(&self.config.data_dir);
        let start = items.len().saturating_sub(MAX_PENDING_EVENTS);
        if let Ok(json) = serde_json::to_string_pretty(&items[start..]) {
            let _ = fs::write(self.queue_path(), json);
        }
    }

    fn enqueue(&self, item: PendingEnvelope) {
        let _g = self.queue_lock.lock().unwrap();
        let mut q = self.read_queue_unlocked();
        q.push(item);
        self.write_queue_unlocked(&q);
    }

    fn update_state_from_endpoint(&self, endpoint: &str) {
        let next = if endpoint.contains("127.0.0.1") || endpoint.contains("localhost") {
            ConnectionState::LocalMock
        } else {
            ConnectionState::AwsOnline
        };
        *self.last_state.lock().unwrap() = next;
    }

    fn post_json(&self, suffix: &str, body: &serde_json::Value) -> bool {
        for base in &self.config.api_endpoints {
            let url = format!("{}/{}", base.trim_end_matches('/'), suffix.trim_start_matches('/'));
            let resp = self
                .http
                .post(&url)
                .set("Content-Type", "application/json")
                .set("X-API-Key", &self.config.api_key)
                .send_json(body.clone());
            if let Ok(r) = resp {
                if (200..300).contains(&r.status()) {
                    self.update_state_from_endpoint(base);
                    return true;
                }
            }
        }
        *self.last_state.lock().unwrap() = ConnectionState::Offline;
        false
    }

    fn dispatch_envelope(&self, env: &PendingEnvelope) -> bool {
        match env {
            PendingEnvelope::Browser(evt) => match serde_json::to_value(evt) {
                Ok(val) => self.post_json("telemetry/browser", &val),
                Err(_) => false,
            },
            PendingEnvelope::Sandbox(rep) => match serde_json::to_value(rep) {
                Ok(val) => self.post_json("sandbox/windows", &val),
                Err(_) => false,
            },
        }
    }

    pub fn flush_pending(&self) -> usize {
        let _g = self.queue_lock.lock().unwrap();
        let queue = self.read_queue_unlocked();
        if queue.is_empty() {
            return 0;
        }
        let mut remaining = Vec::new();
        let mut failed = false;
        let mut flushed = 0;

        for item in queue {
            if failed || !self.dispatch_envelope(&item) {
                failed = true;
                remaining.push(item);
            } else {
                flushed += 1;
            }
        }
        self.write_queue_unlocked(&remaining);
        flushed
    }

    pub fn fetch_policy(&self) -> Option<TiPolicy> {
        for base in &self.config.api_endpoints {
            let url = format!("{}/policy", base.trim_end_matches('/'));
            if let Ok(resp) = self
                .http
                .get(&url)
                .set("X-API-Key", &self.config.api_key)
                .call()
            {
                if let Ok(raw_policy) = resp.into_json::<TiPolicy>() {
                    if let Some(clean) = raw_policy.sanitized() {
                        self.update_state_from_endpoint(base);
                        return Some(clean);
                    }
                }
            }
        }
        None
    }

    pub fn send_handshake(&self) -> bool {
        let payload = serde_json::json!({
            "hardware_id": self.config.device_id,
            "employee_id": self.config.employee_id,
            "os": "Windows",
            "agent_version": env!("CARGO_PKG_VERSION"),
        });
        self.post_json("devices/handshake", &payload)
    }

    pub fn send_browser_event(&self, evt: &BrowserTelemetryEvent) -> bool {
        let env = PendingEnvelope::Browser(evt.clone());
        if self.dispatch_envelope(&env) {
            self.flush_pending();
            true
        } else {
            self.enqueue(env);
            false
        }
    }

    pub fn send_sandbox_report(&self, rep: &WindowsSandboxReport) -> bool {
        let env = PendingEnvelope::Sandbox(rep.clone());
        if self.dispatch_envelope(&env) {
            self.flush_pending();
            true
        } else {
            self.enqueue(env);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::BrowserEventDetails;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn sample_event(tag: &str) -> BrowserTelemetryEvent {
        BrowserTelemetryEvent {
            employee_id: "emp_042".into(),
            device_id: "win_qro_01".into(),
            timestamp: "2026-11-27T17:20:00Z".into(),
            event_type: tag.into(),
            details: BrowserEventDetails {
                original_url: "app://terminal/test".into(),
                punycode_url: "app://terminal/test".into(),
                detected_script: "ClickFix".into(),
                similarity_score: 0.95,
                action_taken: "BLOCKED".into(),
            },
        }
    }

    #[test]
    fn offline_queue_persists_and_flushes_against_tcp_server() {
        let temp_dir = env::temp_dir().join(format!("apolo_tel_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);

        // 1) Puerto cerrado: encola offline
        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let cfg = AgentConfig {
            api_endpoints: vec![format!("http://127.0.0.1:{port}/v1")],
            api_key: "test-key".into(),
            employee_id: "emp_042".into(),
            device_id: "win_qro_01".into(),
            data_dir: temp_dir.clone(),
        };
        let client = TelemetryClient::new(cfg);

        assert!(!client.send_browser_event(&sample_event("EVT_OFFLINE")));
        assert_eq!(client.pending_count(), 1);
        assert_eq!(client.connection_state(), ConnectionState::Offline);

        // 2) Levantamos servidor TCP en el mismo puerto: GET /policy y flush de la cola
        let server = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let handle = thread::spawn(move || {
            let mut paths = Vec::new();
            for _ in 0..3 {
                if let Ok((mut stream, _)) = server.accept() {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 2048];
                    loop {
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&raw);
                        if let Some(hdr_end) = text.find("\r\n\r\n") {
                            let headers = &text[..hdr_end];
                            let content_len: usize = headers
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.eq_ignore_ascii_case("Content-Length") {
                                        v.trim().parse().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if raw.len() >= hdr_end + 4 + content_len {
                                break;
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&raw);
                    let first_line = req.lines().next().unwrap_or("").to_string();
                    paths.push(first_line.clone());

                    let body = if first_line.starts_with("GET /v1/policy") {
                        r#"{"version":7,"trusted_download_hosts":["apolo.internal"],"protected_domains":["bbva.mx"],"dangerous_extensions":[".exe",".pdf"]}"#
                    } else {
                        r#"{"status":"ok"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
            paths
        });

        let policy = client.fetch_policy().expect("policy fetched");
        assert_eq!(policy.version, 7);
        assert_eq!(policy.protected_domains, vec!["bbva.mx"]);

        assert!(client.send_browser_event(&sample_event("EVT_ONLINE")));
        assert_eq!(client.pending_count(), 0);
        assert_eq!(client.connection_state(), ConnectionState::LocalMock);

        let received = handle.join().unwrap();
        assert_eq!(received.len(), 3);
        let _ = fs::remove_dir_all(&temp_dir);
    }
}
