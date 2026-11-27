pub mod apps;
pub mod privacy;
pub mod sandbox;
pub mod terminal;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, System};

pub const CRITICAL_SYSTEM_PROCESSES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "dwm.exe",
    "explorer.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "conhost.exe",
    "openconsole.exe",
    "windowsterminal.exe",
    "wt.exe",
    "code.exe",
    "cargo.exe",
    "rustc.exe",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuardKind {
    Terminal,
    Privacy,
    Apps,
    Sandbox,
}

impl GuardKind {
    pub fn label(self) -> &'static str {
        match self {
            GuardKind::Terminal => "Terminal / ClickFix",
            GuardKind::Privacy => "Cámara / Micrófono",
            GuardKind::Apps => "Correo / Apps",
            GuardKind::Sandbox => "Windows Sandbox",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRecord {
    pub id: String,
    pub timestamp: String,
    pub guard: GuardKind,
    pub event_type: String,
    pub title: String,
    pub detail: String,
    pub action_taken: String,
    pub synced: bool,
    pub unread: bool,
}

#[derive(Debug, Clone)]
pub struct ProtectedPids {
    pub self_pid: u32,
    pub parent_pid: Option<u32>,
}

impl ProtectedPids {
    pub fn current() -> Self {
        let self_pid = std::process::id();
        let mut sys = System::new();
        sys.refresh_processes();
        let parent_pid = sys
            .process(Pid::from_u32(self_pid))
            .and_then(|p| p.parent())
            .map(|p| p.as_u32());
        Self {
            self_pid,
            parent_pid,
        }
    }
}

pub fn now_iso_utc() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn is_safe_to_kill(pid: u32, exe_name: &str, protected: &ProtectedPids) -> bool {
    if pid == 0 || pid == 4 || pid == protected.self_pid {
        return false;
    }
    if protected.parent_pid == Some(pid) {
        return false;
    }
    let normalized = exe_name.trim().to_ascii_lowercase();
    !CRITICAL_SYSTEM_PROCESSES
        .iter()
        .any(|&crit| normalized == crit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_pids_never_allow_killing_self_parent_or_system() {
        let prot = ProtectedPids {
            self_pid: 4242,
            parent_pid: Some(1111),
        };
        assert!(!is_safe_to_kill(4242, "aegisqro-windows.exe", &prot));
        assert!(!is_safe_to_kill(1111, "cmd.exe", &prot));
        assert!(!is_safe_to_kill(888, "svchost.exe", &prot));
        assert!(!is_safe_to_kill(999, "explorer.exe", &prot));
        assert!(!is_safe_to_kill(777, "cargo.exe", &prot));

        assert!(is_safe_to_kill(5555, "powershell.exe", &prot));
        assert!(is_safe_to_kill(5556, "ping.exe", &prot));
    }
}
