use aegisqro_windows::telemetry::{AgentConfig, TelemetryClient};

fn main() {
    let cfg = AgentConfig::from_env();
    let client = TelemetryClient::new(cfg);
    println!(
        "AegisQRO Windows bootstrap ready (pending queue: {})",
        client.pending_count()
    );
}
