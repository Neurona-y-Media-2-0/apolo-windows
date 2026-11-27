# AegisQRO Windows (`aegisqro-windows`)

Aplicación nativa en Rust (`eframe`/`egui` + `tray-icon`, sin WebView) para protección de endpoints Windows del proyecto **AegisQRO — Hackathon Ciberseguridad BLOQUE Querétaro**.

## Módulos de Protección
- **Guardia de Terminal y ClickFix:** Monitorea portapapeles y procesos (`powershell`, `pwsh`, `cmd`, `mshta`, `certutil`, `bitsadmin`, `rundll32`, `regsvr32`) limpiando trampas del portapapeles y terminando procesos maliciosos.
- **Guardia de Cámara y Micrófono:** Monitorea `ConsentStore` (`webcam` y `microphone`) + estado de sesión remota (`SM_REMOTESESSION`), terminando automáticamente procesos fuera de lista blanca.
- **Guardia de Correo y Apps Nativas:** Inspecciona URLs en portapapeles cuando el foco está en aplicaciones nativas (Outlook, Thunderbird, Teams, Slack, WhatsApp, etc.) con motor de homógrafos Unicode/Levenshtein y detección de spoofing.
- **Guardia de Windows Sandbox (`.exe` y `.pdf`):** Mueve archivos sospechosos o PDFs a cuarentena (`%LOCALAPPDATA%\AegisQRO\Quarantine\`) y genera configuraciones `.wsb` sin red y de solo lectura (con fallback automático si `WindowsSandbox.exe` no está instalado).
- **Política y Telemetría AWS:** Sincroniza `GET /v1/policy` y reporta a `POST /v1/telemetry/browser` y `POST /v1/sandbox/windows` con cola offline persistente.

## Comandos
```powershell
cargo test
cargo clippy -- -D warnings
cargo build --release
cargo run
```
