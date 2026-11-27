# Spec: AegisQRO Windows (`aegisqro-windows`)

## 1. Capability Map (`aegisqro-windows`)

| Module id | Archivo | Responsabilidad | Depende de |
|---|---|---|---|
| `policy-telemetry` | `src/contracts.rs`, `src/telemetry.rs` | Contratos JSON compatibles con `xotla-server`, sincronización `GET /v1/policy` (inicio + cada 15m), handshake, envío `POST /v1/telemetry/browser` y `POST /v1/sandbox/windows`, y cola offline en `%LOCALAPPDATA%\AegisQRO\pending_telemetry.json` (máx. 200 eventos) | — |
| `homograph-engine` | `src/homograph.rs` | Motor de detección de homógrafos Unicode/Punycode/Levenshtein + anti-spoofing (`data:text/html`, `userinfo` `@`, subdominios falsos) | `contracts` |
| `guard-terminal` | `src/guards/terminal.rs` | Monitoreo de portapapeles (`arboard`, diff por hash cada 400 ms) y procesos (`sysinfo`, cada 500 ms) contra ClickFix y ejecución maliciosa (`powershell -enc`, `iex`, `mshta http`, `certutil -urlcache`, `bitsadmin /transfer`, `rundll32`/`regsvr32` remotos). Limpieza inmediata de portapapeles + `process.kill()` | `policy-telemetry` |
| `guard-privacy` | `src/guards/privacy.rs` | Monitoreo en tiempo real de cámara y micrófono vía Registro `HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{webcam,microphone}` (empaquetadas y `NonPackaged`, activo cuando `LastUsedTimeStop == 0`) + detección de sesión remota (`GetSystemMetrics(SM_REMOTESESSION)`). `process.kill()` automático a procesos fuera de whitelist | `policy-telemetry` |
| `guard-apps` | `src/guards/apps.rs` | Detección de app en primer plano (`GetForegroundWindow` + `GetWindowThreadProcessId` -> `sysinfo`: `olk.exe`, `outlook.exe`, `thunderbird.exe`, `ms-teams.exe`, `slack.exe`, `whatsapp.exe`, etc.) y análisis de URLs en portapapeles con `homograph-engine`. Neutraliza el portapapeles si es malicioso | `homograph-engine`, `policy-telemetry` |
| `guard-sandbox` | `src/guards/sandbox.rs` | Vigilancia con `notify` en `Downloads` (más zona drag-and-drop en UI) para ejecutables peligrosos **y archivos `.pdf`**. Cuarentena en `%LOCALAPPDATA%\AegisQRO\Quarantine\`, generación de `.wsb` (`<Networking>Disable</Networking>`, `<ReadOnly>true</ReadOnly>`, `msedge.exe` aislado para `.pdf` o `--guest-monitor` para `.exe`) y fallback automático de simulación si `WindowsSandbox.exe` no está instalado | `policy-telemetry` |
| `ui-tray` | `src/ui.rs`, `src/main.rs` | App nativa `eframe`/`egui` (backend `glow`, paleta Fortinet+Apple `#121316`, `#DA291C`, `#1E8E3E`, `#F5F5F7`) + icono de bandeja `tray-icon` usando `assets/icon-safe-32.png` / `assets/icon-alert-32.png`, panel de estado de los 4 guardias, whitelist editable local, bitácora de bloqueos y laboratorio demo de 90s | Todos los módulos |

**Orden de construcción:** `policy-telemetry` + `homograph-engine` → `guard-terminal`, `guard-privacy`, `guard-apps`, `guard-sandbox` → `ui-tray`.

---

## 2. Supuestos Explícitos (Assumptions)

1. **Modo usuario sin drivers:** La aplicación corre en espacio de usuario de Windows 10/11 sin drivers de kernel ni elevación UAC obligatoria.
2. **Repositorio independiente (`C:\Users\Rogue\AegisQRO-Windows`):** Crate autocontenido (`aegisqro-windows`) con contratos JSON idénticos a `aegis-shared` y `ADMIN_POLICY_CONTRACT.md` para comunicarse con AWS `xotla-server` sin depender del repo de extensión Chrome.
3. **Protección contra auto-sabotaje:** `guard-terminal` y `guard-privacy` registran su propio `PID` y `parent_pid`, nunca terminan procesos críticos de Windows ni herramientas de desarrollo (`cargo.exe`, `rustc.exe`, `code.exe`, `wt.exe`, `windowsterminal.exe`), y solo aplican `process.kill()` ante firmas maliciosas explícitas o acceso no autorizado a hardware.
4. **Whitelist inicial de cámara y micrófono:** `ms-teams.exe`, `teams.exe`, `zoom.exe`, `obs64.exe`, `chrome.exe`, `msedge.exe` (sujeta a bloqueo estricto si hay sesión remota RDP activa).

---

## 3. Objective

Extender la protección de **AegisQRO** fuera de Chrome hacia aplicaciones nativas de Windows, terminal, correo/mensajería, hardware de privacidad (cámara y micrófono) y apertura aislada de archivos `.exe` y `.pdf`, con **bloqueo automático estricto** y telemetría UEBA en vivo hacia AWS (`xotla-server`) para el endpoint `win_qro_01` / `emp_042` en el Hackathon Ciberseguridad BLOQUE Querétaro.

---

## 4. Tech Stack (Minimalista / Sin WebView)

- **Lenguaje y Crate:** Rust 2021 (`aegisqro-windows`) en `C:\Users\Rogue\AegisQRO-Windows`.
- **UI y Bandeja del Sistema:** `eframe = "0.29"` (`glow`), `tray-icon = "0.19"`, `image = { version = "0.25", default-features = false, features = ["png"] }`.
- **APIs de Windows (User-Mode):** `arboard = "3.4"`, `winreg = "0.52"`, `windows-sys = { version = "0.59", features = ["Win32_Foundation", "Win32_UI_WindowsAndMessaging"] }`.
- **Core:** `sysinfo = "0.30"`, `notify = "6.1"`, `ureq = { version = "2.9", features = ["json"] }`, `idna = "1.0"`, `sha2 = "0.10"`, `chrono = "0.4"`, `serde = "1.0"`, `serde_json = "1.0"`. Sin `tokio`.

---

## 5. Commands

```powershell
cargo test
cargo clippy -- -D warnings
cargo build --release
cargo run
```

---

## 6. Project Structure

```text
C:\Users\Rogue\AegisQRO-Windows\
├── .gitignore
├── Cargo.toml
├── README.md
├── assets\
│   ├── icon-alert-32.png
│   ├── icon-alert-128.png
│   ├── icon-safe-32.png
│   └── icon-safe-128.png
├── docs\
│   └── SPEC-windows-app.md
├── tasks\
│   ├── plan.md
│   └── todo.md
└── src\
    ├── main.rs
    ├── lib.rs
    ├── contracts.rs
    ├── homograph.rs
    ├── telemetry.rs
    ├── ui.rs
    └── guards\
        ├── mod.rs
        ├── terminal.rs
        ├── privacy.rs
        ├── apps.rs
        └── sandbox.rs
```

---

## 7. Contratos con `xotla-server` (AWS `http://54.146.211.248:8080/v1`, fallback `http://127.0.0.1:8080/v1`)

Header obligatorio: `X-API-Key: aegis-qro-team-token-2026`. Identidad por defecto: `employee_id = "emp_042"`, `device_id = "win_qro_01"`.

- **Política TI (`GET /v1/policy`):** Al arrancar y cada 15 min, valida y aplica `protected_domains`, `trusted_download_hosts` y `dangerous_extensions`.
- **Eventos de Guardias (`POST /v1/telemetry/browser`):**

| Guardia | `event_type` | `detected_script` | `original_url` / indicador | `action_taken` |
|---|---|---|---|---|
| `guard-terminal` | `CLICKFIX_TERMINAL_BLOCKED` | `ClickFix` | `app://terminal/<comando_truncado>` | `BLOCKED` |
| `guard-privacy` | `CAMERA_UNAUTHORIZED_BLOCKED` / `MIC_UNAUTHORIZED_BLOCKED` | `PrivacyGuard` | `device://webcam/<app>` o `device://mic/<app>` | `BLOCKED` |
| `guard-apps` | `APP_HOMOGRAPH_BLOCKED` / `APP_URL_SPOOFING_BLOCKED` | `Cyrillic` / `Greek` / `SubdomainSpoof` | URL extraída | `BLOCKED` |

- **Reportes Sandbox (`POST /v1/sandbox/windows`):** Para cada `.exe` o `.pdf` aislado.
- **Cola Offline:** Hasta 200 eventos en `%LOCALAPPDATA%\AegisQRO\pending_telemetry.json`, drenados en el siguiente envío exitoso.

---

## 8. Boundaries

- **Always:** Ejecutar `cargo test` después de cada slice; proteger PID propio, padre y procesos críticos del sistema; mantener compatibilidad JSON con `xotla-server`.
- **Ask first:** Agregar crates externos fuera de la sección 4 o modificar contratos de `xotla-server`.
- **Never:** Terminar procesos críticos de Windows (`System`, `csrss.exe`, `smss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `svchost.exe`, `winlogon.exe`, `dwm.exe`, `explorer.exe`); eliminar permanentemente archivos del usuario en `Downloads` en lugar de moverlos a `%LOCALAPPDATA%\AegisQRO\Quarantine\`.
