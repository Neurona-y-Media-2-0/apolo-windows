# Implementation Plan: AegisQRO Windows (`aegisqro-windows`)

## Overview
Repositorio independiente en [C:\Users\Rogue\AegisQRO-Windows](file:///C:/Users/Rogue/AegisQRO-Windows) para la aplicación nativa en Rust (`eframe`/`egui` + `tray-icon`, sin WebView) que protege endpoints Windows en modo usuario contra comandos ClickFix/terminal, accesos no autorizados de cámara/micrófono, enlaces maliciosos en apps de correo/mensajería y apertura riesgosa de `.exe` y `.pdf` mediante cuarentena y Windows Sandbox aislado, sincronizando políticas y telemetría UEBA con AWS (`54.146.211.248:8080`).

## Dependency Graph

```text
Cargo.toml (aegisqro-windows)
        │
        └── Task 1: contracts + homograph + telemetry (GET /v1/policy, POST telemetry/sandbox, cola offline)
                │
                ├── Task 2: guard-terminal (clipboard ClickFix + sysinfo kill)
                ├── Task 3: guard-privacy (ConsentStore webcam/mic + SM_REMOTESESSION + kill)
                ├── Task 4: guard-apps (GetForegroundWindow + URL homógrafos/spoofing)
                └── Task 5: guard-sandbox (Downloads watcher + Quarantine + .wsb EXE/PDF)
                        │
                        └── Task 6: ui-tray (eframe/glow Fortinet+Apple + tray-icon + demo 90s)
```

## Task List

### Phase 1: Foundation
- [ ] Task 1: Scaffold `aegisqro-windows` crate + Wire Contracts, Homograph Engine & Offline Telemetry (`policy-telemetry`)
- [ ] Task 2: Guardia de Terminal y Anti-ClickFix con bloqueo estricto (`guard-terminal`)
- [ ] Task 3: Guardia de Cámara y Micrófono vía `ConsentStore` + sesión remota (`guard-privacy`)

### Checkpoint: Foundation
- [ ] `cargo test` pasa en verde; política, cola offline y guardias de terminal/privacidad verificados por pruebas unitarias.

### Phase 2: App & Sandbox Guards
- [ ] Task 4: Guardia de Correo y Apps Nativas con motor homógrafo/spoofing (`guard-apps`)
- [ ] Task 5: Guardia de Sandbox Aislado para `.exe` y `.pdf` con Cuarentena (`guard-sandbox`)

### Checkpoint: Core Features
- [ ] Los 4 motores de protección compilan y pasan pruebas unitarias deterministas; `cargo test` en verde.

### Phase 3: Native UI, Tray & E2E Demo
- [ ] Task 6: Interfaz Nativa `egui` + `tray-icon` y Panel de Demo 90s (`ui-tray`)

### Checkpoint: Complete
- [ ] Binario `--release` compilado sin warnings críticos, UI + tray verificados y telemetría validada end-to-end.
