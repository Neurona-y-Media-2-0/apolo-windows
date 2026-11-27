# Task Checklist: AegisQRO Windows (`aegisqro-windows`)

Basado en [docs/SPEC-windows-app.md](../docs/SPEC-windows-app.md) y [tasks/plan.md](./plan.md).

## Phase 1: Foundation

- [x] **Task 1: Scaffold `aegisqro-windows` crate + Wire Contracts, Homograph Engine & Offline Telemetry**
  - **Files:** `Cargo.toml`, `src/lib.rs`, `src/contracts.rs`, `src/homograph.rs`, `src/telemetry.rs`, `src/main.rs`
  - **Verification:** `cargo test` pasa contratos JSON, detección homógrafa, validación de política y cola offline con servidor TCP local.

- [x] **Task 2: Guardia de Terminal y Anti-ClickFix con bloqueo estricto (`guard-terminal`)**
  - **Files:** `src/guards/mod.rs`, `src/guards/terminal.rs`, `src/lib.rs`
  - **Verification:** `cargo test` valida detección ClickFix en portapapeles/cmdline y protección de PIDs propios/sistema.

- [x] **Task 3: Guardia de Cámara y Micrófono vía `ConsentStore` + sesión remota (`guard-privacy`)**
  - **Files:** `src/guards/privacy.rs`, `src/guards/mod.rs`
  - **Verification:** `cargo test` verifica parsing de `ConsentStore` (`NonPackaged` con `#`), `LastUsedTimeStop == 0`, `SM_REMOTESESSION` y whitelist.

### Checkpoint: After Tasks 1–3
- [x] `cargo test` pasa sin errores

## Phase 2: App & Sandbox Guards

- [ ] **Task 4: Guardia de Correo y Apps Nativas (`guard-apps`)**
  - **Files:** `src/guards/apps.rs`, `src/guards/mod.rs`
  - **Verification:** `cargo test` valida extracción de URLs y detección de homógrafos/spoofing en apps nativas.

- [ ] **Task 5: Guardia de Sandbox Aislado para `.exe` y `.pdf` con Cuarentena (`guard-sandbox`)**
  - **Files:** `src/guards/sandbox.rs`, `src/guards/mod.rs`
  - **Verification:** `cargo test` valida filtro `.pdf`/`.exe`, cuarentena, generación `.wsb` diferenciada y `WindowsSandboxReport`.

### Checkpoint: After Tasks 4–5
- [ ] Todos los 4 guardias pasan pruebas unitarias deterministas y `cargo test` en verde.

## Phase 3: Native UI, Tray & E2E Demo

- [ ] **Task 6: Interfaz Nativa `egui` + `tray-icon` y Panel de Demo 90s (`ui-tray`)**
  - **Files:** `src/ui.rs`, `src/main.rs`
  - **Verification:** `cargo test`, `cargo clippy -- -D warnings`, `cargo build --release` y prueba E2E `--demo-cli` contra servidor local.

### Checkpoint: Complete
- [ ] Todos los criterios de éxito de `docs/SPEC-windows-app.md` cumplidos y commits atómicos listos en `main`.
