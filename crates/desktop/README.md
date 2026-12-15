# `protocol-analyzer-desktop`

Native cross-platform packet, timeline, and topology analysis workbench built with `eframe` / `egui` on top of `protocol-analyzer-core` and `protocol-analyzer-paged-history`.

- **Bilingual UI built in**: defaults to **English** (`Language::En`) and supports instant switching between **English** and **简体中文** (`Language::ZhCn`) in **Settings → General** via [`src/i18n.rs`](src/i18n.rs).
- **Strict one-way dependency**: consumes `protocol-analyzer-core` and `protocol-analyzer-paged-history` as backend libraries and communicates with `protocol-analyzer-agent` over OpenSSH JSON-RPC. None of the four backend crates ever depend on `crates/desktop`.

---

## Internal Architecture: 4 Decoupled Layers

Inside `crates/desktop/src/`, responsibilities are separated into four clean layers so platform shells, transport clients, and UI views evolve independently:

### Layer A — Capture & Storage Bridges

Bridges `protocol-analyzer-core` live streams and `protocol-analyzer-paged-history` SQLite snapshots onto off-UI-thread workers with stale-while-revalidate (SWR) presentation:

- **Indexed session & workers**: `source/` (`index.rs`, `canonical_pcapng_index.rs`, `indexed_snapshot.rs`, `recording_index.rs`, `tick_pages.rs`, `time_postings.rs`), `session_worker.rs`, `swr.rs`
- **Viewport paging & live tail**: `viewport_provider.rs`, `local_viewport.rs`, `viewport_append.rs`, `viewport_catalog.rs`, `viewport_lanes.rs`, `live_tail.rs`, `live_telemetry.rs`, `live_list_motion.rs`, `capture_clock.rs`
- **Recording library & leases**: `recording_library.rs`, `recording_auto.rs`, `recording_keep.rs`, `recording_marks.rs`, `recording_release.rs`, `recording_staging.rs`, `recording_storage_preferences.rs`, `recording_storage_view.rs`, `managed_lease.rs`

### Layer B — Remote SSH RPC Client

Connects to remote headless `protocol-analyzer-agent` instances over system OpenSSH (`ssh`) using length-bounded JSON-RPC without transferring bulk packet payloads:

- `remote/` (`config.rs`, `transport.rs`, `feed.rs`, `range_view.rs`, `download.rs`, `header.rs`, `save_dialog.rs`, `shared_view.rs`, `view.rs`, `window_close.rs`)
- `remote_indexed.rs` (maps remote agent projections onto the exact same viewport model used for local SQLite sessions)

### Layer C — Swappable OS Native Shells

Isolates OS-specific tray, menu bar, detail drawer, and live-capture supervisor integration behind platform `#[cfg(...)]` boundaries:

- **macOS**: `resident/` (AppKit `NSStatusItem` / `NSPopover` Menu Bar daemon, `menu.rs`, `popover.rs`, `worker.rs`, `viewer.rs`, `library.rs`, `transport.rs`), `native_drawer.rs` + `drawer_presentation.rs` (attached native detail drawer), `platform_pktap.rs` + `pktap_spool.rs` + `pktap_diagnostics.rs` (PKTAP capture supervisor)
- **Windows**: `tray_windows.rs` (`TrayLifecycle` state machine + UIPI-safe Win32 `NOTIFYICON_VERSION_4` system tray + native PerMonitorV2 Fluent Quick Monitor flyout), `platform_window.rs`, `assets/ProtocolAnalyzer.manifest` (`PerMonitorV2` DPI awareness + `requireAdministrator` for release builds), `assets/ProtocolAnalyzer.dev.manifest` (`asInvoker` for debug/test builds), `assets/ProtocolAnalyzer.rc`
- **Cross-platform glue**: `platform.rs`

### Layer D — Pure `egui` Design System, i18n & Headless-Testable Views

Stateless/pure UI components, typography & color tokens, bilingual helpers, and headless `egui::Context` test harnesses:

- **Internationalization**: `i18n.rs` (`Language::En` / `Language::ZhCn`, `i18n::set`, `i18n::current`, `i18n::tr`, `i18n::t`)
- **Design system**: `theme/` (`actions.rs`, `controls.rs`, `disclosure.rs`, `metrics.rs`, `surfaces.rs`, `tags.rs`)
- **Workbench views & filter UI**: `ui/` (log-scale `timeline*.rs`, `topology*.rs`, `inspector*.rs`, `review_*.rs`, `settings.rs`, `welcome.rs`, `command_palette.rs`, `visual_filter*.rs`, `workbench_*.rs`), `packet_list.rs`, `packet_filter.rs`, `packet_filter_ui.rs`, `paged_topology.rs`, `paged_review.rs`, `navigation.rs`, `journey.rs`
- **Headless UI regression suites**: `ui/workbench_smoke_tests.rs`, `ui/workbench_controls_tests.rs`, `ui/chrome_tests.rs`, `theme/geometry_tests.rs`, `analyzer_tests.rs`

---

## Swapping the Frontend (Tauri / SwiftUI / Web / TUI)

Because `protocol-analyzer-core`, `protocol-analyzer-paged-history`, and `protocol-analyzer-agent` have **zero dependency on `crates/desktop` or `eframe`/`egui`**, you can build a completely different UI on top of Pakt's engine:

1. **Local files & live capture**: depend on `protocol-analyzer-core` + `protocol-analyzer-paged-history` directly in Rust (Tauri backend, `ratatui` TUI, or UniFFI/C-FFI bridge for SwiftUI) and drive queries through `LocalHistory` and `investigation::{Request, Response}` (already `serde`-serializable!).
2. **Remote capture nodes**: spawn `ssh <host> protocol-analyzer-agent bridge --state-dir <path>` and speak the exact same `investigation::Request` / `Response` JSON-RPC payloads.
3. **Skip `crates/desktop` entirely**: no `eframe`, `egui`, AppKit, or Win32 GUI crates enter your dependency graph.

See **Recipe 5** in [`docs/modular-fork-guide.md`](../../docs/modular-fork-guide.md#recipe-5-build-a-custom-frontend-tauri--swiftui--web--tui) for a step-by-step wiring blueprint.

---

## Cargo Features & Build Commands

| Feature | Description |
| :--- | :--- |
| `metal-renderer` | Switches `eframe` from OpenGL (`glow`) to `wgpu` (Metal on macOS). |
| `qa-resident` | Enables isolated native menu/rejoin rehearsal probes (excluded from release builds). |

Run from the workspace root:

```bash
# Run the desktop workbench in release mode
cargo run --release --locked -p protocol-analyzer-desktop

# Type-check with warnings denied
RUSTFLAGS="-D warnings" cargo check -p protocol-analyzer-desktop --bins --tests --locked

# Run desktop unit & headless egui smoke tests
cargo test -p protocol-analyzer-desktop --locked -- --test-threads=2
```

For full architecture internals, see [`docs/architecture.md`](../../docs/architecture.md) and [`docs/modular-fork-guide.md`](../../docs/modular-fork-guide.md).
