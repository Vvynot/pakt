# Changelog

All notable changes to **Pakt** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.21.16] - 2026-12-16

Windows Quick Monitor macOS-parity upgrade, unified cross-platform monitor presentation core, live diagnostics stability fixes, and streamlined modular documentation (**Build 136**).

### Changed

- **Windows Quick Monitor Dashboard (macOS Parity)**
  - Upgraded the Win32 Quick Monitor (`tray_windows/*`) to a 400-DIP single-blit antialiased dashboard (`tiny-skia` + `ab_glyph`) with directional upload/download/unclassified rates, a 60-second log-scale rate/packet chart with hover scrub, up to 6 pinned watch rules with inline sparklines, clickable live topology (apps & peers), alerts & drops summary, **Last 1m**, **Mark**, top **Pin**, keyboard navigation (`Tab`/arrows/`Enter`/`Space`/`Esc`), copy summary feedback, and PerMonitorV2 DPI scaling (100%–200%+).
- **Unified Cross-Platform Monitor Presentation Core (`live_telemetry::display`)**
  - Consolidated shared presentation logic across macOS (`resident/`) and Windows (`tray_windows/`): Fritsch-Carlson monotone cubic Bezier curves (`monotone_cubic_segments`), `short_protocol_tag` / `ProtocolKind`, `ordered_recent_alerts` & bilingual alert summary translation, `health_is_severe`, `format_health_headline`, `format_watch_rate_localized`, `format_scrub_readout_localized`, `format_elapsed`, `TimelineBin::total_bps`, and `next_watch_color_idx`.
- **Streamlined Documentation & Diagnostics Clarity**
  - Slimmed `README.md` and split platform matrices, tool comparisons, CLI recipes, and the public roadmap into `docs/` with automated CI relative-link verification (`scripts/check_docs_links.py`).
  - Diagnostics header now identifies the active analysis snapshot clearly alongside frame and byte bounds.

### Fixed

- Fixed overlapping connection action buttons and clipped two-line endpoint rows at fractional Windows display scales, tied row presses to visible object & generation identity across live refreshes, and aligned Windows UI control labels to system `Segoe UI`.
- Kept **Copy Summary** and its menu available between compatible append-only live capture updates while synchronizing strictly on click.
- Anchored the Windows Quick Monitor cleanly to the taskbar work area when opened from Explorer's hidden-icons flyout, avoided calling `Shell_NotifyIconW(NIM_MODIFY)` on numeric telemetry ticks, added a crisp 1px outer border fallback on Windows 10 when DWM rounded corners are unavailable, and fixed a macOS `SO_RCVTIMEO` `EINVAL` test race on exit.

## [0.21.15] - 2026-12-15

Windows native system tray & Quick Monitor flyout overhaul, macOS startup deadlock fix, timeline/multi-track hierarchy refinement, and workbench stability release (**Build 135**).

### Added

- **Windows Native Fluent Quick Monitor Flyout (`tray_windows.rs`)**
  - Single left-click on the bottom-right system tray icon now opens a zero-dependency, double-buffered Win32/GDI + DWM Quick Monitor flyout anchored cleanly above the taskbar (`MonitorFromPoint` + `rcWork` multi-monitor clamping, `PerMonitorV2` dynamic `GetDpiForWindow` scaling, Windows 11 `DWMWCP_ROUND` rounded corners & shadow, and blur-toggle debounce).
  - Displays live status pill, real-time throughput (`B/s`–`GB/s`), packet rate (`pkt/s`), total frame counter, 28-sample rolling sparkline, fixed-position **Start / Stop Capture**, **Open Workbench**, **Settings…**, and **Quit Pakt** actions in English & Chinese.
  - Double-clicking the tray icon restores the main workbench immediately; right-clicking opens the full native Win32 context menu.

### Fixed

- **Windows Elevated System Tray Clicks Blocked by UIPI (`tray_windows.rs`, `platform_window.rs`)**
  - Whitelisted `WM_TRAY_CALLBACK` (`WM_APP + 1`), `WM_COMMAND`, `WM_CONTEXTMENU`, `WM_NULL`, and `TaskbarCreated` via `ChangeWindowMessageFilterEx` (`MSGFLT_ALLOW`) so clicks from Medium-IL `explorer.exe` are no longer silently dropped by Windows UIPI when `Pakt.exe` runs elevated (`requireAdministrator`).
  - Added self-healing `NIM_ADD` retry timer (500 ms, up to 24 attempts) to recover automatically if the UAC Secure Desktop transition delays tray registration.
  - Upgraded `platform_window::win32::bring_to_front()` with `AttachThreadInput`, `HWND_TOPMOST`/`HWND_NOTOPMOST` Z-order pulse, `AllowSetForegroundWindow` handoff while the tray thread holds focus, and `WM_NULL`/`WM_PAINT` wakeup, plus Frame-1 `MAIN_HWND` registration.
- **macOS Launch Hang, Viewport Resilience & Security Hardening**
  - Eliminated the macOS AccessKit Frame-1 self-deadlock on startup (`source_bar.rs`, lock-free `AtomicU8` in `i18n.rs`), made `RemoteIndex::reset_bridge()` non-blocking, prevented timeline hover HUD clamp panics, and recovered cleanly from benign cancellation across `viewport_provider`, `paged_review`, `paged_topology`, and `viewport_catalog`.
  - Tightened Windows remote agent state-directory DACL to owner-only permissions with symlink/junction rejection, added `Ctrl-C` handling and O(1) streaming to `pakt-cli`, and restored Finder `.pcap`/`.pcapng` open forwarding.
- **Timeline Lens Alignment, Text-Scale Atlas & Scroll Bounds**
  - Unified timeline hover-lens bin grids (`aligned_timeline_grid`) and separated `veil_slot` from `curve_slot` in `topology_lens.rs` to eliminate right-edge stray color artifacts.
  - Fixed garbled glyph UVs when toggling UI text scale (`90%–130%`) by caching elided text rather than stale `Arc<Galley>` instances and invalidating stream caches on font-atlas/DPI changes.
  - Fixed collapsible `More Nodes` list height in the Topology view popover and eliminated edge-clipped live timestamps (`streaming_follow` fade-out margin).

### Changed

- **Unified Workbench Hierarchy, Typography & Multi-Track Drawer**
  - Simplified lower-half view controls: merged `[App | IP | Port]` into `View · App ⌄`, removed duplicate protocol filters from `View`, tucked `Compare…` into `View`, and collapsed `Packets` and `Connections & Diagnostics` toolbars while keeping every control on a unified Tier-1 (`28pt`) / Tier-2 (`24pt`) height and font scale.
  - Rebuilt the upper-half Timeline toolbar and Multi-Track drawer with hairline zone dividers, a unified Zoom + Window Duration capsule, a split Bookmark button (`[Bookmark | ⌄]` with instant left-click mark & dropdown/right-click menu), a right-aligned unified Protocol Legend (`TCP / UDP / ICMP / ICMPv6 / ARP`), and a calm single-row Multi-Track header with viewport-clamped bilingual Track Manager and accent rails.

## [0.21.14] - 2026-12-15

Major stability, cross-platform ergonomics, remote reliability, and visual craft update (**Build 134**).

### Fixed

- **Paged Viewport Deadlocks, Permanent Error Latch & Live Detail Timeline Gaps**
  - Fixed 7 verified race conditions (`Task::Nearest` + `pending_active`, `live_tail` splice vs in-flight `Task::PageEdge`, `Task::Reveal` filter mismatch, transient `SQLITE_BUSY` / benign cancellation, live-headroom `TimeBounds::scope` rounding, `request_latest_page` section mismatch, and local `LiveTailRow` ARP detail check) that previously latched `provider.error` (`"Unable to query paged range"`) permanently with no recovery path.
  - Added unified `ViewportProvider::retry()` with an inline **Retry** button and bounded automatic backoff on transient `SQLITE_BUSY` locks.
  - Fixed live-follow Detail timeline leaving an 88% blank tail after returning from historical pans or while `pending_active` commits wait, and eliminated the 60 Hz `Chart::Viewport` cancellation livelock during smooth live scrolling.
  - Replaced per-query OS thread + 5 ms Condvar cancellation monitors in `local_viewport` with a zero-overhead shared `Arc<AtomicBool>` flag, added periodic cancellation checks to `paged-history` topology pass-2 scans, cleared stale `packet_area` across tab switches, and fixed half-open `[start, last_ns + 1)` range clamping so the final frame is never excluded.
- **macOS & Windows Multi-Track Collapse Smoothness**
  - Held topology card-count layout steady during the 180 ms multi-track collapse animation (preventing 4–6 synchronous topology scans or SQLite/SSH queries mid-animation), clipped the tracks container cleanly to `target_h * progress`, suppressed new catalog/lane queries while collapsing, and synced `Workspace::split` to animation visibility.
- **Remote First-Connection Reliability & Agent Readiness**
  - Relaxed SSH cold-connect thresholds (`ConnectTimeout=15`, `ServerAliveInterval=10`, `ServerAliveCountMax=3`, `30 s` cold-start budget) and added a single cancel-aware transparent retry strictly for idempotent cold `hello` RPCs on transient failures.
  - Switched Linux `ServiceUnavailable` and missing-binary classification to per-line matching so first-connection `Warning: Permanently added …` banners no longer hide service recovery, and allowed `ssh` up to 250 ms to flush stderr before `kill()`.
  - Opened `Agent` state before atomically binding Unix `agent.sock` with mode `0600` (`umask(0o177)`), raised `MAX_BRIDGES` from `4` to `16`, waited for valid `agent.endpoint` on Windows startup, extended service readiness polling to `10 s`, and reset stale `RemoteIndex` bridges on reconnect or host switch.
- **Windows High-DPI Rendering, Clipping Prevention, Default UAC Elevation & UIPI Drag-and-Drop**
  - Set Windows default interface scale to `100%` (matching native `100%`/`125%`/`150%`/`175%` DPI cleanly), tuned Windows CJK baseline offset (`y_offset_factor = -0.03`), expanded vertical glyph clip margin in `theme::line`, and resolved text clipping/overflow across topology cards, packet badges, Settings rows, filter/rule rows, command palette, diagnostics combo, and timeline hover HUD.
  - Updated Windows release builds to embed `requireAdministrator` UAC elevation automatically (`ProtocolAnalyzer.manifest`) so local `PktMon`/`SIO_RCVALL` capture works immediately, while debug/test builds stay `asInvoker` (`ProtocolAnalyzer.dev.manifest`) and `tools/pakt-cli.exe` stays unprivileged.
  - Added Win32 UIPI `ChangeWindowMessageFilterEx` (`WM_DROPFILES`/`WM_COPYDATA`/`WM_COPYGLOBALDATA`) plus `RevokeDragDrop` + `WM_DROPFILES` subclassing so dragging `.pcap`/`.pcapng` files from unelevated Explorer into elevated `Pakt.exe` works seamlessly.
- **State-Machine, Hotkey, Modal, Review, Bookmark & CLI Polish**
  - Fixed macOS "Hide to Menu Bar" race when the Menu Bar icon was disabled (`Preferences` flushed before `Suspend`).
  - Converted Settings destructive confirmations to Escape-cancellable modals; prevented `Cmd/Ctrl+O`, `Cmd/Ctrl+S`, `Cmd/Ctrl+K`, `Cmd/Ctrl+F`, and workspace hotkeys from firing behind Command Palette, Custom Tracks, or Welcome screen; guarded active Indexed Archive exports on close; prevented Paged Review from showing Page 1 rows under `"2 / N"` while Page 2 loads; gated macOS live bookmark forwarding and cleaned up `jump_to_bookmark` replay state.
  - Added `-h`/`--help` and pre-open subcommand/flag/duration validation in `pakt-cli`.

### Changed

- **Workbench Upper-Half Hierarchy & Visual Craft**
  - Refined the top source bar (framed source pill with live capture dot, soft rose-tinted `Stop Capture` pill with stop glyph, crisp `Settings` pill) and timeline header (inline protocol color legend dots in trailing space, framed `Window` duration pill, soft emerald `Follow Live` pill, and rounded `LIVE` canvas badge).
  - Polished topology cards (taller anti-clipping cards, leading protocol/status dot, calmer resting Bezier opacity, and floating midpoint throughput pill on hovered edges) and Inspector selection highlights while preserving all tabs, aligned sparklines, and agreed interactions.
  - Completed Tier-1 English-default localization across the workbench, Inspector, Diagnostics/Review, filters, open progress bar, and macOS Menu Bar popover (`Pakt` branding).

## [0.21.13] - 2026-12-15

Initial public open-source release of **Pakt** under dual `MIT OR Apache-2.0` licensing.

### Added

- **Synchronized Desktop Workbench (`protocol-analyzer-desktop`)**
  - Log-scale activity timeline with interactive range brushing, section/clock-domain awareness, comparison baseline mode, and live-tail tracking.
  - Interactive bipartite topology graph linking local processes/applications with remote peers and hosts, synchronized bidirectionally with timeline selection and packet filters.
  - Virtualized packet table, connection & diagnostics view, decoded protocol tree, and synchronized frame-absolute hex/ASCII byte highlighter.
  - Stale-while-revalidate (SWR) asynchronous viewport loading with delayed updating indicators and adaptive duty-cycle refresh pacing.
  - Native macOS AppKit Menu Bar rate monitor (`NSStatusItem` / `NSPopover`) and attached AppKit detail drawer (`NSWindow`).
  - Native Win32 `NOTIFYICON_VERSION_4` system tray lifecycle, embedded `PerMonitorV2` high-DPI and `asInvoker` execution manifest, and portable ZIP packaging with statically bundled SQLite (`libsqlite3-sys`).
- **SQLite Paged-History Engine (`protocol-analyzer-paged-history`)**
  - Bounded-RAM ingestion and query engine scaling to 500k–2M+ frames via batched writes (`INGEST_BATCH = 16,384`), covering indexes (`frame_time`, `frame_protocol`), cold text/payload separation (`frame_text`, `frame_extra`), `WITHOUT ROWID` `time_grid` rollups (`100 ms` / `1 s`), and compact `endpoint_postings`.
  - Cooperative query cancellation through `sqlite3_progress_handler` so rapid timeline drags never stall the workbench.
  - Reader leases and atomic no-clobber PCAP/PCAPNG subset export.
- **Zero-Driver 3-OS Native Capture & Decoders (`protocol-analyzer-core`)**
  - **macOS**: One-shot PKTAP capture with direct & effective process attribution via an isolated `/usr/sbin/tcpdump` watchdog supervisor, plus read-only BPF capture via `/usr/libexec/authopen` and system `libpcap`.
  - **Windows**: Independent Packet Monitor (`PktMon`) L2 Ethernet sessions and Win32 `SOCK_RAW` / `SIO_RCVALL` L3 IPv4 capture (`LINKTYPE_RAW = 101`) with asynchronous `iphlpapi` (`GetExtendedTcpTable` / `GetExtendedUdpTable`) process attribution — zero Npcap/WinPcap drivers required.
  - **Linux**: Bounded `AF_PACKET` (`SOCK_RAW`) capture using a receive-only `TPACKET_V3` ring buffer (with `recvmsg` fallback), `SO_TIMESTAMPNS`, `PACKET_AUXDATA` VLAN tag reinsertion, `PACKET_STATISTICS`, and low-priority background `/proc` socket-to-PID attribution.
  - Panic-proof L2–L7 decoders covering Ethernet II, stacked 802.1Q/802.1ad VLANs, Loopback, PKTAP, ARP, IPv4, IPv6, ICMPv4, ICMPv6, TCP, UDP, DNS, mDNS, TLS, HTTP/1.x, QUIC, DHCP, DHCPv6, and NTP, with frame checksum verification and byte-accurate spans.
- **Scriptable CLI (`protocol-analyzer-cli`)**
  - Subcommands for `inspect`, `analyze`, `attribution`, `query`, `export-range`, `export-original`, `interfaces`, and bounded `capture` with provenance sidecar metadata.
- **Headless Remote Agent (`protocol-analyzer-agent`)**
  - Bounded capture service (`serve`) and stdio `bridge` over standard OpenSSH with private `0700` state directories, explicit interface allowlists, disk quotas, and segmented storage.
- **Cross-Platform CI, Release & Website Automation**
  - 3-OS GitHub Actions CI matrix (`macos-latest`, `ubuntu-latest`, `windows-latest`) enforcing `-D warnings`, packaging verification, and automated GitHub Releases with `SHA256SUMS.txt`.

[Unreleased]: https://github.com/Vvynot/pakt/compare/v0.21.16...HEAD
[0.21.16]: https://github.com/Vvynot/pakt/compare/v0.21.15...v0.21.16
[0.21.15]: https://github.com/Vvynot/pakt/compare/v0.21.14...v0.21.15
[0.21.14]: https://github.com/Vvynot/pakt/compare/v0.21.13...v0.21.14
[0.21.13]: https://github.com/Vvynot/pakt/releases/tag/v0.21.13
