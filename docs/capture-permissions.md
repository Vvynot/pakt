# Capture Permissions Guide

Pakt separates **offline analysis** from **live packet capture** so everyday trace inspection never requires elevated privileges, and live capture works out of the box using OS-native interfaces with **zero third-party kernel drivers**.

---

## Offline Analysis (All Platforms)

Opening `.pcap` / `.pcapng` files on macOS/Linux or running `pakt-cli` / `protocol-analyzer-cli inspect / analyze / query / attribution` and exporting time-range subsets requires **no root, `sudo`, or Administrator privileges**.

Prefer running untrusted offline inspection under a standard unprivileged user account (on Windows, use the unprivileged `tools\pakt-cli.exe` binary for offline CLI workflows).

---

## macOS (Apple Silicon & Intel)

Pakt supports two built-in macOS capture modes—neither installs kernel extensions or third-party drivers, and the desktop GUI process itself stays unprivileged:

### 1. PKTAP Mode (Recommended — Includes Process Attribution)

- Captures frames alongside native Darwin PKTAP metadata (direct process PID/name and effective process PID/name).
- When starting a live PKTAP capture from the desktop workbench, Pakt launches a minimal fixed-code watchdog supervisor via standard macOS Administrator authorization (`osascript` privilege prompt) that runs `/usr/sbin/tcpdump` and streams PCAPNG records back to the unprivileged GUI over a private Unix domain socket.
- Closing or stopping the capture sends `SIGTERM` (with a bounded `SIGKILL` fallback after 5 seconds) so no orphaned `tcpdump` process remains.

### 2. Read-Only BPF Mode (`authopen` + System `libpcap`)

- Uses Apple's signed `/usr/libexec/authopen` helper (`crates/core/src/macos_authopen.rs`) to open a verified read-only `/dev/bpf*` character device and pass the file descriptor back to the unprivileged workbench.
- If your account already has read access to `/dev/bpf*` (for example, via a local `access_bpf` group configuration), Pakt opens the BPF device directly without prompting.
- BPF mode captures standard link-layer frames without PKTAP process attribution.

---

## Windows (x64)

Pakt requires **zero third-party drivers** on Windows—no Npcap or WinPcap installation is needed.

### Automatic UAC Elevation vs. Unprivileged CLI & Dev Builds

- Release builds of `Pakt.exe` embed `crates/desktop/assets/ProtocolAnalyzer.manifest` with `requestedExecutionLevel level="requireAdministrator"`, so double-clicking `Pakt.exe` prompts for UAC Administrator elevation automatically and local live capture works out of the box.
- Because `explorer.exe` runs at Medium Integrity Level while elevated `Pakt.exe` runs at High IL, Pakt explicitly whitelists `WM_DROPFILES`/`WM_COPYDATA`/`WM_COPYGLOBALDATA` (drag-and-drop) and `WM_TRAY_CALLBACK`/`WM_COMMAND`/`WM_CONTEXTMENU`/`TaskbarCreated` (bottom-right system tray & native Fluent Quick Monitor flyout) via `ChangeWindowMessageFilterEx`.
- Debug and test builds embed `crates/desktop/assets/ProtocolAnalyzer.dev.manifest` (`level="asInvoker"`) so `cargo test` and local development runs stay unelevated; you can override the embedded level at build time with `PAKT_WIN_EXECUTION_LEVEL=asInvoker` or `PAKT_WIN_EXECUTION_LEVEL=requireAdministrator`.
- `tools\pakt-cli.exe` (`protocol-analyzer-cli.exe`) stays unprivileged for offline CLI workflows; to run **local live capture** from the CLI, launch your terminal with **Run as administrator**.

### Built-In Windows Capture Backends

Once elevated, Pakt exposes two native backends under **Settings → Capture & Storage** (and `protocol-analyzer-cli interfaces`):

1. **Packet Monitor (`PktMon`, Layer-2 Ethernet)**
   - Opens an independent live Packet Monitor session per capture worker (`crates/core/src/windows/native/monitor.rs`).
   - Captures full Ethernet frames (up to 9,000 bytes per packet) including ARP and VLAN headers on supported Windows 10/11 builds.
   - Never runs global `pktmon start` / `pktmon stop` or mutates shared system-wide filters, so it will not disrupt other diagnostics tools.
2. **Win32 Raw Socket (`SOCK_RAW` + `SIO_RCVALL`, Layer-3 IPv4)**
   - Available on all supported Windows x64 hosts when selecting a local IPv4 interface address.
   - Records genuine Layer-3 IPv4 packets (`LINKTYPE_RAW = 101`) without fabricating synthetic Ethernet headers (ARP and Ethernet frames are not visible in IPv4 raw socket mode).

Both backends run asynchronous socket-to-PID attribution off the capture thread via `iphlpapi` (`GetExtendedTcpTable` / `GetExtendedUdpTable`).

---

## Linux (x86_64)

On Linux, live capture uses a receive-only `AF_PACKET` (`SOCK_RAW`) socket with a `TPACKET_V3` ring buffer (and automatic `recvmsg` fallback) bound to an Ethernet or loopback interface (`crates/core/src/linux.rs`). Pakt never puts interfaces into promiscuous mode and never alters interface configuration.

### Required Capability: `CAP_NET_RAW` Only

Linux live capture requires **`CAP_NET_RAW`** (it does **not** require `CAP_NET_ADMIN` or full `root`).

#### Option A: Grant `CAP_NET_RAW` via `setcap` (CLI or Desktop Binary)

For dedicated workstation or lab binaries stored in a root-owned directory:

```bash
sudo setcap cap_net_raw=ep /path/to/protocol-analyzer-cli
```

Verify effective capabilities:

```bash
getcap /path/to/protocol-analyzer-cli
# /path/to/protocol-analyzer-cli cap_net_raw=ep
```

> **Security note:** Any local user who can execute a binary with file capabilities (`setcap`) inherits `CAP_NET_RAW` for that binary. Restrict execute permissions (e.g., via a dedicated group and `chmod 0750`) or prefer a `systemd` unit with ambient capabilities for headless nodes.

#### Option B: Ambient Capability via `systemd` (Recommended for Remote Agent)

For headless servers running `protocol-analyzer-agent`, keep the binary free of file capabilities and let `systemd` grant `AmbientCapabilities=CAP_NET_RAW` strictly to a dedicated service account. See [`docs/remote-agent.md`](remote-agent.md) for a hardened service unit example.

#### Linux Process Attribution Note

Best-effort process attribution on Linux reads `/proc/net/{tcp,tcp6,udp,udp6}` and `/proc/<pid>/fd/*` on a low-priority background thread. Standard kernel permissions allow a non-root user to resolve sockets owned by its own UID; if the host mounts `/proc` with `hidepid=2` or you need attribution across other users' processes, kernel visibility policies govern which PIDs can be resolved (unattributed packets are still captured normally and labeled as unknown).

---

## Quick Verification

Test interface discovery on Linux or Windows without starting a capture:

```bash
protocol-analyzer-cli interfaces
```

Run a bounded 5-second capture (with automatic `.meta.txt` provenance sidecar):

```bash
protocol-analyzer-cli capture eth0 5 ./sample_capture.pcap
```
