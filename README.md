<div align="center">

<img src="docs/pakt-icon.png" width="96" height="96" alt="Pakt" />

# **Pakt**

**Native packet, timeline & topology workbench in Rust — macOS · Windows · Linux**

[Homepage](https://vvynot.github.io/pakt) · [Releases](https://github.com/Vvynot/pakt/releases) · [Architecture](docs/architecture.md) · [Modular & Fork Guide](docs/modular-fork-guide.md) · [Capture Permissions](docs/capture-permissions.md) · [Remote Agent](docs/remote-agent.md)

[![CI](https://github.com/Vvynot/pakt/actions/workflows/ci.yml/badge.svg)](https://github.com/Vvynot/pakt/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Vvynot/pakt?display_name=tag&style=flat-square)](https://github.com/Vvynot/pakt/releases)
[![Platforms](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-2563eb?style=flat-square)](#platform-capabilities-matrix)
[![Rust](https://img.shields.io/badge/rust-edition%202021-f97316?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-16a34a?style=flat-square)](#contributing--license)
[![Homepage](https://img.shields.io/badge/homepage-vvynot.github.io%2Fpakt-0ea5e9?style=flat-square)](https://vvynot.github.io/pakt)

</div>

---

## Why Pakt

Pakt is a native desktop, CLI, and remote-capture workbench for investigating `.pcap`/`.pcapng` traces and live network sessions across macOS, Windows, and Linux.

- **Synchronized timeline, topology & packet views** — Brush a time range on the log-scale activity timeline to cross-filter the interactive bipartite topology graph (processes/applications ↔ peers/endpoints), virtualized packet table, TCP/UDP flows, and diagnostic summaries.
- **SQLite paged-history engine for 500k–2M+ frames in bounded RAM** — Captures are ingested in fixed-size batches into a local SQLite database with covering indexes (`frame_time`, `frame_protocol`), `WITHOUT ROWID` time-grid rollups (`100 ms` / `1 s`), and compact endpoint posting tables. Viewport queries run off the UI thread with stale-while-revalidate (SWR) caching and cooperative `sqlite3_progress_handler` cancellation.
- **Zero-driver native capture on all 3 OSes** — Uses OS-native capture interfaces (macOS PKTAP & BPF, Windows Packet Monitor & `SIO_RCVALL`, Linux `AF_PACKET` `TPACKET_V3`). No Npcap, WinPcap, or third-party kernel drivers are installed.
- **Panic-proof protocol decoding with byte-level highlighting** — Zero-dependency decoders for L2–L7 protocols produce frame-absolute byte offsets so clicking any decoded field highlights the exact bytes in the hex/ASCII inspector.
- **On-demand remote capture over OpenSSH** — Connect to a headless Linux or Windows node running `protocol-analyzer-agent` over standard `ssh` using a fixed JSON-RPC bridge command, with bounded disk quotas and segmented recording storage.
- **Bilingual desktop UI (English / 简体中文)** — Pakt Desktop defaults to **English** and supports instant switching between **English** and **简体中文** in **Settings → General** without restarting.

---

## Platform Capabilities Matrix

| Capability | macOS (Apple Silicon & Intel) | Windows (x64) | Linux (x64) |
| :--- | :--- | :--- | :--- |
| **Offline `.pcap` / `.pcapng`** | Full support (unprivileged) | Full support (unprivileged) | Full support (unprivileged) |
| **Live Capture Backend** | PKTAP (`/usr/sbin/tcpdump` watchdog supervisor) & read-only BPF (`/usr/libexec/authopen` + system `libpcap`) | Independent Packet Monitor (`PktMon`, L2 Ethernet) & Win32 `SOCK_RAW` / `SIO_RCVALL` (L3 IPv4, `LINKTYPE_RAW`) | `AF_PACKET` (`SOCK_RAW`) with receive-only `TPACKET_V3` ring buffer (automatic `recvmsg` fallback) |
| **Process Attribution** | Native PKTAP direct & effective process metadata | Background `iphlpapi` (`GetExtendedTcpTable` / `GetExtendedUdpTable`) resolver | Low-priority background `/proc/net/{tcp,tcp6,udp,udp6}` & `/proc/<pid>/fd` resolver |
| **Desktop & Tray Integration** | Native AppKit Menu Bar rate monitor (`NSStatusItem` / `NSPopover`) + attached AppKit detail drawer | Native Win32 `NOTIFYICON_VERSION_4` system tray + embedded `PerMonitorV2` DPI-aware manifest | Native `eframe` desktop workbench + headless `agent` + `cli` |
| **SQLite Runtime** | System `libsqlite3` | Statically bundled (`libsqlite3-sys`, portable ZIP) | System `libsqlite3` |
| **Third-Party Kernel Drivers** | None | None (zero Npcap/WinPcap) | None |

---

## Quick Start

### 1. Download Prebuilt Binaries

Grab the latest archive for your platform from [GitHub Releases](https://github.com/Vvynot/pakt/releases) and verify it against `SHA256SUMS.txt`:

- **macOS (Apple Silicon)**: `pakt-<version>-macos-arm64.zip` (`Pakt.app`, `pakt-cli`, `pakt-agent`)
- **Windows (x64 portable ZIP)**: `pakt-<version>-windows-x64.zip` (`Pakt.exe`, `tools/pakt-cli.exe`, `tools/pakt-agent.exe`, synthetic sample captures)
- **Linux (x86_64 tarball)**: `pakt-<version>-linux-x86_64.tar.gz` (`pakt`, `tools/pakt-cli`, `tools/pakt-agent`, `.desktop` entry & icon, synthetic sample captures)

### 2. Build & Run from Source

Requires Rust (edition 2021, stable toolchain). On Ubuntu/Debian Linux, install the native GUI and SQLite development headers first (see [`CONTRIBUTING.md`](CONTRIBUTING.md#prerequisites)).

```bash
# Launch the native desktop workbench
cargo run --release --locked -p protocol-analyzer-desktop
```

### 3. CLI Inspection & Analysis

Pakt includes checked-in synthetic fixtures under `fixtures/` so you can exercise inspection, filtering, attribution, and time-range export immediately without root privileges:

```bash
# Inspect frames in a capture file
cargo run --locked -p protocol-analyzer-cli -- inspect fixtures/demo_traffic.pcap

# Run protocol & flow analysis summary
cargo run --locked -p protocol-analyzer-cli -- analyze fixtures/demo_traffic.pcap

# Filter by protocol or IP/MAC address
cargo run --locked -p protocol-analyzer-cli -- inspect fixtures/coursework_attribution.pcapng --protocol tcp

# Emit JSON lines of per-frame process attribution
cargo run --locked -p protocol-analyzer-cli -- attribution fixtures/coursework_attribution.pcapng
```

### 4. Remote Headless Agent over OpenSSH

Run the bounded capture daemon on a Linux (or Windows) host and connect from the desktop workbench via **Settings → Remote**:

```bash
# Start the agent with a private 0700 state directory and explicit interface allowlist
protocol-analyzer-agent serve \
  --state-dir /home/analyst/.local/state/pakt-agent \
  --capture-interface eth0
```

See [`docs/remote-agent.md`](docs/remote-agent.md) for deployment, disk quotas, and least-privilege `systemd` configuration.

---

## Protocol & Engine Architecture

```mermaid
flowchart LR
    subgraph Sources["Capture & Input Sources"]
        PCAP["Offline PCAP / PCAPNG"]
        LOCAL["OS-Native Capture (PKTAP / PktMon / AF_PACKET)"]
        SSH["Remote Agent over OpenSSH"]
    end

    subgraph Engine["Rust Core & Paged History"]
        CORE["protocol-analyzer-core (L2-L7 Decoders & Attribution)"]
        HIST["protocol-analyzer-paged-history (SQLite Covering Indexes & Rollups)"]
    end

    subgraph Frontends["Workbench & Tooling"]
        UI["protocol-analyzer-desktop (SWR Viewport, Timeline, Topology, Inspector)"]
        CLI["protocol-analyzer-cli (Inspect, Analyze, Query, Export)"]
    end

    PCAP --> CORE
    LOCAL --> CORE
    CORE --> HIST
    SSH --> UI
    HIST --> UI
    CORE --> CLI
```

### Modular & Fork-Ready Workspace (5 Independent Crates)

Pakt is built with strict one-way Cargo layering so you can embed or fork individual layers—such as a pure offline L2–L7 decoder (`default-features = false`), OS-native capture backends, the 2M-frame SQLite paged-history engine, or a custom frontend—without pulling in `eframe`/`egui` or desktop dependencies.

| Crate | Crate Guide | Responsibility |
| :--- | :--- | :--- |
| `protocol-analyzer-core` | [`crates/core/README.md`](crates/core/README.md) | Zero-UI PCAP/PCAPNG readers & lossless subset exporters, L2–L7 decoders, checksum validation, causal relations, and optional `capture-native` macOS/Windows/Linux backends (`default-features = false` compiles the pure offline kernel) |
| `protocol-analyzer-paged-history` | [`crates/paged-history/README.md`](crates/paged-history/README.md) | Standalone SQLite paged storage engine, covering indexes, `time_grid` & `endpoint_postings` rollups, topology aggregation, reader leases, and cooperative query cancellation |
| `protocol-analyzer-agent` | [`crates/agent/README.md`](crates/agent/README.md) | Headless bounded remote capture daemon (`serve`) and OpenSSH stdio JSON-RPC `bridge` — zero GUI dependency |
| `protocol-analyzer-cli` | [`crates/cli/README.md`](crates/cli/README.md) | Headless O(1)-RAM scriptable CLI (`inspect`, `analyze`, `attribution`, `query`, `export-range`, `export-original`, `interfaces`, `capture`) depending only on `crates/core` |
| `protocol-analyzer-desktop` | [`crates/desktop/README.md`](crates/desktop/README.md) | Native `eframe`/`egui` workbench with 4 decoupled internal layers (capture/storage bridges, SSH RPC client, swappable OS shells, pure `egui` design system + English / 简体中文 `i18n.rs`) |

Read the **[Modular Architecture & Forking Guide](docs/modular-fork-guide.md)** for the full dependency DAG and 5 copy-pasteable fork recipes.

### Supported Protocols

- **Link & Framing**: Ethernet II, 802.1Q / 802.1ad (QinQ stacked VLANs), BSD/Linux Loopback, macOS PKTAP, Raw IP (`LINKTYPE_RAW`), ARP
- **Network & Transport**: IPv4, IPv6, ICMPv4, ICMPv6, TCP (flags, options, header checksum, flow tracking), UDP (checksum verification, flow tracking)
- **Application (L7)**: DNS, mDNS, TLS (handshake/SNI metadata), HTTP/1.x, QUIC, DHCP, DHCPv6, NTP

For schema internals, index layouts, and SWR viewport scheduling, read [`docs/architecture.md`](docs/architecture.md).

---

## Capture Privileges & Security Model

- **Offline analysis is always unprivileged**: Opening `.pcap` / `.pcapng` files, running CLI queries, or exporting time-range subsets never requires `sudo`, `root`, or Windows Administrator privileges.
- **Zero third-party kernel drivers**: Live capture relies solely on signed OS interfaces—macOS `/usr/libexec/authopen` (read-only BPF) and `/usr/sbin/tcpdump` (PKTAP watchdog), Windows Packet Monitor (`PktMon`) and Win32 `SIO_RCVALL` (with an `asInvoker` executable manifest so normal launches remain unelevated), and Linux `AF_PACKET` (`CAP_NET_RAW`).
- **Narrow remote transport**: Remote sessions invoke only a fixed `protocol-analyzer-agent bridge --state-dir <path>` command over OpenSSH; user parameters travel inside length-bounded JSON messages rather than interpolated shell strings.

Read [`docs/capture-permissions.md`](docs/capture-permissions.md) for OS-specific setup and [`SECURITY.md`](SECURITY.md) for the full threat model and vulnerability disclosure policy.

---

## Contributing & License

Contributions, bug reports, and protocol decoder improvements are welcome. Please review [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) before opening a pull request, and check [`CHANGELOG.md`](CHANGELOG.md) for release history.

Pakt is dual-licensed under either of:

- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT))
- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE))

at your option.
