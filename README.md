<div align="center">

<a href="https://vvynot.github.io/pakt/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg" />
    <img alt="Pakt — Inspect the wire at 120 fps." src="docs/assets/hero-light.svg" width="100%" />
  </picture>
</a>

<br />

**[▶ Try Live in Browser](https://vvynot.github.io/pakt/)** &nbsp;·&nbsp; **[⬇ Download v0.21.15](https://github.com/Vvynot/pakt/releases/latest)** &nbsp;·&nbsp; [Modular Fork Guide](docs/modular-fork-guide.md) &nbsp;·&nbsp; [Capture Permissions](docs/capture-permissions.md) &nbsp;·&nbsp; [Remote Agent](docs/remote-agent.md)

<br />

[![CI](https://img.shields.io/github/actions/workflow/status/Vvynot/pakt/ci.yml?branch=main&label=CI&style=flat-square)](https://github.com/Vvynot/pakt/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Vvynot/pakt?display_name=tag&style=flat-square&color=2563eb)](https://github.com/Vvynot/pakt/releases)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux-0891b2?style=flat-square)](#platform-capabilities-matrix)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-059669?style=flat-square)](#license)
[![Homepage](https://img.shields.io/badge/homepage-vvynot.github.io%2Fpakt-1f2328?style=flat-square)](https://vvynot.github.io/pakt/)

</div>

---

**Pakt** is a native packet, timeline, and topology workbench written in Rust for macOS, Windows, and Linux. Brush a time range on a log-scale multi-protocol waveform, isolate an application in a live bipartite flow graph, and trace decoded protocol fields straight to exact frame bytes—all in bounded memory with zero third-party kernel drivers.

<div align="center">

<a href="https://vvynot.github.io/pakt/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/workbench-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/workbench-light.svg" />
    <img alt="Pakt Desktop Workbench — Synchronized Log Timeline, Interactive Bipartite Topology, and Byte-Level Hex Inspector" src="docs/assets/workbench-light.svg" width="100%" />
  </picture>
</a>

<sub>
  <strong>Interactive Browser Preview:</strong> Brush the timeline, click topology nodes, and inspect frame bytes at 60 fps directly in your browser at <a href="https://vvynot.github.io/pakt/"><strong>vvynot.github.io/pakt</strong></a>.
</sub>

</div>

---

## Core Capabilities

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Synchronized Log Timeline</strong><br /><br />
      Overview rail plus log- and linear-scale multi-protocol stacked waveforms (<code>TCP</code>, <code>QUIC/TLS</code>, <code>UDP</code>, <code>DNS</code>, <code>ICMP</code>, <code>ARP</code>). Brushing any window cross-filters the topology graph, virtualized packet list, flow summaries, and diagnostics in lockstep—with a subtle total-wire veil behind active filters.
    </td>
    <td width="50%" valign="top">
      <strong>Interactive Bipartite Topology</strong><br /><br />
      Correlate local applications, IPs, or ports against remote endpoints across curved rate-weighted flow threads with inline sparklines. Click any node to cross-filter the entire workbench; double-click to drill straight into its packets and exact highlighted hex/ASCII byte spans.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Bounded-RAM SQLite Paging (2M+ Frames)</strong><br /><br />
      Captures stream in fixed-size batches into local SQLite storage with covering indexes (<code>frame_time</code>, <code>frame_protocol</code>), <code>WITHOUT ROWID</code> time-grid rollups (<code>100 ms</code> / <code>1 s</code>), and compact endpoint postings. Off-thread SWR viewport queries cancel cooperatively via <code>sqlite3_progress_handler</code>.
    </td>
    <td width="50%" valign="top">
      <strong>Zero-Driver Capture &amp; Remote SSH Agent</strong><br /><br />
      Uses signed OS-native capture interfaces on all three desktop platforms—macOS PKTAP/BPF, Windows PktMon/<code>SIO_RCVALL</code>, and Linux <code>AF_PACKET TPACKET_V3</code>—with zero Npcap or third-party kernel drivers. Attach to remote Linux or Windows nodes over standard OpenSSH stdio JSON-RPC with no listening daemon ports.
    </td>
  </tr>
</table>

---

## How Pakt Compares

Every network tool optimizes for a different workflow. Pakt focuses on high-frame-rate visual correlation, zero-driver portability, bounded-memory capture paging, and reusable Rust crates—complementing deep forensic dissectors and lightweight monitors.

| Capability | **Pakt** | **Wireshark** | **Sniffnet** | **Termshark / Bandwhich** |
| :--- | :--- | :--- | :--- | :--- |
| **Primary Strength** | 120 fps visual correlation (timeline ↔ topology ↔ bytes) | Deepest forensic dissection (2,000+ protocols) | Approachable live traffic monitoring | Lightweight terminal inspection & TUI bandwidth |
| **Multi-Million-Frame Memory** | Bounded RAM via SQLite covering-index paging | In-memory frame & reassembly state | Rolling live session stats | Bounded / TUI-streamed (`tshark` or `/proc`) |
| **Third-Party Kernel Drivers** | **None** (PKTAP/BPF, PktMon, `AF_PACKET`) | Requires Npcap on Windows | Requires Npcap on Windows | Depends on `tshark` / Npcap or OS sockets |
| **Interactive App ↔ Peer Topology** | Synchronized bipartite graph + brushed timeline | Static endpoint/conversation tables | Live host & country overview | Per-process TUI table (`bandwhich`) |
| **Remote Capture Transport** | Built-in OpenSSH stdio JSON-RPC + quota segments | `sshdump` / `rpcapd` | Local interfaces | SSH + remote `tshark` / `tcpdump` |
| **Embeddable / Forkable Engine** | 5-crate one-way Rust DAG (`default-features = false` core) | Monolithic C/Qt codebase (`libwireshark`) | Single-binary Rust app | Single-purpose CLI/TUI tools |

---

## 30-Second Quick Start

Download prebuilt archives from **[GitHub Releases](https://github.com/Vvynot/pakt/releases)** and verify checksums against `SHA256SUMS.txt`, or inspect the checked-in synthetic fixtures immediately with zero elevated privileges.

<details open>
<summary><strong>macOS (Apple Silicon)</strong> — <code>pakt-0.21.15-macos-arm64.zip</code></summary>

Includes `Pakt.app` (with native AppKit Menu Bar rate monitor & detail drawer), `pakt-cli`, and `pakt-agent`. Intel Macs can build from source using the section below.

```bash
# Verify archive integrity, unpack, and open the desktop workbench
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
ditto -x -k pakt-0.21.15-macos-arm64.zip pakt-macos
open pakt-macos/Pakt.app
```

Offline `.pcap`/`.pcapng` inspection requires no privileges. Live PKTAP / read-only BPF capture prompts natively via `/usr/libexec/authopen` or `/usr/sbin/tcpdump` (see [`docs/capture-permissions.md`](docs/capture-permissions.md)).

</details>

<details>
<summary><strong>Windows (x64 Portable ZIP)</strong> — <code>pakt-0.21.15-windows-x64.zip</code></summary>

Self-contained portable archive with `Pakt.exe`, `tools/pakt-cli.exe`, `tools/pakt-agent.exe`, statically bundled SQLite, native Win32 System Tray, and synthetic sample captures—**zero Npcap or WinPcap required**.

```powershell
# Inspect offline captures or list capture interfaces without elevation
.\tools\pakt-cli.exe interfaces

# Launch the portable desktop workbench (prompts UAC once so live capture works immediately)
.\Pakt.exe
```

</details>

<details>
<summary><strong>Linux (x86_64 Tarball)</strong> — <code>pakt-0.21.15-linux-x86_64.tar.gz</code></summary>

Includes `pakt`, `tools/pakt-cli`, `tools/pakt-agent`, `.desktop` entry & icon, and synthetic sample captures. Uses `AF_PACKET TPACKET_V3` ring buffers without running the desktop UI as `root`.

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf pakt-0.21.15-linux-x86_64.tar.gz
cd pakt

# Optional: grant scoped capture capabilities instead of running as root
sudo setcap cap_net_raw=ep ./tools/pakt-cli
./tools/pakt-cli interfaces
./pakt
```

</details>

<details>
<summary><strong>Headless Remote SSH Agent</strong> — <code>protocol-analyzer-agent</code></summary>

Deploy the headless capture daemon on a Linux or Windows host; raw packets stay local in quota-bounded segments while Pakt Desktop queries timelines, topology, and paginated frames over OpenSSH (`Settings → Remote`).

```bash
# Run the daemon with a strict 0700 state directory and explicit interface allowlist
protocol-analyzer-agent serve \
  --state-dir /home/analyst/.local/state/pakt-agent \
  --capture-interface eth0
```

See [`docs/remote-agent.md`](docs/remote-agent.md) for `systemd` units, disk quotas, and security hardening.

</details>

<details>
<summary><strong>Scriptable O(1)-RAM CLI</strong> — <code>protocol-analyzer-cli</code></summary>

Exercise inspection, flow analysis, attribution, and lossless export directly against the repository's synthetic fixtures under `fixtures/` (no root or administrator privileges required):

```bash
# Inspect frames in a capture file
cargo run --locked -p protocol-analyzer-cli -- inspect fixtures/demo_traffic.pcap

# Stream O(1)-RAM transport flow & DNS analysis summary
cargo run --locked -p protocol-analyzer-cli -- analyze fixtures/demo_traffic.pcap

# Filter by protocol, IP, or MAC address
cargo run --locked -p protocol-analyzer-cli -- inspect fixtures/coursework_attribution.pcapng --protocol tcp

# Emit JSON Lines of per-frame process attribution
cargo run --locked -p protocol-analyzer-cli -- attribution fixtures/coursework_attribution.pcapng
```

</details>

<details>
<summary><strong>Build from Source</strong> — Rust Edition 2021</summary>

Requires a stable Rust toolchain (see [`CONTRIBUTING.md`](CONTRIBUTING.md#prerequisites) for Linux native GUI and `libsqlite3-dev` headers).

```bash
git clone https://github.com/Vvynot/pakt.git
cd pakt

# Launch the native desktop workbench
cargo run --release --locked -p protocol-analyzer-desktop

# Run the full workspace test suite
cargo test --workspace --locked
```

</details>

---

## Forkable 5-Crate Architecture

Pakt enforces a strict one-way Cargo dependency DAG so you can embed or fork individual subsystems—a pure offline L2–L7 decoder (`default-features = false`, two dependencies, zero OS syscalls), native capture backends, the 2M-frame SQLite paged-history engine, or the headless SSH agent—without pulling in `eframe`, `egui`, or platform GUI frameworks.

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg" />
  <img alt="Pakt 5-Crate One-Way Dependency DAG — Zero GUI Dependencies Across Four Backend Crates" src="docs/assets/architecture-light.svg" width="100%" />
</picture>

</div>

<br />

| Crate | Guide | Responsibility |
| :--- | :--- | :--- |
| `protocol-analyzer-core` | [`crates/core/README.md`](crates/core/README.md) | Panic-proof L2–L7 decoders, RFC 1071 checksums, causal relations, PCAP/PCAPNG readers & lossless subset exporters, plus optional `capture-native` OS backends (`default-features = false` compiles the 2-dep offline kernel). |
| `protocol-analyzer-paged-history` | [`crates/paged-history/README.md`](crates/paged-history/README.md) | Standalone SQLite paged-history engine with covering indexes, `100 ms`/`1 s` `time_grid` & `endpoint_postings` rollups, topology aggregation, reader leases, and interruptible queries. |
| `protocol-analyzer-agent` | [`crates/agent/README.md`](crates/agent/README.md) | Headless quota-bounded capture daemon (`serve`) and OpenSSH stdio JSON-RPC `bridge`—zero GUI dependencies and no listening network sockets. |
| `protocol-analyzer-cli` | [`crates/cli/README.md`](crates/cli/README.md) | Scriptable CLI (`inspect`, `analyze`, `attribution`, `query`, `export-range`, `export-original`, `interfaces`, `capture`) depending strictly on `crates/core` with O(1)-RAM streaming paths. |
| `protocol-analyzer-desktop` | [`crates/desktop/README.md`](crates/desktop/README.md) | 120 fps `eframe`/`egui` workbench with SWR viewport bridges, OpenSSH RPC client, swappable native macOS/Win32 shells, and instant **English / 简体中文** switching. |

Read the **[Modular Architecture & Forking Guide](docs/modular-fork-guide.md)** for five copy-pasteable embedding recipes, or **[Architecture Internals](docs/architecture.md)** for SQLite schemas, index layouts, and SWR scheduling.

**Supported Protocols:**
- **Link & Framing:** Ethernet II, 802.1Q / 802.1ad (QinQ stacked VLANs), BSD/Linux Loopback, macOS PKTAP, Raw IP (`LINKTYPE_RAW`), ARP
- **Network & Transport:** IPv4, IPv6, ICMPv4, ICMPv6, TCP (flags, options, checksum validation, flow tracking), UDP (checksum verification, flow tracking)
- **Application (L7):** DNS, mDNS, TLS (handshake & SNI metadata), HTTP/1.x, QUIC, DHCP, DHCPv6, NTP

---

## Platform Capabilities Matrix

| Capability | macOS (Apple Silicon & Intel) | Windows (x64) | Linux (x64) |
| :--- | :--- | :--- | :--- |
| **Offline `.pcap` / `.pcapng`** | Full support (unprivileged) | Full support (unprivileged) | Full support (unprivileged) |
| **Live Capture Backend** | PKTAP (`/usr/sbin/tcpdump` supervisor) & read-only BPF (`/usr/libexec/authopen` + `libpcap`) | Independent Packet Monitor (`PktMon`, L2 Ethernet) & Win32 `SOCK_RAW` / `SIO_RCVALL` (`LINKTYPE_RAW`) | `AF_PACKET` (`SOCK_RAW`) with receive-only `TPACKET_V3` ring buffer (`recvmsg` fallback) |
| **Process Attribution** | Native PKTAP direct & effective process metadata | Background `iphlpapi` (`GetExtendedTcpTable` / `GetExtendedUdpTable`) resolver | Low-priority `/proc/net/{tcp,tcp6,udp,udp6}` & `/proc/<pid>/fd` resolver |
| **System Integration** | Native AppKit Menu Bar monitor (`NSStatusItem` / `NSPopover`) + attached detail drawer | Native Win32 `NOTIFYICON_VERSION_4` system tray + `PerMonitorV2` DPI-aware manifest | Native desktop workbench + headless `agent` + `cli` |
| **SQLite Runtime** | System `libsqlite3` | Statically bundled (`libsqlite3-sys`, portable ZIP) | System `libsqlite3` |
| **Third-Party Kernel Drivers** | None | None (zero Npcap / WinPcap) | None |
| **Desktop UI Languages** | English (default) · 简体中文 | English (default) · 简体中文 | English (default) · 简体中文 |

---

## Security & Capture Privileges

- **Unprivileged offline analysis:** Opening `.pcap`/`.pcapng` traces, running CLI queries, or exporting time-range subsets never requires `sudo`, `root`, or Administrator privileges.
- **Zero third-party drivers:** Live capture uses only signed OS capture interfaces (`authopen`/`tcpdump`, Windows `PktMon`/`SIO_RCVALL` with release UAC elevation & UIPI drag-and-drop support, or Linux `CAP_NET_RAW`).
- **Narrow OpenSSH transport:** Remote sessions invoke only a fixed `protocol-analyzer-agent bridge --state-dir <path>` command; all parameters travel inside length-bounded JSON-RPC frames with strict schema validation, never interpolated into shell strings.

Read [`docs/capture-permissions.md`](docs/capture-permissions.md) for OS-specific privilege setup and [`SECURITY.md`](SECURITY.md) for the threat model and vulnerability disclosure policy.

---

## Contributing, Citation & License

### Contributing

Bug reports, protocol decoder additions, and cross-platform improvements are welcome. Please review [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) before opening a pull request, and see [`CHANGELOG.md`](CHANGELOG.md) for release history.

### Citation

If you reference or build upon Pakt in academic work, benchmarks, or derivative tooling, please cite [`CITATION.cff`](CITATION.cff):

<details>
<summary>BibTeX</summary>

```bibtex
@software{pakt_2026,
  author  = {Vvynot},
  title   = {Pakt: Native Packet, Timeline \& Topology Workbench in Rust},
  version = {0.21.15},
  year    = {2026},
  url     = {https://github.com/Vvynot/pakt},
  license = {MIT OR Apache-2.0}
}
```

</details>

### License

Pakt is dual-licensed under either of:

- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT))
- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE))

at your option.
