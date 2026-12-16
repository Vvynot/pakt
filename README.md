<div align="center">

<a href="https://vvynot.github.io/pakt/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg" />
    <img alt="Pakt — Inspect the wire at 120 fps." src="docs/assets/hero-light.svg" width="100%" />
  </picture>
</a>

<br />

**[▶ Try Live in Browser](https://vvynot.github.io/pakt/)** &nbsp;·&nbsp; **[⬇ Download v0.21.15](https://github.com/Vvynot/pakt/releases/latest)** &nbsp;·&nbsp; **[📖 Documentation](docs/README.md)** &nbsp;·&nbsp; **[🧩 Modular Fork Guide](docs/modular-fork-guide.md)** &nbsp;·&nbsp; **[🗺️ Roadmap](docs/roadmap.md)**

<br />

[![CI](https://img.shields.io/github/actions/workflow/status/Vvynot/pakt/ci.yml?branch=main&label=CI&style=flat-square)](https://github.com/Vvynot/pakt/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Vvynot/pakt?display_name=tag&style=flat-square&color=2563eb)](https://github.com/Vvynot/pakt/releases)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux-0891b2?style=flat-square)](docs/platforms-and-comparison.md)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-059669?style=flat-square)](#license)
[![Homepage](https://img.shields.io/badge/demo-vvynot.github.io%2Fpakt-1f2328?style=flat-square)](https://vvynot.github.io/pakt/)

</div>

---

**Pakt** is a fast, native packet, timeline, and topology workbench written in Rust for **macOS, Windows, and Linux**. Brush a spike on a log-scale waveform, isolate the responsible process in a live bipartite flow graph, and trace decoded protocol fields straight to exact frame bytes—all in bounded memory with **zero third-party kernel drivers**.

<div align="center">

<a href="https://vvynot.github.io/pakt/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/workbench-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/workbench-light.svg" />
    <img alt="Pakt Desktop Workbench — Synchronized Log Timeline, Interactive Bipartite Topology, and Byte-Level Hex Inspector" src="docs/assets/workbench-light.svg" width="100%" />
  </picture>
</a>

<sub>
  <strong>Zero-Install Interactive Preview:</strong> Brush the timeline, click topology nodes, and inspect frame bytes directly in your browser at <a href="https://vvynot.github.io/pakt/"><strong>vvynot.github.io/pakt</strong></a>.
</sub>

</div>

---

## Highlights

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Synchronized Log Timeline &amp; Multi-Track</strong><br /><br />
      Log- and linear-scale stacked waveforms (<code>TCP</code>, <code>UDP</code>, <code>ICMP</code>, <code>ICMPv6</code>, <code>ARP</code>) with collapsible per-app/process tracks. Brushing any interval cross-filters topology, packets, flows, and diagnostics in lockstep.
    </td>
    <td width="50%" valign="top">
      <strong>Live Bipartite Topology &amp; Byte Inspector</strong><br /><br />
      Correlate local apps, IPs, or ports against remote peers across curved rate-weighted threads with inline sparklines. Click to cross-filter; double-click to inspect decoded L2–L7 trees and exact highlighted Hex/ASCII byte spans.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Bounded-RAM SQLite Paging (2M+ Frames)</strong><br /><br />
      Streams captures into local SQLite storage (<code>4 MiB</code> cache cap) with covering indexes and <code>100 ms</code>/<code>1 s</code> rollups. Off-thread SWR queries cancel cooperatively via <code>sqlite3_progress_handler</code> so dragging never stalls.
    </td>
    <td width="50%" valign="top">
      <strong>Zero Drivers, Native Trays &amp; Remote SSH</strong><br /><br />
      OS-native capture everywhere (macOS PKTAP/BPF, Windows <code>PktMon</code>/<code>SIO_RCVALL</code>, Linux <code>AF_PACKET TPACKET_V3</code>), native macOS Menu Bar &amp; Windows Fluent quick-monitor flyouts, plus an OpenSSH remote capture agent. Built-in <strong>English / 简体中文</strong> switching.
    </td>
  </tr>
</table>

---

## Quick Start

Download verified portable archives (`10–14 MB`) from **[GitHub Releases](https://github.com/Vvynot/pakt/releases/latest)** (`SHA256SUMS.txt` included):

| Platform | Archive | What's Inside |
| :--- | :--- | :--- |
| **macOS** *(Apple Silicon)* | `pakt-0.21.15-macos-arm64.zip` | `Pakt.app` (AppKit Menu Bar monitor + detail drawer), `pakt-cli`, `pakt-agent` |
| **Windows** *(x64 Portable)* | `pakt-0.21.15-windows-x64.zip` | `Pakt.exe` (Win32 Fluent tray flyout, bundled SQLite, zero Npcap), `pakt-cli.exe`, `pakt-agent.exe` |
| **Linux** *(x86_64 Tarball)* | `pakt-0.21.15-linux-x86_64.tar.gz` | `pakt`, `pakt-cli`, `pakt-agent`, `.desktop` launcher & sample fixtures |

In Windows source builds, single-click the notification icon for [Quick Monitor](docs/platforms-and-comparison.md#windows-quick-monitor). Double-click to restore the workbench or right-click for the tray menu.

Or run from source with stable Rust (Edition 2021):

```bash
git clone https://github.com/Vvynot/pakt.git && cd pakt
cargo run --release --locked -p protocol-analyzer-desktop
```

See [**CLI, Workflows & Source Builds**](docs/cli-and-workflows.md) for checksum verification, `pakt-cli` commands, and packaging scripts.

---

## Modular 5-Crate Architecture

Pakt enforces a strict one-way Cargo dependency DAG verified in CI—embed the 2-dependency offline decoder (`protocol-analyzer-core --no-default-features`), the SQLite paged-history engine, the O(1)-RAM CLI, or the headless SSH agent without pulling in GUI dependencies.

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg" />
  <img alt="Pakt 5-Crate One-Way Dependency DAG — Zero GUI Dependencies Across Four Backend Crates" src="docs/assets/architecture-light.svg" width="100%" />
</picture>

</div>

---

## Documentation

Detailed specifications, matrices, and runbooks are organized under [`docs/`](docs/README.md):

| Document | Description |
| :--- | :--- |
| [**Platforms, Comparison & Protocols**](docs/platforms-and-comparison.md) | 3-OS capabilities matrix, comparison with Wireshark / Sniffnet / Termshark, and full L2–L7 protocol list |
| [**CLI & Workflows**](docs/cli-and-workflows.md) | Release verification, `pakt-cli` subcommand cookbook, local builds, and packaging scripts |
| [**Capture Permissions**](docs/capture-permissions.md) | Zero-driver privilege setup across macOS, Windows (UAC & UIPI), and Linux (`CAP_NET_RAW`) |
| [**Remote SSH Agent**](docs/remote-agent.md) | Deploying `protocol-analyzer-agent` on headless Linux/Windows servers with quotas & `systemd` hardening |
| [**Architecture Internals**](docs/architecture.md) | SQLite Schema v5, covering indexes, cooperative cancellation, and SWR viewport scheduling |
| [**Modular Fork Guide**](docs/modular-fork-guide.md) | Five copy-pasteable recipes for embedding Pakt crates or building custom frontends |
| [**Roadmap**](docs/roadmap.md) | Planned protocol decoders, package managers, dark mode, and good first issues |

---

## Contributing, Security & License

- **Contribute & Discuss:** Read [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), and join [GitHub Discussions](https://github.com/Vvynot/pakt/discussions).
- **Security & Releases:** Review [`SECURITY.md`](SECURITY.md) for threat models and vulnerability disclosure, [`CHANGELOG.md`](CHANGELOG.md) for release notes, and [`CITATION.cff`](CITATION.cff) for academic citation.
- **License:** Dual-licensed under [**MIT**](LICENSE-MIT) or [**Apache-2.0**](LICENSE-APACHE), at your option.
