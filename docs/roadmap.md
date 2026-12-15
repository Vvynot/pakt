# Roadmap & Good First Issues

Pakt is actively developed with a strong focus on bounded-memory performance, native OS craft, and clean crate boundaries. Below are the areas planned next—contributions and design discussions in [GitHub Discussions](https://github.com/Vvynot/pakt/discussions) are warmly welcomed.

---

## Near-Term Milestones

### 1. Distribution & Package Managers *(Great for first-time contributors)*
- **Homebrew Cask & Formula** (`brew install --cask pakt` / `pakt-cli` for macOS)
- **Winget & Scoop manifests** for the Windows x64 portable ZIP
- **Linux ARM64 (`aarch64-unknown-linux-gnu`) & Intel macOS (`x86_64-apple-darwin`)** release matrix targets
- **Notarized macOS `.dmg` & signed Windows installer** once signing certificates are configured

### 2. Protocol Dissectors (`crates/core`, `--no-default-features`)
Every L7 decoder is self-contained, panic-proof, and unit-tested against synthetic byte fixtures—making new dissectors ideal isolated PRs:
- **HTTP/2 & gRPC** frame header & stream metadata decoding
- **WireGuard** handshake & transport packet classification
- **SMB2/3 & SSH** banner / message-type decoding
- **BGP / OSPF / LLDP** infrastructure control-plane visibility
- **TLS 1.3 ALPN & JA4-style fingerprint summaries**

### 3. Desktop Workbench & Visual Experience
- **Native Dark Theme** matching the light workbench's typography tokens and dual-theme visual identity
- **Live Ring-Buffer Retention Presets** for long-running unattended captures
- **Saved Filter Presets & Quick Capture Profiles** for recurring triage playbooks
- **Exportable Topology Snapshots** (SVG / JSON graph export for incident postmortems)

### 4. Ecosystem & Modularity (`crates/paged-history` & `crates/agent`)
- **Publish `protocol-analyzer-core` and `protocol-analyzer-paged-history` to crates.io** with stabilized semver APIs
- **Windows Service (`sc.exe`) wrapper** for `protocol-analyzer-agent serve` alongside existing Linux `systemd` units
- **Automated Benchmark Suite** comparing ingest throughput, memory ceiling, and timeline query latency on 1M–5M synthetic captures in CI

---

## Want to Contribute?

Check [`CONTRIBUTING.md`](../CONTRIBUTING.md) and [`docs/modular-fork-guide.md`](modular-fork-guide.md), or open a thread in [GitHub Discussions → Ideas](https://github.com/Vvynot/pakt/discussions/categories/ideas) before starting a larger PR so we can align on architecture early.
