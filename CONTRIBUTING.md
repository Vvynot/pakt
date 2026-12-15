# Contributing to Pakt

Thank you for your interest in contributing to **Pakt**. This document outlines the development environment, build and test expectations, coding standards, and pull request workflow.

## Code of Conduct

All participants are expected to uphold our [Code of Conduct](CODE_OF_CONDUCT.md).

## Prerequisites

### All Platforms

- **Rust** stable toolchain (edition 2021) via [rustup](https://rustup.rs/)
- **Python 3.10+** (for synthetic fixture generation and packaging/audit scripts)
- **Git**

### macOS

- Xcode Command Line Tools (`xcode-select --install`) for Apple SDK headers, `libsqlite3`, `libpcap`, and `codesign`.

### Ubuntu / Debian Linux

Install native windowing, file dialog (`rfd`), TLS, and SQLite development libraries:

```bash
sudo apt-get update
sudo apt-get install -y \
  pkg-config \
  libsqlite3-dev \
  libgtk-3-dev \
  libxcb-render0-dev \
  libxcb-shape0-dev \
  libxcb-xfixes0-dev \
  libxkbcommon-dev \
  libssl-dev
```

### Windows

- Visual Studio Build Tools (or Visual Studio) with the **Desktop development with C++** workload and Windows 10/11 SDK (provides `cl.exe`, `link.exe`, and `rc.exe` used by `crates/desktop/build.rs` to embed the icon, version info, and `PerMonitorV2` manifest).
- SQLite is statically compiled via `libsqlite3-sys` (`bundled`) on Windows; no external `sqlite3.dll` is needed.

## Building & Testing

Run checks and tests from the repository root:

```bash
# Zero-warning compilation check across all crates, binaries, and tests
RUSTFLAGS="-D warnings" cargo check --workspace --bins --tests --locked

# Run the full workspace test suite (recommended thread limit avoids SQLite/IO contention)
cargo test --workspace --locked -- --test-threads=2

# Launch the desktop workbench in release mode
cargo run --release --locked -p protocol-analyzer-desktop

# Smoke-test the CLI against checked-in synthetic fixtures
cargo run --locked -p protocol-analyzer-cli -- inspect fixtures/demo_traffic.pcap
cargo run --locked -p protocol-analyzer-cli -- analyze fixtures/demo_traffic.pcap
```

On Windows PowerShell, set `RUSTFLAGS` via `$env:RUSTFLAGS = "-D warnings"` before running `cargo check`.

### Packaging & Script Checks

When modifying packaging scripts, Windows manifests, or fixture generators, also verify:

```bash
python3 -m py_compile scripts/*.py
python3 scripts/check_docs_links.py
python3 -c 'import xml.etree.ElementTree as ET; ET.parse("crates/desktop/assets/ProtocolAnalyzer.manifest")'
```

## Engineering Standards

1. **Zero warnings (`-D warnings`)**: CI compiles the entire workspace across macOS, Linux, and Windows with `RUSTFLAGS="-D warnings"`. Do not silence warnings with broad `#![allow(...)]` attributes without a clear platform-specific `#[cfg_attr(...)]` reason.
2. **Panic-proof packet decoding**: Every decoder in `crates/core` operates on untrusted network bytes. Use checked indexing (`slice.get(...)`), saturating/checked arithmetic, and explicit bounds validation—never panic on truncated or malformed frames.
3. **Bounded memory & UI responsiveness**: Do not load unbounded frame payloads into desktop memory or block the `egui` UI thread on SQLite queries or `/proc` / `iphlpapi` lookups.
4. **No private captures or lab fixtures**: Never commit real packet captures, private IP ranges from personal/corporate networks, credentials, or hostnames. Use synthetic captures built from RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 3849 IPv6 documentation prefixes (`2001:db8::/32`).
5. **Respect privilege boundaries**: Offline inspection must never require elevated privileges. Any change touching macOS `authopen`/PKTAP, Windows `PktMon`/`SIO_RCVALL`, Linux `AF_PACKET`, or OpenSSH `agent` framing should be reviewed against [`SECURITY.md`](SECURITY.md).

## Pull Request Checklist

Before requesting review, verify that:

- [ ] `RUSTFLAGS="-D warnings" cargo check --workspace --bins --tests --locked` passes cleanly.
- [ ] `cargo test --workspace --locked -- --test-threads=2` passes with new unit/regression tests covering your change.
- [ ] Cross-platform `#[cfg(...)]` boundaries compile cleanly (or platform-specific impacts are called out in the PR description).
- [ ] Documentation (`README.md`, `docs/`, `CHANGELOG.md`) is updated if user-visible behavior, CLI flags, or permissions changed, and `python3 scripts/check_docs_links.py` passes.
- [ ] No real captures, personal identifiers, or build artifacts are included in the diff.

## License

By contributing to Pakt, you agree that your contributions will be dual-licensed under the [MIT License](LICENSE-MIT) and the [Apache License, Version 2.0](LICENSE-APACHE).
