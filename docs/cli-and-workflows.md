# CLI Cookbook, Workflows & Building from Source

This guide covers everyday usage of `pakt-cli` (`protocol-analyzer-cli`), portable release verification, and compiling Pakt locally.

---

## Verify & Unpack Prebuilt Releases

Download the archive for your OS together with `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Vvynot/pakt/releases/latest).

### macOS (Apple Silicon)

Includes `Pakt.app` (with native AppKit Menu Bar monitor & detail drawer), `pakt-cli`, and `pakt-agent`.

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
ditto -x -k pakt-*-macos-arm64.zip pakt-macos
open pakt-macos/Pakt.app
```

### Windows (x64 Portable ZIP)

Self-contained archive with `Pakt.exe`, `tools\pakt-cli.exe`, `tools\pakt-agent.exe`, statically bundled SQLite, native Win32 Fluent tray flyout, and synthetic captures—**zero Npcap required**.

```powershell
Get-FileHash .\pakt-*-windows-x64.zip -Algorithm SHA256
Expand-Archive .\pakt-*-windows-x64.zip -DestinationPath .\pakt-win

# Unprivileged CLI inspection or interface discovery
.\pakt-win\tools\pakt-cli.exe interfaces

# Launch desktop workbench (prompts UAC once so live capture works out of the box)
.\pakt-win\Pakt.exe
```

### Linux (x86_64 Tarball)

Includes `pakt`, `tools/pakt-cli`, `tools/pakt-agent`, `.desktop` entry & icon, and synthetic captures.

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf pakt-*-linux-x86_64.tar.gz
cd pakt

# Optional: grant scoped capture capability instead of running as root
sudo setcap cap_net_raw=ep ./tools/pakt-cli
./tools/pakt-cli interfaces
./pakt
```

---

## Scriptable O(1)-RAM CLI (`pakt-cli`)

All offline commands work directly on the checked-in synthetic fixtures under `fixtures/` without root or Administrator privileges.

```bash
# Inspect frames with decoded protocol summaries
pakt-cli inspect fixtures/demo_traffic.pcap

# Filter by protocol, IP address, or MAC address
pakt-cli inspect fixtures/coursework_attribution.pcapng --protocol tcp

# Stream O(1)-RAM transport flows, DNS pairings, and diagnostics
pakt-cli analyze fixtures/demo_traffic.pcap

# Emit JSON Lines of per-frame process attribution
pakt-cli attribution fixtures/coursework_attribution.pcapng

# Query a specific time slice or protocol predicate
pakt-cli query fixtures/demo_traffic.pcap --protocol dns

# Losslessly export an exact time window to a new PCAP/PCAPNG file (atomic no-clobber)
pakt-cli export-range fixtures/demo_traffic.pcap 0.0 5.0 ./slice.pcapng

# List capture interfaces detected by the native OS backend
pakt-cli interfaces

# Run a bounded 10-second live capture (Ctrl-C stops cleanly and writes .meta.txt provenance)
pakt-cli capture en0 10 ./live_sample.pcap
```

Run `pakt-cli --help` or `pakt-cli <subcommand> --help` for full flag documentation.

---

## Building from Source

Requires stable Rust (Edition 2021). See [`CONTRIBUTING.md`](../CONTRIBUTING.md#prerequisites) for OS-specific headers (such as `libsqlite3-dev` and GTK/XCB headers on Linux, or Visual Studio Build Tools on Windows).

```bash
git clone https://github.com/Vvynot/pakt.git
cd pakt

# Run the native desktop workbench in release mode
cargo run --release --locked -p protocol-analyzer-desktop

# Build all 5 crates (desktop, CLI, remote agent, paged history, core)
cargo build --release --workspace --locked

# Zero-warning check + full workspace test suite
RUSTFLAGS="-D warnings" cargo check --workspace --bins --tests --locked
cargo test --workspace --locked -- --test-threads=2

# Verify offline zero-UI core kernel independently
cargo test -p protocol-analyzer-core --no-default-features --locked
```

### Local Packaging Scripts

```bash
# macOS standalone .app bundle (ad-hoc signed)
python3 scripts/package_mac_local.py \
  --binary target/release/protocol-analyzer-desktop \
  --output dist/Pakt.app \
  --allow-replace

# Linux x86_64 portable tarball
python3 scripts/package_linux.py --bin target/release --output dist/pakt-linux-x86_64.tar.gz

# Windows x64 portable ZIP + automated audit (run on Windows)
python scripts/package_windows.py --bin target/release --target x86_64-pc-windows-msvc --output dist/pakt-windows-x64.zip
python scripts/audit_windows_demo.py dist/pakt-windows-x64.zip
```
