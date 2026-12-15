# `protocol-analyzer-cli`

Headless, scriptable command-line packet analyzer (`protocol-analyzer-cli`, packaged as `pakt-cli`) depending **only on `protocol-analyzer-core`** — zero SQLite, zero GUI runtime, and bounded O(1)-RAM streaming for `analyze` and `export-original`.

---

## Subcommands

| Subcommand | Description | Memory Profile |
| :--- | :--- | :--- |
| `inspect <capture> [filters]` | Decode and print packet summaries, timestamps, linktypes, and field trees, optionally filtered by `--mac`, `--src-mac`, `--dst-mac`, `--ip`, `--src-ip`, `--dst-ip`, `--protocol`. | Loads capture |
| `query <capture> <start-ns> <end-ns> [section \| --section <n>] [filters]` | Extract frames within a half-open nanosecond interval `[start-ns, end-ns)` (with multi-section clock-domain safety) plus optional address/protocol filters. | Loads capture |
| `analyze <capture>` | Stream a PCAP/PCAPNG file via `FileCaptureStream` + `DnsTracker` (`analysis.rs`) to emit transport flow summaries and correlated DNS request/response evidence with explicit frame/flow/byte caps. | **O(1) bounded RAM** |
| `attribution <capture>` | Emit JSON Lines (`jsonl`) of per-frame Apple PKTAP / PCAPNG PIB direct and effective process attribution. | Loads capture |
| `export-original <capture> <destination>` | Stream a byte-exact, atomic, no-clobber copy of the original recording (`original_stream.rs`). | **O(1) bounded RAM** |
| `export-range <capture> <start-ns> <end-ns> <destination> [--section <n>]` | Losslessly project frames in `[start-ns, end-ns)` into a new PCAP/PCAPNG file preserving headers, interface descriptions, and process blocks without overwriting existing files. | Loads capture |
| `interfaces` | List available live capture interfaces on Linux (`AF_PACKET`) or Windows (`PktMon` & `SIO_RCVALL`). | Constant |
| `capture <interface> <seconds> <output.pcap>` | Perform a timed live capture on Linux or Windows and write a companion `.meta.txt` provenance sidecar. | Bounded queue |

---

## Quick Examples

Run directly against the repository's synthetic fixtures (no root/admin privileges needed):

```bash
# Inspect all frames in a PCAP file
cargo run --locked -p protocol-analyzer-cli -- inspect fixtures/demo_traffic.pcap

# Filter by protocol or endpoint
cargo run --locked -p protocol-analyzer-cli -- inspect fixtures/coursework_attribution.pcapng --protocol tcp

# Bounded-RAM flow & DNS analysis summary
cargo run --locked -p protocol-analyzer-cli -- analyze fixtures/demo_traffic.pcap

# Emit JSON Lines of per-frame process attribution
cargo run --locked -p protocol-analyzer-cli -- attribution fixtures/coursework_attribution.pcapng

# Query a nanosecond interval in section 0
cargo run --locked -p protocol-analyzer-cli -- query fixtures/timeline_edge_cases.pcapng 1500000000 2000000000 --section 0

# Export an exact no-clobber copy
cargo run --locked -p protocol-analyzer-cli -- export-original fixtures/demo_traffic.pcap /tmp/demo-copy.pcap
```

---

## Independent Build & Test

Run from the workspace root:

```bash
# Type-check with warnings denied
RUSTFLAGS="-D warnings" cargo check -p protocol-analyzer-cli --bins --tests --locked

# Run CLI unit & fixture tests
cargo test -p protocol-analyzer-cli --locked -- --test-threads=2

# Build standalone release binary
cargo build --release --locked -p protocol-analyzer-cli
```

See [`docs/modular-fork-guide.md`](../../docs/modular-fork-guide.md) to embed `protocol-analyzer-core` directly in custom headless pipelines or CLIs.
