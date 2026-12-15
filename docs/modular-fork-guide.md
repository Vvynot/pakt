# Modular Architecture & Forking Guide

Pakt is structured as a **strictly layered, five-crate Rust workspace** where protocol decoding, OS-native live capture, bounded-RAM SQLite indexing, headless remote RPC, and the native desktop UI are cleanly separated behind one-way Cargo dependency boundaries.

Whether you want to embed Pakt's L2–L7 decoders in a security tool, reuse its zero-driver capture backends, index millions of packets in bounded RAM, deploy the remote SSH agent, or build an entirely new Tauri/SwiftUI/Web/TUI frontend, you can depend on or fork only the crates you need—without pulling in `eframe`, `egui`, or platform GUI toolkits.

---

## 1. Strict One-Way Dependency DAG

```mermaid
flowchart BT
    CORE_OFFLINE["protocol-analyzer-core\n(--no-default-features: Pure Offline L2-L7 & PCAP/PCAPNG)"]
    CORE["protocol-analyzer-core\n(default: + capture-native OS Backends)"]
    HIST["protocol-analyzer-paged-history\n(SQLite Covering Indexes, Rollups, Topology, Leases)"]
    CLI["protocol-analyzer-cli\n(O(1)-RAM Headless CLI)"]
    AGENT["protocol-analyzer-agent\n(Headless Capture Daemon & OpenSSH Bridge)"]
    DESKTOP["protocol-analyzer-desktop\n(eframe/egui Workbench, macOS AppKit & Win32 Tray)"]

    CORE_OFFLINE -. "feature: capture-native" .-> CORE
    CORE --> CLI
    CORE --> HIST
    CORE --> AGENT
    HIST --> AGENT
    CORE --> DESKTOP
    HIST --> DESKTOP
    AGENT -. "OpenSSH stdio JSON-RPC" .-> DESKTOP
```

### "Never Depends On" Guarantees

| Crate | Path & README | Depends On (Workspace) | Never Depends On |
| :--- | :--- | :--- | :--- |
| **`protocol-analyzer-core`** (`--no-default-features`) | [`crates/core/README.md`](../crates/core/README.md) | *(none — leaf crate)* | SQLite, `egui`/`eframe`, AppKit, Win32 GUI, live OS capture modules |
| **`protocol-analyzer-core`** (default `capture-native`) | [`crates/core/README.md`](../crates/core/README.md) | *(none — leaf crate)* | SQLite, `egui`/`eframe`, AppKit, Win32 GUI, Npcap/WinPcap |
| **`protocol-analyzer-paged-history`** | [`crates/paged-history/README.md`](../crates/paged-history/README.md) | `core` | `egui`/`eframe`, AppKit, Win32 GUI, SSH, `agent`, `cli`, `desktop` |
| **`protocol-analyzer-cli`** | [`crates/cli/README.md`](../crates/cli/README.md) | `core` | SQLite (`paged-history`), `egui`/`eframe`, `agent`, `desktop` |
| **`protocol-analyzer-agent`** | [`crates/agent/README.md`](../crates/agent/README.md) | `core`, `paged-history` | `egui`/`eframe`, AppKit, Win32 GUI, `desktop` |
| **`protocol-analyzer-desktop`** | [`crates/desktop/README.md`](../crates/desktop/README.md) | `core`, `paged-history` | `cli`, `agent` (communicates with `agent` strictly over OpenSSH JSON-RPC) |

---

## 2. Five Copy-Pasteable Fork & Embedding Recipes

### Recipe 1: Pure Offline L2–L7 Decoder & PCAP/PCAPNG Engine

Use `protocol-analyzer-core` with `default-features = false` to get panic-proof L2–L7 decoding, RFC 1071 checksum verification, DNS/HTTP pairing, causal RTT linking, streaming PCAP/PCAPNG reading (`FileCaptureStream`), and atomic no-clobber subset export (`export_recording_selection`)—with zero OS capture bindings and zero UI dependencies.

**`Cargo.toml`:**

```toml
[dependencies]
protocol-analyzer-core = { git = "https://github.com/Vvynot/pakt", default-features = false }
```

**`src/main.rs`:**

```rust
use protocol_analyzer_core::{
    decode_frame_summary, export_recording_selection, inspect_frame_layers,
    l7::inspect_l7_summary, locate_transport_payload, relations::SessionRelations,
    Capture, FileCaptureStream,
};
use std::fs::File;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Streaming O(1)-RAM scan over a PCAP or PCAPNG file
    let mut stream = FileCaptureStream::new(File::open("fixtures/demo_traffic.pcap")?)?;
    let mut tcp_indices = Vec::new();
    let mut ordinal = 0usize;
    while let Some(frame) = stream.next_frame()? {
        let obs = &frame.observation;
        let summary = decode_frame_summary(obs.linktype, &obs.data);
        if summary.protocol == "TCP" {
            tcp_indices.push(ordinal);
        }
        ordinal += 1;
    }

    // 2. Atomic, no-clobber lossless PCAP/PCAPNG subset export
    export_recording_selection(
        File::open("fixtures/demo_traffic.pcap")?,
        &tcp_indices,
        "/tmp/tcp-only.pcap",
    )?;

    // 3. Full L2-L7 decoding, byte-accurate layers & causal RTT relations
    let capture = Capture::open("fixtures/demo_traffic.pcap")?;
    let relations = SessionRelations::build_from_packets(&capture.packets);
    for pkt in &capture.packets {
        let layers = inspect_frame_layers(pkt.linktype, &pkt.data, &pkt.fields);
        let l7 = locate_transport_payload(pkt.linktype, &pkt.data).and_then(|tp| {
            inspect_l7_summary(tp.is_tcp, tp.src_port, tp.dst_port, tp.payload)
        });
        println!(
            "#{} {} layers={} l7={:?}",
            pkt.arrival,
            pkt.protocol,
            layers.len(),
            l7.map(|x| x.summary)
        );
    }
    println!("Resolved DNS/SNI hosts: {}", relations.ip_to_host.len());
    Ok(())
}
```

**Verify offline-only compilation:**

```bash
RUSTFLAGS="-D warnings" cargo check -p protocol-analyzer-core --no-default-features --tests --locked
cargo test -p protocol-analyzer-core --no-default-features --locked -- --test-threads=2
```

---

### Recipe 2: OS-Native Zero-Driver Live Capture Backends

Keep the default `capture-native` feature enabled to access Pakt's three OS-native capture modules directly—no Npcap, WinPcap, or third-party kernel drivers required.

**`Cargo.toml`:**

```toml
[dependencies]
protocol-analyzer-core = { git = "https://github.com/Vvynot/pakt" } # `capture-native` enabled by default
```

**Platform entrypoints (`src/main.rs`):**

```rust
// --- Linux: receive-only AF_PACKET TPACKET_V3 ring + /proc attribution ---
#[cfg(target_os = "linux")]
fn start_linux_capture() -> Result<(), Box<dyn std::error::Error>> {
    use protocol_analyzer_core::linux::{list_interfaces, LinuxCapture};

    let ifaces = list_interfaces()?;
    let iface = ifaces.iter().find(|i| i.supported).ok_or("no supported interface")?;
    let cap = LinuxCapture::start_with_process_attribution(&iface.name, "", true)?;
    std::thread::sleep(std::time::Duration::from_secs(2));
    let frames = cap.drain_observed(1024);
    cap.stop();
    println!("Linux AF_PACKET drained {} frames", frames.len());
    Ok(())
}

// --- Windows: driverless PktMon (L2) or Win32 SOCK_RAW / SIO_RCVALL (L3 IPv4) ---
#[cfg(target_os = "windows")]
fn start_windows_capture() -> Result<(), Box<dyn std::error::Error>> {
    use protocol_analyzer_core::windows::{
        list_interfaces, windows_parse::parse_windows_interface_id, WindowsLiveCapture,
    };

    let ifaces = list_interfaces()?;
    let target = parse_windows_interface_id(&ifaces[0].id)?;
    let cap = WindowsLiveCapture::start_interface(target, "", true)?;
    std::thread::sleep(std::time::Duration::from_secs(2));
    let frames = cap.drain_observed(1024);
    cap.stop();
    println!("Windows live capture drained {} frames", frames.len());
    Ok(())
}

// --- macOS: read-only BPF (/usr/libexec/authopen + system libpcap) & PKTAP parsing ---
#[cfg(target_os = "macos")]
fn start_macos_capture() -> Result<(), Box<dyn std::error::Error>> {
    use protocol_analyzer_core::macos::{list_interfaces, MacCapture};

    let ifaces = list_interfaces()?;
    // `start` uses existing privileges; `start_authorized` acquires read-only BPF via authopen.
    let cap = MacCapture::start(&ifaces[0], "")?;
    std::thread::sleep(std::time::Duration::from_secs(2));
    let obs = cap.drain(1024);
    cap.stop();
    println!("macOS BPF drained {} observations", obs.len());
    Ok(())
}
```

> **macOS PKTAP process attribution**: When streaming Apple PKTAP PCAPNG frames (for example from `/usr/sbin/tcpdump -Q -k ...` supervised as in `crates/desktop/src/platform_pktap.rs`), feed bytes directly into `protocol_analyzer_core::PktapStream` and `protocol_analyzer_core::pktap`—both live in the always-on offline kernel.

See [`docs/capture-permissions.md`](capture-permissions.md) for OS-specific privilege boundaries.

---

### Recipe 3: 2M-Frame Bounded-RAM SQLite Paged-History Engine

Embed `protocol-analyzer-paged-history` when you need sub-second time-window histograms, bipartite process↔peer topology, diagnostics, comparison baselines, and cursor-paged packet rows over multi-gigabyte captures without inflating RAM.

**`Cargo.toml`:**

```toml
[dependencies]
protocol-analyzer-paged-history = { git = "https://github.com/Vvynot/pakt" }
```

**`src/main.rs`:**

```rust
use protocol_analyzer_paged_history::{
    cache::CachePolicy,
    investigation::{Operation, Request, Response, Window},
    workbench::LocalHistory,
};
use std::{path::Path, sync::atomic::AtomicBool};

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Index (or reuse a SHA-256 cached SQLite store) with a 4 MiB page cache cap
    let opened = LocalHistory::open_or_import_cached(
        Path::new("fixtures/coursework_attribution.pcapng"),
        Some(Path::new("/tmp/pakt-cache")),
        CachePolicy::default(),
    )?;
    let catalog = opened.history.catalog()?;
    let sec = &catalog.sections[0];
    let cancelled = AtomicBool::new(false);

    // Execute any typed investigation operation with cooperative sqlite3_progress_handler cancellation
    let req = Request {
        through_id: catalog.frames,
        window: Window {
            section: sec.section,
            from: i128::from(sec.first_ns),
            to: i128::from(sec.last_ns) + 1,
            expression: None,
        },
        operation: Operation::Analytics,
    };

    if let Response::Analytics(analytics) = req.execute(&opened.history, &cancelled)? {
        println!(
            "processes={} endpoints={} ports={} truncated={}",
            analytics.processes.len(),
            analytics.endpoints.len(),
            analytics.ports.len(),
            analytics.diagnostics.truncated,
        );
    }
    Ok(())
}
```

**Run tests and benchmark independently:**

```bash
cargo test -p protocol-analyzer-paged-history --locked -- --test-threads=2
cargo build --release --locked -p protocol-analyzer-paged-history --bin paged-history-bench
```

---

### Recipe 4: Headless Remote Capture Daemon & Scriptable CLI

Deploy `protocol-analyzer-agent` on Linux or Windows servers without installing any GUI packages, and pair it with `protocol-analyzer-cli` for automated CI/SOC triage pipelines.

**Build headless binaries only (zero desktop/GUI dependencies):**

```bash
cargo build --release --locked -p protocol-analyzer-agent -p protocol-analyzer-cli
```

**Run the bounded remote capture daemon on the target host:**

```bash
# Private 0700 state directory, explicit interface allowlist, 512 MiB disk quota
./target/release/protocol-analyzer-agent serve \
  --state-dir /var/lib/pakt-agent \
  --capture-interface eth0 \
  --quota-bytes 536870912 \
  --segment-bytes 33554432
```

**Query the daemon from any SSH client (fixed bridge command, JSON-RPC over stdio):**

```bash
ssh analyst@capture-host \
  protocol-analyzer-agent bridge --state-dir /var/lib/pakt-agent
```

**Run O(1)-RAM CLI triage on collected captures:**

```bash
./target/release/protocol-analyzer-cli analyze fixtures/demo_traffic.pcap
./target/release/protocol-analyzer-cli inspect fixtures/coursework_attribution.pcapng --protocol tcp
./target/release/protocol-analyzer-cli export-range fixtures/timeline_edge_cases.pcapng \
  1500000000 2000000000 /tmp/window.pcapng --section 0
```

See [`docs/remote-agent.md`](remote-agent.md) and [`crates/agent/deploy/README.md`](../crates/agent/deploy/README.md) for least-privilege `systemd` deployment templates.

---

### Recipe 5: Build a Custom Frontend (Tauri / SwiftUI / Web / TUI)

Because `investigation::{Request, Response}` in `protocol-analyzer-paged-history` is already `serde::Serialize` + `serde::Deserialize` and covers **every view** in Pakt (timeline `Buckets`, paginated `Rows` / `Adjacent`, `Facets`, `Analytics`, `Flow`, `Frame` raw bytes, bipartite `Map` topology, `Compare`, `Review`, `Lanes`, and `Export`), building a brand-new UI requires **zero code from `crates/desktop`**.

```mermaid
flowchart LR
    FRONTEND["Custom UI\n(Tauri / SwiftUI / React Web / ratatui TUI)"]
    DISPATCH["Thin Backend Adapter\n(Tauri Commands / HTTP / FFI)"]
    LOCAL["LocalHistory\n(protocol-analyzer-paged-history)"]
    DECODE["Byte-Accurate Inspector\n(protocol-analyzer-core)"]
    REMOTE["Remote Host\n(ssh -> protocol-analyzer-agent bridge)"]

    FRONTEND <--> |"JSON: investigation::Request / Response"| DISPATCH
    DISPATCH --> LOCAL
    DISPATCH --> DECODE
    DISPATCH -. "OpenSSH stdio JSON-RPC" .-> REMOTE
```

**Recommended wiring pattern (e.g., Tauri or Axum HTTP backend):**

```toml
[dependencies]
protocol-analyzer-core = { git = "https://github.com/Vvynot/pakt", default-features = false }
protocol-analyzer-paged-history = { git = "https://github.com/Vvynot/pakt" }
serde_json = "1"
```

1. **Maintain one `LocalHistory` + `AtomicBool` cancel token per open capture**: when the frontend drags a timeline brush or edits a filter, flip the previous token (`cancelled.store(true, Ordering::Relaxed)`) and execute the new `investigation::Request` on a worker thread via `req.execute_with_cache(&history, &cancelled, &mut review_cache)`.
2. **Decode selected frames on demand**: when the user clicks a row, send `Operation::Frame { packet_id }` to obtain raw bytes, then call `protocol_analyzer_core::inspect_frame_layers` and `protocol_analyzer_core::l7::inspect_l7` to render the protocol tree and byte-highlighted hex dump.
3. **Reuse the exact same JSON protocol for remote hosts**: forward `investigation::Request` over `ssh <host> protocol-analyzer-agent bridge --state-dir <path>` to inspect remote Linux/Windows captures without changing your frontend views.

---

## 3. Verifying Modular Independence

Pakt's CI runs an explicit `modular-builds` job (`.github/workflows/ci.yml`) guaranteeing every backend crate compiles cleanly with `-D warnings` and passes its tests independently:

```bash
export RUSTFLAGS="-D warnings"

# 1. Pure offline kernel (zero OS capture modules)
cargo check -p protocol-analyzer-core --no-default-features --tests --locked
cargo test  -p protocol-analyzer-core --no-default-features --locked -- --test-threads=2

# 2. Full core crate (with capture-native)
cargo test  -p protocol-analyzer-core --locked -- --test-threads=2

# 3. Standalone SQLite paged-history engine
cargo test  -p protocol-analyzer-paged-history --locked -- --test-threads=2

# 4. Headless remote capture agent
cargo test  -p protocol-analyzer-agent --locked -- --test-threads=2

# 5. Headless CLI (depends only on core)
cargo test  -p protocol-analyzer-cli --locked -- --test-threads=2
```

---

## 4. Further Reading

- [`docs/architecture.md`](architecture.md) — SQLite schema v5, covering indexes, `time_grid` rollups, SWR viewports, and OS lifecycle details.
- [`docs/capture-permissions.md`](capture-permissions.md) — Privilege boundaries on macOS, Windows, and Linux.
- [`docs/remote-agent.md`](remote-agent.md) — Remote OpenSSH agent deployment, disk quotas, and security model.
- Crate READMEs:
  - [`crates/core/README.md`](../crates/core/README.md)
  - [`crates/paged-history/README.md`](../crates/paged-history/README.md)
  - [`crates/agent/README.md`](../crates/agent/README.md)
  - [`crates/cli/README.md`](../crates/cli/README.md)
  - [`crates/desktop/README.md`](../crates/desktop/README.md)
