# `protocol-analyzer-core`

Zero-UI Rust packet decoding, stream correlation, PCAP/PCAPNG I/O, and optional OS-native live capture kernel powering [Pakt](../../README.md).

- **Strict dependency boundary**: depends only on `serde` and `pcap-file` (plus `libc` on Linux and `windows-sys` on Windows). Never depends on `egui`, `eframe`, SQLite, or any UI runtime.
- **Panic-proof decoding**: every L2–L7 parser validates lengths against truncated or malformed inputs and emits frame-absolute byte offsets `(offset, len)` for exact hex highlighting.
- **Feature-gated capture**: disable `capture-native` via `default-features = false` to embed a pure offline protocol decoding and PCAP/PCAPNG engine with zero live-capture bindings compiled in.

---

## Cargo Features

| Feature | Default | Description |
| :--- | :---: | :--- |
| `capture-native` | **Yes** | Enables OS-native, zero-driver live packet capture backends: `linux` (`AF_PACKET` `TPACKET_V3`), `macos` (read-only BPF via `/usr/libexec/authopen` + system `libpcap`), and `windows` (`PktMon` L2 Ethernet & Win32 `SOCK_RAW` / `SIO_RCVALL` L3 IPv4) plus `windows_parse`. |

### Use as a Pure Offline Protocol & PCAP/PCAPNG Kernel

```toml
[dependencies]
protocol-analyzer-core = { git = "https://github.com/Vvynot/pakt", default-features = false }
# Or in a workspace / local fork:
# protocol-analyzer-core = { path = "crates/core", default-features = false }
```

### Use with OS-Native Live Capture Backends

```toml
[dependencies]
protocol-analyzer-core = { git = "https://github.com/Vvynot/pakt" }
# `capture-native` is enabled by default.
```

---

## Module Map

### Offline Protocol Kernel (Always Enabled)

| Area | Modules & Key Symbols | Responsibility |
| :--- | :--- | :--- |
| **Capture I/O & Streaming** | `Capture`, `Observation`, `ObservedFrame`, `FileCaptureStream`, `PktapStream` | Memory-loaded (`Capture::open`, `Capture::from_bytes`) and bounded streaming (`FileCaptureStream`) classic PCAP & PCAPNG readers with exact raw timestamp ticks, resolution, signed offsets, and EPB direction flags. |
| **Lossless Subset Export** | `export_recording_selection`, `export_pcapng_selection_by`, `CaptureSubset`, `publish_staged_file_noclobber` | Atomic, no-clobber PCAP/PCAPNG subset projection preserving original section headers, interface descriptions, and Apple PIB process tables. |
| **L2–L4 Decoders & Checksums** | `decode_frame_summary`, `decode_summary_only`, `inspect_frame_layers`, `inspect_tcp_header`, `inspect_udp_fields`, `verify_frame_checksums`, `locate_transport_payload`, `VlanStack`, `link_evidence`, `pktap` | Ethernet II, 802.1Q / 802.1ad (QinQ stacked VLANs), BSD/Linux Loopback, Linux SLL/SLL2, Raw IP, Apple PKTAP process attribution, ARP, IPv4/IPv6, ICMPv4/ICMPv6 (including quoted inner headers), TCP/UDP headers, and RFC 1071 checksum verification. |
| **L7 Decoders & Correlation** | `l7` (`inspect_l7`, `inspect_l7_summary`), `http` (`HttpSink`, `L7TransactionEvent`), `DnsTracker`, `inspect_dns`, `iter_tcp_dns_messages`, `relations` (`SessionRelations`, `RelationsBuilder`) | Zero-dependency L7 decoding for DNS, mDNS, TLS (handshake/SNI), HTTP/1.x, QUIC, DHCP/DHCPv6, and NTP; bounded DNS request/response pairing (`DNS_WINDOW_NS`) and causal RTT linking. |

### OS-Native Capture Backends (`capture-native`)

| Module | Target | Backend Details |
| :--- | :--- | :--- |
| `macos` (+ `macos_authopen.rs`) | `target_os = "macos"` | Read-only BPF descriptor acquisition via `/usr/libexec/authopen` and system `libpcap` with bounded queues and descriptor spawn guards. |
| `windows` (+ `windows/native/monitor.rs`, `windows_parse`) | Cross-compiled parsers; live capture on `target_os = "windows"` | Driverless independent Packet Monitor (`PktMon`, L2 Ethernet) and Win32 `SOCK_RAW` / `SIO_RCVALL` (L3 IPv4, `LINKTYPE_RAW = 101`) plus background `iphlpapi` socket-to-process attribution. |
| `linux` (+ `linux/packet_ring.rs`) | Cross-compiled helpers; live capture on `target_os = "linux"` | Receive-only `AF_PACKET` (`SOCK_RAW`) with `TPACKET_V3` ring buffer, automatic `recvmsg` fallback, VLAN auxdata reconstruction, and `/proc` socket-to-PID attribution. |

---

## Minimal Offline Example

```rust
use protocol_analyzer_core::{
    l7::inspect_l7_summary, locate_transport_payload, relations::SessionRelations, Capture,
};

fn main() -> Result<(), String> {
    let capture = Capture::open("fixtures/demo_traffic.pcap")?;
    let relations = SessionRelations::build_from_packets(&capture.packets);

    for pkt in &capture.packets {
        let l7 = locate_transport_payload(pkt.linktype, &pkt.data).and_then(|tp| {
            inspect_l7_summary(tp.is_tcp, tp.src_port, tp.dst_port, tp.payload)
        });
        println!(
            "#{} {} {} {:?}",
            pkt.arrival,
            pkt.protocol,
            pkt.summary,
            l7.map(|s| s.summary)
        );
    }
    println!("Resolved hosts: {}", relations.ip_to_host.len());
    Ok(())
}
```

---

## Independent Build & Test

Run from the workspace root:

```bash
# Verify pure offline kernel compiles with zero warnings
RUSTFLAGS="-D warnings" cargo check -p protocol-analyzer-core --no-default-features --tests --locked

# Test pure offline kernel (no OS capture backends)
cargo test -p protocol-analyzer-core --no-default-features --locked -- --test-threads=2

# Test full crate including OS-native capture modules
cargo test -p protocol-analyzer-core --locked -- --test-threads=2
```

For workspace-wide layering and fork recipes, see [`docs/modular-fork-guide.md`](../../docs/modular-fork-guide.md) and [`docs/architecture.md`](../../docs/architecture.md).
