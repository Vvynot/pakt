# Pakt Architecture

This document describes Pakt's five-crate Rust workspace, its SQLite covering-index paged-history engine, stale-while-revalidate (SWR) viewport scheduling with cooperative query cancellation, and synchronized timeline/topology/packet inspection pipeline.

> Looking to embed or fork individual Pakt crates (such as the pure offline `--no-default-features` protocol kernel, OS-native capture backends, SQLite paged-history engine, or a custom frontend)? See the **[Modular Architecture & Forking Guide](modular-fork-guide.md)**.

---

## 1. Workspace Layout (5 Crates)

```mermaid
flowchart TB
    CORE["protocol-analyzer-core\n(PCAP/PCAPNG I/O, L2-L7 Decoders, 3-OS Native Capture)"]
    HIST["protocol-analyzer-paged-history\n(SQLite Schema, Covering Indexes, Rollups, Topology)"]
    AGENT["protocol-analyzer-agent\n(Headless Capture Daemon & OpenSSH Bridge)"]
    CLI["protocol-analyzer-cli\n(Inspect, Analyze, Query, Export, Capture)"]
    DESKTOP["protocol-analyzer-desktop\n(eframe UI, SWR Viewports, Timeline, Topology, Tray)"]

    CORE --> HIST
    CORE --> CLI
    CORE --> AGENT
    HIST --> AGENT
    CORE --> DESKTOP
    HIST --> DESKTOP
    AGENT -. "OpenSSH stdio JSON-RPC" .-> DESKTOP
```

| Crate | Directory | Key Responsibilities |
| :--- | :--- | :--- |
| **`protocol-analyzer-core`** | [`crates/core`](../crates/core/README.md) | Streaming `.pcap` / `.pcapng` readers and no-clobber subset exporters; zero-dependency panic-proof L2–L7 decoders (Ethernet, 802.1Q/802.1ad VLANs, Loopback, PKTAP, ARP, IPv4/IPv6, ICMPv4/ICMPv6, TCP/UDP with checksum verification, DNS/mDNS, TLS, HTTP/1.x, QUIC, DHCP/DHCPv6, NTP); OS-native capture backends (`macos.rs`, `macos_authopen.rs`, `windows.rs`, `windows/native/monitor.rs`, `linux.rs`, `linux/packet_ring.rs`) gated behind the default `capture-native` Cargo feature (`default-features = false` builds a pure offline protocol kernel). |
| **`protocol-analyzer-paged-history`** | [`crates/paged-history`](../crates/paged-history/README.md) | Bounded-RAM SQLite history store (`history.sqlite3`), batched ingest, covering indexes, `time_grid` & `endpoint_postings` rollups, typed boolean filter compilation, topology projection, comparison baselines, reader leases, and cooperative `sqlite3_progress_handler` cancellation. |
| **`protocol-analyzer-desktop`** | [`crates/desktop`](../crates/desktop/README.md) | Native `eframe`/`egui` workbench with built-in English / 简体中文 switching (`i18n.rs`); asynchronous viewport workers (`session_worker.rs`, `local_viewport.rs`, `viewport_provider.rs`); SWR refresh helpers (`swr.rs`); log-scale timeline, bipartite topology (`paged_topology.rs`), virtualized packet list (`packet_list.rs`), live tail, recording library, macOS AppKit Menu Bar & detail drawer (`resident.rs`, `native_drawer.rs`), and Win32 `NOTIFYICON_VERSION_4` system tray (`tray_windows.rs`). |
| **`protocol-analyzer-cli`** | [`crates/cli`](../crates/cli/README.md) | Scriptable offline and live CLI depending solely on `protocol-analyzer-core`, supporting `inspect`, `analyze`, `attribution`, `query`, `export-range`, `export-original`, `interfaces`, and `capture` with provenance `.meta.txt` sidecars. |
| **`protocol-analyzer-agent`** | [`crates/agent`](../crates/agent/README.md) | Headless capture daemon (`serve`) and OpenSSH stdio `bridge` providing segmented storage, bounded disk quotas, indexed remote projections, and on-demand paging to remote desktop clients. |

---

## 2. SQLite Covering-Index Paged-History Engine

Traditional packet analyzers often materialize parsed frame trees in heap memory, causing multi-gigabyte RAM spikes on traces with 500k–2M+ packets. `protocol-analyzer-paged-history` keeps resident memory tightly bounded by persisting indexed metadata in SQLite while reading raw bytes on demand from either the original capture file or compact recording segments.

### Memory-Bounded Pragmas & Direct FFI

`crates/paged-history/src/sqlite.rs` binds directly to a minimal `extern "C"` SQLite surface (`libsqlite3` on macOS/Linux; statically bundled `libsqlite3-sys` on Windows) and configures every connection conservatively:

```sql
PRAGMA busy_timeout=2000;
PRAGMA mmap_size=0;
PRAGMA cache_size=-4096;      -- 4 MiB page cache cap
PRAGMA temp_store=FILE;
PRAGMA temp.cache_size=-1024; -- 1 MiB temp cache cap
PRAGMA trusted_schema=OFF;
```

Disabling `mmap_size` avoids uncontrolled virtual memory inflation when opening multi-gigabyte traces alongside live recordings.

### Hot / Cold Table Split & Covering Indexes

Schema version `5` (`crates/paged-history/src/history.rs`) separates compact, query-critical columns from cold text and payload blobs:

- **Hot table (`frames`)**: Stores compact integer columns (`id`, `section`, `interface`, `ns`, `ticks`, `frequency`, `clock_offset`, `linktype`, `caplen`, `original_len`, `protocol`, `src_port`, `dst_port`, `segment`, `raw_offset`, `src_ip`, `dst_ip`, `mac_sides`, `icmp_v4`, `full_transport`, `node_a`, `node_b`, `orientation`). Untimed frames use `UNTIMED_NS = i64::MIN`, keeping them strictly ordered before every timed frame.
- **Cold tables (`frame_text`, `frame_extra`, `frame_vlan`)**: Keep packet info strings, raw bytes (when not externally referenced by `segment` + `raw_offset`), process/effective PID & name metadata, and stacked VLAN IDs out of the hot B-tree so index scans stay cache-friendly.
- **Covering indexes**:
  - `frame_time ON frames(section, ns, id, protocol, caplen, original_len)` — satisfies time-window scans, byte/frame counts, and timeline bucketing directly from the index without touching table pages.
  - `frame_protocol ON frames(section, protocol, ns, id, caplen, original_len)` — accelerates protocol-filtered range queries without full scans.
  - `map_apps ON frames(section, node_a, ns) WHERE node_a < 0` and `map_peers ON frames(section, node_b, ns) WHERE node_b < 0` — partial indexes targeting attributed application and peer subsets.
- **`WITHOUT ROWID` pre-aggregated structures**:
  - `time_grid(section, quantum, bucket_ns, protocol, frames, captured_bytes, wire_bytes)` — pre-computed `100 ms` (`GRID_100MS`) and `1 s` (`GRID_1S`) rollups so zooming out across millions of frames renders the timeline in milliseconds.
  - `endpoint_postings(section, addr_id, ns, id, sides)` (plus `endpoint_postings_time`) — compact sorted posting lists (`PostingEntry`, 32 bytes in memory during batch flush) enabling instant endpoint filtering without scanning `frames`.
  - `map_totals` and `map_nodes` — pre-aggregated section totals and node metrics for fast initial topology rendering.

### Bounded Batched Ingestion

During offline import or live capture ingestion:

- Frames are flushed in `INGEST_BATCH = 16,384` transactions.
- Endpoint deduplication caches up to `DEFAULT_ADDR_CACHE_LIMIT = 220,000` unique addresses in RAM (~6.5 MiB) before transparently falling back to SQLite lookups.
- Pending `time_grid` rollup cells flush incrementally once `MAX_PENDING_GRID_CELLS = 32,768` is reached, bounding RAM even on long sparse traces.
- Individual frames are capped at `MAX_FRAME = 16 MiB`.
- If a user cancels an unpublished offline import, `Db::discard_on_close()` sets `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE` so SQLite skips checkpointing a disposable WAL back into a database about to be deleted.

---

## 3. SWR Viewports & Cooperative Query Cancellation

To keep the `eframe` UI responsive at 60+ fps while brushing across dense captures:

1. **Snapshot isolation off the UI thread**: Background query workers open a read-only `Snapshot` sharing a single SQLite read transaction, computing timeline buckets, topology edges, paginated packet windows (`PAGE_ROWS = 64`), and diagnostic summaries asynchronously.
2. **Stale-While-Revalidate (SWR) presentation (`crates/desktop/src/swr.rs`)**:
   - While a new viewport query is in flight, the workbench continues displaying the last valid snapshot instead of flashing empty tables or blank charts.
   - `DelayedNotice` suppresses transient loading spinners until a configurable threshold has elapsed, scheduling a single repaint wakeup at the deadline so fast queries feel instantaneous.
   - `adaptive_interval(base, elapsed, multiplier, cap)` scales live refresh cadence proportionally to query latency, preventing live updates from saturating CPU or SQLite I/O under heavy load.
3. **Cooperative `sqlite3_progress_handler` cancellation (`crates/paged-history/src/sqlite.rs`)**:
   - Every heavy aggregate runs inside `Db::interruptible(&cancelled_flag, || ...)`, which registers a `sqlite3_progress_handler` invoked every `16,384` SQLite virtual-machine instructions.
   - When the user drags the timeline brush, changes a filter, or switches tabs, the coordinator flips the `AtomicBool` flag for the superseded query. SQLite aborts the in-flight statement cleanly on the next handler tick, and a RAII `Reset` guard guarantees the handler is unregistered on every return or panic path.

---

## 4. Synchronized Timeline, Topology & Inspector Views

All three primary workbench views derive from a single coordinated investigation state (`section`, active time window `[from, to]`, optional baseline comparison range, typed filter AST, and selected entity scope):

- **Log-Scale Activity Timeline**: Renders protocol-stacked activity buckets from `time_grid` (or covering-index queries when zoomed below `100 ms` or filtered). Dragging a brush updates the shared time range and immediately cancels stale background queries.
- **Interactive Bipartite Topology (`paged_topology.rs`, `topology.rs`)**: Projects traffic in the active time window onto a two-column graph connecting **Applications / Processes** (from macOS PKTAP, Windows `iphlpapi`, Linux `/proc`, or synthetic PCAPNG process blocks) to **Peers / Endpoints**. Selecting a node or edge scopes both the timeline highlight and the packet table.
- **Virtualized Packet List & Byte-Accurate Inspector (`packet_list.rs`, `crates/core/src/l7.rs`)**: Fetches only visible pages (`PAGE_ROWS = 64`) on demand. Selecting a frame decodes L2–L7 layers into a field tree where every field carries `(offset, len)` byte spans relative to the raw frame, highlighting the exact bytes in the hex/ASCII viewer (or in the attached macOS AppKit detail drawer).
- **Connections & Diagnostics**: Aggregates TCP/UDP flows, DNS request/response pairings (`DnsTracker`), ICMP error diagnostics, and checksum anomalies over the exact same active filter and time selection.

---

## 5. Multi-Platform Lifecycle & Reader Leases

- **macOS Menu Bar Split (`crates/desktop/src/resident.rs`)**: The resident Menu Bar process owns the unprivileged recording controller and temporary-file lease, publishing monotonic snapshots (`Publication`) while each desktop workbench window acts as a disposable reader that can close and reopen without interrupting an active capture.
- **Windows Tray Lifecycle (`crates/desktop/src/tray_windows.rs`)**: A platform-agnostic state machine (`TrayLifecycle`) drives native Win32 `NOTIFYICON_VERSION_4` events (`NIN_SELECT`, `NIN_KEYSELECT`, `WM_CONTEXTMENU`), hiding to the notification area while a capture is running and surfacing the window cleanly on quit confirmation.
- **Reader Leases (`crates/paged-history/src/recording.rs`, `windows_leases.rs`)**: Active readers hold OS-appropriate leases on recording directories so background retention pruning never removes segments currently under inspection.
