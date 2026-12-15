# `protocol-analyzer-paged-history`

Standalone, zero-GUI SQLite covering-index paged-history engine for indexing, filtering, aggregating, and paging **500k–2M+ network frames in bounded RAM**.

- **Strict dependency boundary**: depends only on `protocol-analyzer-core`, `serde`, and `serde_json` (links system `libsqlite3` on macOS/Linux; bundles `libsqlite3-sys` + `windows-sys` on Windows for portable builds). Zero UI/GUI dependencies.
- **Bounded memory by construction**: configures every SQLite connection with `mmap_size=0`, `cache_size=-4096` (4 MiB page cache cap), `temp_store=FILE`, `temp.cache_size=-1024`, and `trusted_schema=OFF`.

---

## Key Capabilities

- **Hot / cold schema (`SCHEMA_VERSION = 5`, `history.rs`)**:
  - Compact hot `frames` table with covering indexes (`frame_time`, `frame_protocol`) and partial indexes (`map_apps`, `map_peers`).
  - Cold tables (`frame_text`, `frame_extra`, `frame_vlan`) isolate strings, raw fallback blobs, process metadata, and stacked VLAN tags out of hot B-trees.
  - `WITHOUT ROWID` pre-aggregated structures: `time_grid` (`GRID_100MS` / `GRID_1S` histogram rollups), `endpoint_postings` (compact sorted endpoint posting lists), `map_totals`, and `map_nodes`.
- **Bounded batched ingestion (`INGEST_BATCH = 16,384`)**:
  - Streams PCAP/PCAPNG files (`import.rs`) or live capture batches (`active.rs`) with capped endpoint cache (`220,000` unique addresses) and incremental `time_grid` flushes (`32,768` cells).
  - Supports `Db::discard_on_close()` (`SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`) to abort cancelled imports cleanly without wasted WAL checkpoints.
- **Cooperative query cancellation (`sqlite.rs`)**:
  - `Db::interruptible(&cancelled, || ...)` installs a `sqlite3_progress_handler` checked every `16,384` SQLite VM instructions with a RAII reset guard, allowing responsive UI brush/filter cancellation on multi-million-frame databases.
- **Rich typed analytical queries (`investigation.rs`, `workbench.rs`)**:
  - Timeline histograms (`Operation::Buckets`), cursor-paged packet windows (`PAGE_ROWS = 64`, `Operation::Rows` / `Adjacent`), flow reconstruction (`FLOW_ROWS = 128`), bipartite topology aggregation (`topology.rs`, `topology_rollup.rs`), baseline comparison (`comparison.rs`), review queues (`review.rs`), lane catalogs (`lanes.rs`), diagnostics (`PagedDiagnostics`), and streaming selection exports (`selection.rs`).
- **Cross-platform cache & reader leasing (`cache.rs`, `recording.rs`, `windows_leases.rs`)**:
  - Manages persistent bounded import caches (`CachePolicy`, `inspect_cache`, `clear_cache_except`) and active reader leases so background retention pruning never deletes segments currently under inspection.

---

## Module Overview

| Module | Role |
| :--- | :--- |
| `sqlite` | Minimal direct `extern "C"` SQLite wrapper, memory-bounded pragmas, and `Db::interruptible` cancellation. |
| `history` | Schema v5 DDL, batched `Writer`, `History`, `Snapshot`, `QueryExpr` AST compilation, and covering-index queries. |
| `import` | Streaming offline PCAP/PCAPNG indexer (`capture_offsets`) with progress reporting and cancellation. |
| `active` | Live append-only recording ingestion (`CommittedPrefix`) synchronized with concurrent readers. |
| `workbench` | High-level `LocalHistory` façade (`open`, `open_or_import_cached`, `external`) used by desktop and agent workers. |
| `investigation` | Serializable `Request` / `Window` / `Operation` / `Response` query contract shared across local and remote sessions. |
| `topology`, `comparison`, `review`, `lanes`, `selection` | Specialized projections for bipartite topology graphs, interval comparisons, review queues, lane metrics, and export paging. |
| `cache`, `recording`, `windows_leases`, `fingerprint` | Bounded cache policy, SHA-256 content fingerprinting, and OS-aware reader lease locks. |

---

## Embedding in Another Rust Project

```toml
[dependencies]
protocol-analyzer-paged-history = { path = "crates/paged-history" }
```

```rust
use protocol_analyzer_paged_history::{
    cache::CachePolicy,
    workbench::{LocalHistory, Predicate, Query},
};
use std::path::Path;

let opened = LocalHistory::open_or_import_cached(
    Path::new("fixtures/coursework_attribution.pcapng"),
    None, // None => private scratch dir cleaned up on Drop
    CachePolicy::default(),
)?;
let catalog = opened.history.catalog()?;
let section = &catalog.sections[0];
let page = opened.history.packets(
    Query {
        section: section.section,
        from: i128::from(section.first_ns),
        to: i128::from(section.last_ns) + 1,
        filter: Predicate::Protocol(None),
    },
    None,
)?;
println!("Total frames: {}, first page rows: {}", catalog.frames, page.rows.len());
```

---

## Independent Build, Test & Benchmark

Run from the workspace root (on Linux, ensure `libsqlite3-dev` is installed):

```bash
# Type-check with warnings denied
RUSTFLAGS="-D warnings" cargo check -p protocol-analyzer-paged-history --bins --tests --locked

# Run the paged-history test suite
cargo test -p protocol-analyzer-paged-history --locked -- --test-threads=2

# Build the bundled benchmark binary (`paged-history-bench`)
cargo build --release --locked -p protocol-analyzer-paged-history --bin paged-history-bench
```

See [`docs/modular-fork-guide.md`](../../docs/modular-fork-guide.md) and [`docs/architecture.md`](../../docs/architecture.md) for schema internals and fork recipes.
