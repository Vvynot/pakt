# `protocol-analyzer-agent`

Headless remote packet capture and indexed range-query daemon for Linux and Windows over standard OpenSSH — **zero GUI dependency**.

- **Strict dependency boundary**: depends only on `protocol-analyzer-core`, `protocol-analyzer-paged-history`, `serde`, and `serde_json` (plus `libc` on Unix).
- **Minimal-bandwidth remote architecture**: raw packet payloads stay on the capture host in quota-bounded PCAP segments; remote clients query timelines, bipartite topology, diagnostics, and paginated packet rows via typed JSON-RPC and only fetch raw bytes for explicitly inspected frames or exported subsets.

---

## Architecture & Modules

| Module | Responsibility |
| :--- | :--- |
| `wire.rs` | CLI entrypoint (`serve` / `bridge`), length-bounded JSON-RPC v1 framing (`MAX_REQUEST = 8 KiB`, `MAX_RESPONSE = 4 MiB`), local IPC transport (`0700` Unix domain socket `agent.sock` on Unix; authenticated loopback TCP `agent.endpoint` on Windows), and up to `4` concurrent bridge sessions. |
| `service.rs` | Capture session registry (up to `256` sessions), explicit `--capture-interface` allowlist validation, disk quota enforcement (`--quota-bytes`, `--segment-bytes`, `--auto-prune-stopped`, `--keep-stopped-index`), and `128 MiB` minimum free-space guard. |
| `storage.rs` | Single-writer segmented nanosecond Ethernet PCAP store paired with fixed 32-byte binary `index` and metadata entries for O(1) random-access ordinal lookups. |
| `projection.rs` (+ `first_window.rs`, `sealed_projection.rs`, `segment_anchor.rs`) | Rebuildable per-session SQLite fact projection backed by `protocol-analyzer-paged-history`, anchored by physical inode/generation receipts (`RecordAnchor`) so stale projections are never mixed with replaced files. |
| `query.rs` | Dispatches range queries and typed `protocol_analyzer_paged_history::investigation::Request` operations against the session store and SQLite projection. |
| `ingress.rs` (Linux) | Drives Linux `AF_PACKET` capture ingress into the bounded segment store. |

---

## CLI Usage

```bash
# 1. Run the capture daemon on a Linux or Windows host
protocol-analyzer-agent serve \
  --state-dir /home/analyst/.local/state/pakt-agent \
  --capture-interface eth0 \
  --quota-bytes 536870912 \
  --segment-bytes 33554432 \
  --auto-prune-stopped false

# 2. Bridge a single OpenSSH stdio session to the running local daemon
#    (Invoked automatically by Pakt Desktop or custom SSH RPC clients)
protocol-analyzer-agent bridge --state-dir /home/analyst/.local/state/pakt-agent
```

### Security Model

- `--state-dir` must be an **absolute path** owned by the effective user with strict `0700` permissions on Unix.
- Remote SSH clients execute only the fixed `protocol-analyzer-agent bridge --state-dir <path>` command; all filter expressions, time intervals, and interface selections travel inside typed JSON-RPC frames with `#[serde(deny_unknown_fields)]`, never interpolated into shell commands.
- Production Linux deployment templates (`systemd` unit with `CAP_NET_RAW`, `sudoers` rule, and activation helper) live in [`deploy/`](deploy/README.md).

---

## Independent Build & Test

Run from the workspace root:

```bash
# Type-check with warnings denied
RUSTFLAGS="-D warnings" cargo check -p protocol-analyzer-agent --bins --tests --locked

# Run unit and integration tests
cargo test -p protocol-analyzer-agent --locked -- --test-threads=2

# Build standalone release binary
cargo build --release --locked -p protocol-analyzer-agent
```

See [`docs/remote-agent.md`](../../docs/remote-agent.md) for full deployment instructions and [`docs/modular-fork-guide.md`](../../docs/modular-fork-guide.md) for custom client integration recipes.
