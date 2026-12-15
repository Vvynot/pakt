# Pakt Documentation

Welcome to the **Pakt** documentation hub. The top-level [`README.md`](../README.md) stays intentionally concise; detailed specifications, operational runbooks, and contributor guides live here.

## User & Operations Guides

| Guide | What it covers |
| :--- | :--- |
| [**Platforms, Comparison & Protocols**](platforms-and-comparison.md) | Full macOS / Windows / Linux capabilities matrix, honest comparison with Wireshark / Sniffnet / Termshark, and complete L2–L7 protocol coverage. |
| [**CLI, Workflows & Building from Source**](cli-and-workflows.md) | End-to-end `pakt-cli` subcommand cookbook (`inspect`, `analyze`, `attribution`, `query`, `export-range`, `capture`), triage recipes, and local source builds. |
| [**Capture Permissions**](capture-permissions.md) | Zero-driver capture setup across macOS (PKTAP / `authopen` BPF), Windows (`PktMon` / `SIO_RCVALL` / UAC & UIPI), and Linux (`AF_PACKET TPACKET_V3` / `CAP_NET_RAW`). |
| [**Remote SSH Agent**](remote-agent.md) | Deploying headless `protocol-analyzer-agent` on Linux or Windows servers with `0700` state directories, interface allowlists, segmented disk quotas, and `systemd` hardening. |

## Architecture & Contributor Guides

| Guide | What it covers |
| :--- | :--- |
| [**Architecture Internals**](architecture.md) | SQLite paged-history schema, `WITHOUT ROWID` time-grid rollups, cooperative `sqlite3_progress_handler` cancellation, and SWR desktop viewport scheduling. |
| [**Modular Fork & Embedding Guide**](modular-fork-guide.md) | Strict 5-crate one-way Cargo DAG with five copy-pasteable recipes for embedding the 2-dependency offline core, SQLite engine, or custom frontends. |
| [**Roadmap & Good First Issues**](roadmap.md) | Planned protocol decoders, package-manager channels, UI polish, and self-contained areas ready for community PRs. |

## Governance & Policies

- [Contributing Guide](../CONTRIBUTING.md) · [Code of Conduct](../CODE_OF_CONDUCT.md) · [Security Policy](../SECURITY.md) · [Changelog](../CHANGELOG.md) · [Citation (`CITATION.cff`)](../CITATION.cff)

## Crate-Level READMEs

- [`crates/core/README.md`](../crates/core/README.md) — Offline L2–L7 decoder kernel & native OS capture backends
- [`crates/paged-history/README.md`](../crates/paged-history/README.md) — Bounded-RAM SQLite covering-index storage & query engine
- [`crates/agent/README.md`](../crates/agent/README.md) — Headless capture daemon & OpenSSH stdio JSON-RPC bridge
- [`crates/cli/README.md`](../crates/cli/README.md) — O(1)-RAM scriptable CLI
- [`crates/desktop/README.md`](../crates/desktop/README.md) — Native desktop workbench & platform tray/menu-bar shells
