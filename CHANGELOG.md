# Changelog

All notable changes to **Pakt** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.21.13] - 2026-12-15

Initial public open-source release of **Pakt** under dual `MIT OR Apache-2.0` licensing.

### Added

- **Synchronized Desktop Workbench (`protocol-analyzer-desktop`)**
  - Log-scale activity timeline with interactive range brushing, section/clock-domain awareness, comparison baseline mode, and live-tail tracking.
  - Interactive bipartite topology graph linking local processes/applications with remote peers and hosts, synchronized bidirectionally with timeline selection and packet filters.
  - Virtualized packet table, connection & diagnostics view, decoded protocol tree, and synchronized frame-absolute hex/ASCII byte highlighter.
  - Stale-while-revalidate (SWR) asynchronous viewport loading with delayed updating indicators and adaptive duty-cycle refresh pacing.
  - Native macOS AppKit Menu Bar rate monitor (`NSStatusItem` / `NSPopover`) and attached AppKit detail drawer (`NSWindow`).
  - Native Win32 `NOTIFYICON_VERSION_4` system tray lifecycle, embedded `PerMonitorV2` high-DPI and `asInvoker` execution manifest, and portable ZIP packaging with statically bundled SQLite (`libsqlite3-sys`).
- **SQLite Paged-History Engine (`protocol-analyzer-paged-history`)**
  - Bounded-RAM ingestion and query engine scaling to 500k–2M+ frames via batched writes (`INGEST_BATCH = 16,384`), covering indexes (`frame_time`, `frame_protocol`), cold text/payload separation (`frame_text`, `frame_extra`), `WITHOUT ROWID` `time_grid` rollups (`100 ms` / `1 s`), and compact `endpoint_postings`.
  - Cooperative query cancellation through `sqlite3_progress_handler` so rapid timeline drags never stall the workbench.
  - Reader leases and atomic no-clobber PCAP/PCAPNG subset export.
- **Zero-Driver 3-OS Native Capture & Decoders (`protocol-analyzer-core`)**
  - **macOS**: One-shot PKTAP capture with direct & effective process attribution via an isolated `/usr/sbin/tcpdump` watchdog supervisor, plus read-only BPF capture via `/usr/libexec/authopen` and system `libpcap`.
  - **Windows**: Independent Packet Monitor (`PktMon`) L2 Ethernet sessions and Win32 `SOCK_RAW` / `SIO_RCVALL` L3 IPv4 capture (`LINKTYPE_RAW = 101`) with asynchronous `iphlpapi` (`GetExtendedTcpTable` / `GetExtendedUdpTable`) process attribution — zero Npcap/WinPcap drivers required.
  - **Linux**: Bounded `AF_PACKET` (`SOCK_RAW`) capture using a receive-only `TPACKET_V3` ring buffer (with `recvmsg` fallback), `SO_TIMESTAMPNS`, `PACKET_AUXDATA` VLAN tag reinsertion, `PACKET_STATISTICS`, and low-priority background `/proc` socket-to-PID attribution.
  - Panic-proof L2–L7 decoders covering Ethernet II, stacked 802.1Q/802.1ad VLANs, Loopback, PKTAP, ARP, IPv4, IPv6, ICMPv4, ICMPv6, TCP, UDP, DNS, mDNS, TLS, HTTP/1.x, QUIC, DHCP, DHCPv6, and NTP, with frame checksum verification and byte-accurate spans.
- **Scriptable CLI (`protocol-analyzer-cli`)**
  - Subcommands for `inspect`, `analyze`, `attribution`, `query`, `export-range`, `export-original`, `interfaces`, and bounded `capture` with provenance sidecar metadata.
- **Headless Remote Agent (`protocol-analyzer-agent`)**
  - Bounded capture service (`serve`) and stdio `bridge` over standard OpenSSH with private `0700` state directories, explicit interface allowlists, disk quotas, and segmented storage.
- **Cross-Platform CI, Release & Website Automation**
  - 3-OS GitHub Actions CI matrix (`macos-latest`, `ubuntu-latest`, `windows-latest`) enforcing `-D warnings`, packaging verification, and automated GitHub Releases with `SHA256SUMS.txt`.

[Unreleased]: https://github.com/Vvynot/pakt/compare/v0.21.13...HEAD
[0.21.13]: https://github.com/Vvynot/pakt/releases/tag/v0.21.13
