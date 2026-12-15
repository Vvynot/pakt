# Platforms, Comparison & Protocol Coverage

Detailed platform support matrix, tool positioning, and decoded protocol reference for **Pakt**.

---

## Platform Capabilities Matrix

| Capability | macOS (Apple Silicon & Intel) | Windows (x64) | Linux (x64) |
| :--- | :--- | :--- | :--- |
| **Offline `.pcap` / `.pcapng`** | Full support (unprivileged) | Full support (unprivileged) | Full support (unprivileged) |
| **Live Capture Backend** | PKTAP (`/usr/sbin/tcpdump` supervisor) & read-only BPF (`/usr/libexec/authopen` + `libpcap`) | Independent per-session Packet Monitor (`PktMon`, L2 Ethernet) & Win32 `SOCK_RAW` / `SIO_RCVALL` (`LINKTYPE_RAW`) | `AF_PACKET` (`SOCK_RAW`) with receive-only `TPACKET_V3` ring buffer (`recvmsg` fallback) |
| **Process Attribution** | Native PKTAP direct & effective process metadata | Async `iphlpapi` (`GetExtendedTcpTable` / `GetExtendedUdpTable`) resolver | Low-priority `/proc/net/{tcp,tcp6,udp,udp6}` & `/proc/<pid>/fd` resolver |
| **Native OS Tray / Menu Bar** | AppKit Menu Bar monitor (`NSStatusItem` / `NSPopover`) + attached native `NSWindow` detail drawer | Win32 `NOTIFYICON_VERSION_4` system tray + native PerMonitorV2 Fluent Quick Monitor flyout (28-sample sparkline, Win11 DWM rounded shadow, UIPI-safe) | Native desktop workbench + `.desktop` launcher + headless `agent` & `cli` |
| **Privilege Model** | GUI stays unprivileged; live capture prompts via `osascript` or `authopen` | Release `Pakt.exe` embeds `requireAdministrator` + UIPI drag/tray whitelist; `pakt-cli.exe` stays unprivileged | Scoped `CAP_NET_RAW` only (no `CAP_NET_ADMIN`, never forces promiscuous mode) |
| **SQLite Runtime** | System `libsqlite3` | Statically bundled (`libsqlite3-sys`, zero external DLLs) | System `libsqlite3` |
| **Third-Party Kernel Drivers** | **None** | **None** (zero Npcap / WinPcap) | **None** |
| **Desktop UI Languages** | English (default) · 简体中文 | English (default) · 简体中文 | English (default) · 简体中文 |

---

## How Pakt Compares

Every network tool optimizes for a different stage of analysis. Pakt focuses on the **high-frame-rate triage loop**—opening massive captures in bounded RAM, brushing a log-scale timeline spike to correlate local processes with remote peers, exporting the exact lossless `.pcapng` slice, and capturing without third-party drivers. It complements deep forensic dissectors like Wireshark rather than replacing their 2,000+ obscure protocol plugins.

| Capability | **Pakt** | **Wireshark** | **Sniffnet** | **Termshark / Bandwhich** |
| :--- | :--- | :--- | :--- | :--- |
| **Primary Strength** | 120 fps visual correlation (timeline ↔ topology ↔ bytes) | Deepest forensic dissection (2,000+ protocols) | Approachable live traffic overview | Lightweight terminal inspection & TUI bandwidth |
| **Multi-Million-Frame Memory** | Bounded RAM via SQLite covering-index paging (`4 MiB` cache cap) | In-memory frame & reassembly state | Rolling live session stats | Bounded / TUI-streamed (`tshark` or `/proc`) |
| **Third-Party Kernel Drivers** | **None** (PKTAP/BPF, `PktMon`, `AF_PACKET`) | Requires Npcap on Windows | Requires Npcap on Windows | Depends on `tshark` / Npcap or OS sockets |
| **Interactive App ↔ Peer Topology** | Synchronized bipartite graph + brushed timeline + multi-track rails | Static endpoint/conversation tables | Live host & country overview | Per-process TUI table (`bandwhich`) |
| **Native Quick Monitor Widget** | macOS AppKit Menu Bar popover + Windows Fluent tray flyout | None | Desktop window | Terminal only |
| **Remote Capture Transport** | Built-in OpenSSH stdio JSON-RPC + quota segments | `sshdump` / `rpcapd` | Local interfaces | SSH + remote `tshark` / `tcpdump` |
| **Embeddable / Forkable Engine** | 5-crate one-way Rust DAG (`default-features = false` core) | Monolithic C/Qt codebase (`libwireshark`) | Single-binary Rust app | Single-purpose CLI/TUI tools |

---

## Supported Protocols (`protocol-analyzer-core`)

All decoders operate strictly on checked slices with saturating arithmetic—truncated or crafted wire bytes never panic. Every parsed field records frame-absolute `(offset, len)` byte spans for exact Hex/ASCII highlighting.

- **Link & Framing (L2):** Ethernet II, 802.1Q & 802.1ad (QinQ stacked VLANs), BSD/Linux Loopback, macOS PKTAP (direct + effective PID/process metadata), Raw IP (`LINKTYPE_RAW = 101`), ARP
- **Network (L3):** IPv4 (options, fragmentation flags, header checksum verification), IPv6 (extension header traversal), ICMPv4, ICMPv6
- **Transport (L4):** TCP (flags, options, RFC 1071 checksum verification, bidirectional flow & handshake/reset tracking), UDP (checksum verification, flow aggregation)
- **Application (L7):** DNS (UDP & TCP coalesced messages, compression-loop guard, request/response RTT pairing), mDNS, TLS (handshake inspection & SNI extraction), HTTP/1.x (request/response pairing), QUIC (header & version inspection), DHCP, DHCPv6, NTP
- **Capture Containers:** Classic PCAP (microsecond & nanosecond, big & little endian), PCAPNG (multi-section, mixed endianness, interface descriptions, Apple PKTAP process blocks, enhanced packet block direction & drop counters)
