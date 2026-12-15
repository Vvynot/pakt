# Security Policy

## Supported Versions

Security fixes are maintained on the latest release branch and the `main` branch:

| Version | Supported |
| :--- | :--- |
| `0.21.x` (latest) | Yes |
| `< 0.21.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, report vulnerabilities privately through **[GitHub Security Advisories](https://github.com/Vvynot/pakt/security/advisories/new)** on this repository.

Please include as much of the following as possible:

- Affected crate(s), platform(s), and Pakt version or commit hash.
- Clear reproduction steps or a minimal proof-of-concept input (e.g., a crafted `.pcap`/`.pcapng` file or RPC payload).
- Impact assessment (crash/DoS, memory corruption, privilege escalation, command injection, or unintended disclosure).

We aim to acknowledge reports within **72 hours** and coordinate remediation and disclosure timelines with you.

## Security Model & Privilege Boundaries

Packet capture and protocol parsing sit at a sensitive trust boundary. Pakt is designed around strict least-privilege separation:

### 1. Offline Analysis & Untrusted Capture Inputs

- Offline `.pcap` / `.pcapng` analysis in `pakt-cli` (`protocol-analyzer-cli`) and in the macOS/Linux desktop workbench runs completely **unprivileged**. On Windows, release builds of `Pakt.exe` request UAC elevation on launch so local live capture works out of the box—use the unprivileged `tools\pakt-cli.exe` binary (or a build with `PAKT_WIN_EXECUTION_LEVEL=asInvoker`) when triaging untrusted captures offline.
- All L2–L7 decoders in `protocol-analyzer-core` parse untrusted bytes using bounds-checked slices without `unsafe` pointer arithmetic.
- SQLite access in `protocol-analyzer-paged-history` uses prepared statements with bound parameters and enforces `MAX_FRAME = 16 MiB` frame size limits.

### 2. Local Live Capture Privilege Boundaries

Pakt installs **zero third-party kernel drivers** on any platform.

| Platform | Live Capture Mechanism | Privilege Boundary |
| :--- | :--- | :--- |
| **macOS (BPF)** | `/usr/libexec/authopen` opens a verified read-only `/dev/bpf*` character device owned by `root` and passes the descriptor back to the unprivileged GUI process over a Unix domain socket (`macos_authopen.rs`). | No general command-execution surface; device directory ownership/mode and char-device minor numbers are validated prior to authorization. |
| **macOS (PKTAP)** | Fixed-code watchdog supervisor invoking `/usr/sbin/tcpdump` with administrator authorization via AppleScript (`platform_pktap.rs`), streaming frames back to the unprivileged GUI over a private socket. | User-supplied interface and filter arguments are passed as separate `argv` entries with no shell interpolation; the GUI process itself remains unprivileged and the watchdog guarantees `SIGTERM`/`SIGKILL` teardown on close. |
| **Windows (`PktMon` & `SIO_RCVALL`)** | Release desktop builds (`Pakt.exe`) embed a `requireAdministrator` execution manifest (`ProtocolAnalyzer.manifest`) so UAC elevates the workbench on launch and local live capture (`PktMon` or Win32 `SOCK_RAW`/`SIO_RCVALL`) works out of the box; debug/test builds embed `ProtocolAnalyzer.dev.manifest` (`asInvoker`) and `tools\pakt-cli.exe` stays unprivileged for offline CLI workflows. | Independent `PktMon` sessions never invoke global `pktmon start/stop` or mutate machine-wide capture filters; no Npcap/WinPcap driver is installed. |
| **Linux (`AF_PACKET`)** | Receive-only `AF_PACKET` (`SOCK_RAW` + `TPACKET_V3`) bound to a single interface without enabling promiscuous mode or modifying interface configuration. | Requires only `CAP_NET_RAW` (never `CAP_NET_ADMIN`). Process attribution reads `/proc/net/*` and `/proc/<pid>/fd/*` on a low-priority background thread. |

### 3. Remote SSH Agent Transport (`protocol-analyzer-agent`)

- The desktop client connects via the system `ssh` binary and invokes only a fixed bridge command: `protocol-analyzer-agent bridge --state-dir <path>`.
- All control commands and query parameters travel inside size-bounded JSON-RPC messages (`MAX_REQUEST = 8 KiB`, `MAX_RESPONSE = 4 MiB`), never concatenated into remote shell strings.
- On Unix, the agent enforces that `--state-dir` is a private directory owned by the running UID with mode `0700` (and binds a `0600` Unix socket `agent.sock`).
- Operators should always pass explicit `--capture-interface <name>` allowlists when serving an agent and keep host accounts dedicated to authorized analysts.
- Note that capturing on a live interface may observe traffic carried over the host, including encrypted SSH transport frames; only capture on networks you are explicitly authorized to monitor.

### 4. Release Artifact Integrity

Official releases publish a `SHA256SUMS.txt` digest manifest alongside platform archives. Always verify archive checksums before running downloaded binaries, and never disable OS security protections (Gatekeeper, SmartScreen, Defender, SELinux/AppArmor) to run unverified builds.
