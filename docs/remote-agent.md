# Remote Headless Agent Guide

`protocol-analyzer-agent` enables on-demand remote packet capture and paged investigation from the Pakt desktop workbench over standard **OpenSSH**—without exposing a network-listening port, running an unencrypted daemon, or transferring full multi-gigabyte capture files just to browse a timeline.

---

## Architecture & Security Model

```mermaid
flowchart LR
    DESKTOP["Pakt Desktop\n(macOS / Windows / Linux)"]
    SSH["System OpenSSH Client\n(ssh capture-node ...)"]
    BRIDGE["protocol-analyzer-agent bridge\n(stdin/stdout JSON-RPC)"]
    SOCK["Private Local Endpoint\n(0600 agent.sock / loopback auth)"]
    SERVE["protocol-analyzer-agent serve\n(AF_PACKET / PktMon + SQLite Index)"]

    DESKTOP --> SSH
    SSH --> BRIDGE
    BRIDGE --> SOCK
    SOCK --> SERVE
```

- **Fixed remote command**: The desktop workbench invokes only `protocol-analyzer-agent bridge --state-dir <absolute-path>` over the local system `ssh` binary. User inputs (interface names, time ranges, filters) travel inside size-bounded JSON-RPC messages (`MAX_REQUEST = 8 KiB`, `MAX_RESPONSE = 4 MiB`), never concatenated into remote shell strings.
- **Private local state**: On Unix, `--state-dir` must be an absolute path owned by the running user with mode `0700`; the daemon creates a `0600` Unix domain socket (`agent.sock`) inside it. On Windows, the agent binds a local loopback endpoint authenticated via a private `agent.endpoint` credential file.
- **Explicit interface allowlist**: Pass one or more `--capture-interface <name>` flags (up to 16) when starting `serve` to restrict which interfaces remote clients may capture on.
- **Bounded disk usage**: Defaults cap recording storage at **512 MiB** (`--quota-bytes`), rotate raw segments at **32 MiB** (`--segment-bytes`), and reserve at least **128 MiB** of free filesystem headroom.

---

## 1. Install the Agent on the Remote Node (`capture-node`)

Download the matching release archive from [GitHub Releases](https://github.com/Vvynot/pakt/releases) or build from source on the remote host:

```bash
cargo build --release --locked -p protocol-analyzer-agent
```

Place the binary in a root-owned, non-user-writable directory (for example `/usr/local/libexec/pakt/protocol-analyzer-agent` on Linux):

```bash
sudo install -d -m 0755 /usr/local/libexec/pakt
sudo install -m 0755 target/release/protocol-analyzer-agent /usr/local/libexec/pakt/protocol-analyzer-agent
```

Create a private `0700` state directory owned by the dedicated analyst account (`analyst` in the examples below):

```bash
install -d -m 0700 /home/analyst/.local/state/pakt-agent
```

---

## 2. Running the Agent

### CLI Reference

```text
protocol-analyzer-agent serve \
  --state-dir <absolute directory> \
  [--quota-bytes <bytes>] \
  [--segment-bytes <bytes>] \
  [--auto-prune-stopped true|false] \
  [--keep-stopped-index true|false] \   # Unix only
  [--capture-interface <name>]...       # repeatable, up to 16 interfaces

protocol-analyzer-agent bridge --state-dir <absolute directory>
```

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `--state-dir` | *(required)* | Must be an absolute path. On Unix, must be owned by the running UID with mode `0700`. |
| `--quota-bytes` | `536870912` (512 MiB) | Maximum aggregate storage budget for captured segments and session metadata. |
| `--segment-bytes` | `33554432` (32 MiB) | Target size per rotated capture segment (minimum `65,600` bytes). |
| `--auto-prune-stopped` | `false` | When `true`, automatically prunes older stopped sessions when approaching `--quota-bytes`. |
| `--keep-stopped-index` | `true` *(Unix)* | Retains SQLite indexes for stopped sessions so remote browsing remains instant. |
| `--capture-interface` | *(all supported)* | Explicit allowlist of permitted capture interface names. Always set this in production. |

### Interactive Test Run (Linux)

```bash
/usr/local/libexec/pakt/protocol-analyzer-agent serve \
  --state-dir /home/analyst/.local/state/pakt-agent \
  --quota-bytes 536870912 \
  --segment-bytes 33554432 \
  --capture-interface eth0
```

### Hardened `systemd` Service (Recommended on Linux)

Grant only `CAP_NET_RAW` via `systemd` ambient capabilities—no `CAP_NET_ADMIN`, no `root`, and filesystem writes confined strictly to `--state-dir`:

```ini
# /etc/systemd/system/pakt-agent.service
[Unit]
Description=Pakt Remote Capture Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=analyst
Group=analyst
ExecStart=/usr/local/libexec/pakt/protocol-analyzer-agent serve \
  --state-dir /home/analyst/.local/state/pakt-agent \
  --quota-bytes 536870912 \
  --segment-bytes 33554432 \
  --capture-interface eth0

# Least-privilege capability boundary: CAP_NET_RAW only
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes

# Filesystem & kernel hardening
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/home/analyst/.local/state/pakt-agent
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
UMask=0077

# Graceful stop so active segments seal cleanly
TimeoutStopSec=15s

[Install]
WantedBy=multi-user.target
```

Validate and start the unit:

```bash
sudo systemd-analyze verify /etc/systemd/system/pakt-agent.service
sudo systemctl daemon-reload
sudo systemctl start pakt-agent.service
```

You can verify that only `CAP_NET_RAW` is active on the running daemon:

```bash
grep -E 'Cap(Eff|Bnd|Amb)' /proc/$(pgrep -f protocol-analyzer-agent)/status
```

### Running on a Remote Windows Host

1. Ensure the built-in Windows **OpenSSH Server** (`sshd`) is configured with key-based authentication for the analyst account.
2. Start `protocol-analyzer-agent.exe serve` from an elevated (Administrator) session or scheduled task so `PktMon` / `SIO_RCVALL` capture is permitted:

```powershell
C:\Tools\pakt\protocol-analyzer-agent.exe serve `
  --state-dir C:\Users\analyst\AppData\Local\pakt-agent `
  --quota-bytes 536870912 `
  --segment-bytes 33554432
```

3. Use the same `--state-dir` path when configuring the host profile in the desktop workbench and select **Windows** as the remote target OS.

---

## 3. Connect from the Pakt Desktop Workbench

1. Configure your SSH host alias in `~/.ssh/config` (and verify non-interactive key login works cleanly):

   ```sshconfig
   Host capture-node
     HostName capture-node.example.net
     User analyst
     IdentitiesOnly yes
     IdentityFile ~/.ssh/id_ed25519
   ```

   Test the bridge handshake manually first:

   ```bash
   ssh capture-node /usr/local/libexec/pakt/protocol-analyzer-agent bridge --state-dir /home/analyst/.local/state/pakt-agent
   ```

   *(Press `Ctrl+D` to close stdin cleanly once connected without errors.)*

2. Open **Pakt Desktop** → **Settings → Remote** (or **Remote → Configure Remote Host**).
3. Add a remote profile:
   - **Host**: `capture-node`
   - **Agent binary**: `/usr/local/libexec/pakt/protocol-analyzer-agent`
   - **State directory**: `/home/analyst/.local/state/pakt-agent`
4. Connect, choose an allowlisted interface, and click **Start Capture**. Switching to a local view does not stop the remote recording; when finished, stop the session or download a selected time range as `.pcapng` for offline archival.

---

## Operational Notes

- **Trust boundary**: Access control follows the SSH user account (`analyst`) that owns the `0700` state directory and `0600` socket. Do not share that Unix account with untrusted users.
- **Self-observation**: Live `AF_PACKET` / `PktMon` capture observes traffic traversing the selected host interface, including encrypted SSH packets between your workstation and `capture-node`. Only capture on networks and hosts you are explicitly authorized to monitor.
- **Clean shutdown**: Stop active recordings before terminating `protocol-analyzer-agent serve` so open segments seal cleanly and full provenance metadata is committed.
