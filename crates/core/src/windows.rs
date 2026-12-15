//! Windows driverless packet capture (zero Npcap required).
//!
//! Two genuine built-in Windows backends are provided:
//! 1. `WindowsRawCapture`: Win32 `SOCK_RAW` + `SIO_RCVALL` real-time Layer-3 IPv4
//!    capture (`LINKTYPE_RAW = 101`, never fabricates fake Ethernet headers).
//! 2. An independent Packet Monitor session for live Ethernet on supported
//!    systems. No global pktmon start/stop or shared filter mutations.
//! Both feed the same bounded queue and capture lifecycle.

#[cfg(any(test,target_os="windows"))]
mod stream;

use crate::linux::FrameFlowTuple;
use crate::pktap::{ProcessAttribution, ProcessIdentity};
use crate::PacketDirection;
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    PermissionDenied,
    Cancelled,
    InvalidInput,
    Unavailable,
    Stream,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureError {
    pub kind: ErrorKind,
    pub message: String,
}

impl CaptureError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CaptureError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum State {
    Starting,
    Running,
    Stopping,
    Finished(Outcome),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    UserStopped,
    Completed,
    Failed(CaptureError),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stats {
    pub decoded: u64,
    pub queue_dropped: u64,
    /// Raw sockets and pktmon do not expose an exact kernel drop counter.
    pub kernel_dropped: Option<u64>,
    /// Additional misses reported by the Windows stream (not a complete loss counter).
    pub stream_missed: u64,
    /// Incompatible or malformed capture descriptors, not captured Ethernet frames.
    pub rejected:u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowsBackendKind {
    RawSocket,
    Pktmon,
}

pub const RAW_SOCKET_BACKEND: &str = "Windows Raw Socket (SIO_RCVALL, 免 Npcap 驱动)";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsInterface {
    pub id: String,
    pub backend: WindowsBackendKind,
    pub name: String,
    pub mac: Option<String>,
}

impl WindowsInterface {
    /// Human-readable selector label whose prefix before `" ("` is always the exact `id`.
    pub fn display_entry(&self) -> String {
        if self.name.trim().is_empty() {
            self.id.clone()
        } else {
            format!("{} ({})", self.id, self.name.trim())
        }
    }
}

/// Extract the TCP (6) or UDP (17) 5-tuple from a raw Layer-3 IPv4 or IPv6
/// packet (`LINKTYPE_RAW = 101`, no Ethernet header) without heap allocations.
pub fn extract_raw_ip_flow_tuple(frame: &[u8]) -> Option<FrameFlowTuple> {
    match frame.first()? >> 4 {
        4 => extract_raw_ipv4_tuple(frame),
        6 => extract_raw_ipv6_tuple(frame),
        _ => None,
    }
}

fn extract_raw_ipv4_tuple(ip: &[u8]) -> Option<FrameFlowTuple> {
    if ip.len() < 20 || (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ihl < 20 || ihl > ip.len() {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    // Outbound Windows TSO packets can report total_len == 0; treat 0 as unbounded
    // up to the received buffer length, while rejecting impossible nonzero < IHL.
    let ip_end = if total_len == 0 {
        ip.len()
    } else if total_len < ihl {
        return None;
    } else {
        total_len.min(ip.len())
    };
    let frag_offset = u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff;
    if frag_offset != 0 {
        return None;
    }
    let proto = ip[9];
    if proto != 6 && proto != 17 {
        return None;
    }
    let l4_end = ihl.checked_add(4)?;
    if l4_end > ip_end {
        return None;
    }
    let src_ip = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]));
    let src_port = u16::from_be_bytes([ip[ihl], ip[ihl + 1]]);
    let dst_port = u16::from_be_bytes([ip[ihl + 2], ip[ihl + 3]]);
    Some(FrameFlowTuple {
        proto,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
    })
}

fn extract_raw_ipv6_tuple(ip: &[u8]) -> Option<FrameFlowTuple> {
    if ip.len() < 40 || (ip[0] >> 4) != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
    let ip_end = if payload_len > 0 {
        40usize.saturating_add(payload_len).min(ip.len())
    } else {
        ip.len()
    };
    let ip_bounded = &ip[..ip_end];

    let mut next_header = ip_bounded[6];
    let mut pos = 40usize;
    for _ in 0..8 {
        let ext_len = match next_header {
            0 | 43 | 60 => {
                if pos + 2 > ip_bounded.len() {
                    return None;
                }
                (usize::from(ip_bounded[pos + 1]) + 1) * 8
            }
            44 => {
                if pos + 8 > ip_bounded.len() {
                    return None;
                }
                let frag_offset =
                    u16::from_be_bytes([ip_bounded[pos + 2], ip_bounded[pos + 3]]) >> 3;
                if frag_offset != 0 {
                    return None;
                }
                8
            }
            51 => {
                if pos + 2 > ip_bounded.len() {
                    return None;
                }
                let ah_len = (usize::from(ip_bounded[pos + 1]) + 2) * 4;
                if ah_len < 16 || ah_len % 8 != 0 {
                    return None;
                }
                ah_len
            }
            _ => break,
        };
        let next_pos = pos.checked_add(ext_len)?;
        if next_pos > ip_bounded.len() {
            return None;
        }
        next_header = ip_bounded[pos];
        pos = next_pos;
    }

    if next_header != 6 && next_header != 17 {
        return None;
    }
    let l4 = ip_bounded.get(pos..pos.checked_add(4)?)?;
    let src_bytes: [u8; 16] = ip[8..24].try_into().ok()?;
    let dst_bytes: [u8; 16] = ip[24..40].try_into().ok()?;
    let src_port = u16::from_be_bytes([l4[0], l4[1]]);
    let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
    Some(FrameFlowTuple {
        proto: next_header,
        src_ip: IpAddr::V6(Ipv6Addr::from(src_bytes)),
        src_port,
        dst_ip: IpAddr::V6(Ipv6Addr::from(dst_bytes)),
        dst_port,
    })
}

#[cfg(any(target_os = "windows", test))]
fn extract_raw_ip_addrs(frame: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match frame.first()? >> 4 {
        4 => {
            if frame.len() < 20 {
                return None;
            }
            let ihl = usize::from(frame[0] & 0x0f) * 4;
            if ihl < 20 || ihl > frame.len() {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(frame[12], frame[13], frame[14], frame[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(frame[16], frame[17], frame[18], frame[19]));
            Some((src, dst))
        }
        6 => {
            if frame.len() < 40 {
                return None;
            }
            let src: [u8; 16] = frame[8..24].try_into().ok()?;
            let dst: [u8; 16] = frame[24..40].try_into().ok()?;
            Some((
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
            ))
        }
        _ => None,
    }
}

#[cfg(any(target_os = "windows", test))]
fn extract_ethernet_ip_addrs(frame: &[u8]) -> Option<(IpAddr, IpAddr)> {
    if frame.len() < 14 {
        return None;
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut offset = 14usize;
    let mut vlan_tags = 0usize;
    while matches!(ethertype, 0x8100 | 0x88A8 | 0x9100) {
        if vlan_tags >= 4 || offset + 4 > frame.len() {
            return None;
        }
        ethertype = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
        offset += 4;
        vlan_tags += 1;
    }
    match ethertype {
        0x0800 | 0x86DD => extract_raw_ip_addrs(frame.get(offset..)?),
        _ => None,
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Infer packet direction from known local interface IP addresses.
///
/// - `src_ip` local and `dst_ip` remote -> `Some(Outbound)`
/// - `dst_ip` local and `src_ip` remote -> `Some(Inbound)`
/// - loopback, both local, or neither local -> `None`
pub fn infer_ip_direction(
    local_ips: &[IpAddr],
    src_ip: IpAddr,
    dst_ip: IpAddr,
) -> Option<PacketDirection> {
    let src = canonical_ip(src_ip);
    let dst = canonical_ip(dst_ip);
    if src.is_loopback() || dst.is_loopback() {
        return None;
    }
    let src_local = local_ips.iter().any(|&local| canonical_ip(local) == src);
    let dst_local = local_ips.iter().any(|&local| canonical_ip(local) == dst);
    match (src_local, dst_local) {
        (true, false) => Some(PacketDirection::Outbound),
        (false, true) => Some(PacketDirection::Inbound),
        _ => None,
    }
}

/// Extract a clean display process name from a Windows NT/DOS executable path.
///
/// Strips directory prefixes (`\` or `/`) and removes a trailing `.exe` suffix
/// case-insensitively (falling back to the full basename if the stem is empty).
pub fn normalize_process_image_name(path: &str) -> Option<String> {
    let trimmed = path.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if trimmed.is_empty() {
        return None;
    }
    let basename = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed).trim();
    if basename.is_empty() {
        return None;
    }
    let bytes = basename.as_bytes();
    if bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".exe") {
        // Safe UTF-8 slice boundary because the trailing 4 bytes are pure ASCII `.exe`.
        let stem = basename[..basename.len() - 4].trim();
        if !stem.is_empty() {
            return Some(stem.to_owned());
        }
    }
    Some(basename.to_owned())
}

/// One active socket row reported by Windows `GetExtendedTcpTable` or
/// `GetExtendedUdpTable`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsSocketEntry {
    pub proto: u8,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub pid: u32,
}

/// Indexed snapshot of Windows socket-to-process mappings built from IP Helper
/// TCP/UDP owner-PID tables.
#[derive(Clone, Debug, Default)]
pub struct WindowsProcessTable {
    exact: HashMap<(u8, IpAddr, u16, IpAddr, u16), (u32, Option<String>)>,
    local_ip_port: HashMap<(u8, IpAddr, u16), (u32, Option<String>)>,
    wildcard_v4: HashMap<(u8, u16), (u32, Option<String>)>,
    wildcard_v6: HashMap<(u8, u16), (u32, Option<String>)>,
}

impl WindowsProcessTable {
    pub fn from_entries(entries: &[WindowsSocketEntry], pid_names: &HashMap<u32, String>) -> Self {
        let mut table = Self::default();
        for entry in entries {
            let name = pid_names.get(&entry.pid).cloned();
            if entry.pid == 0 && name.is_none() {
                continue;
            }
            if entry.remote_port != 0 {
                let key = (
                    entry.proto,
                    entry.local_ip,
                    entry.local_port,
                    entry.remote_ip,
                    entry.remote_port,
                );
                let replace = match table.exact.get(&key) {
                    None => true,
                    Some((existing_pid, _)) => *existing_pid == 0 && entry.pid != 0,
                };
                if replace {
                    table.exact.insert(key, (entry.pid, name.clone()));
                }
            }
            if entry.local_port != 0 {
                if !entry.local_ip.is_unspecified() {
                    let key = (entry.proto, entry.local_ip, entry.local_port);
                    let replace = match table.local_ip_port.get(&key) {
                        None => true,
                        Some((existing_pid, _)) => {
                            (*existing_pid == 0 && entry.pid != 0)
                                || (entry.remote_port == 0
                                    && (entry.pid != 0 || *existing_pid == 0))
                        }
                    };
                    if replace {
                        table.local_ip_port.insert(key, (entry.pid, name.clone()));
                    }
                } else if entry.local_ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
                    let key = (entry.proto, entry.local_port);
                    let replace = match table.wildcard_v4.get(&key) {
                        None => true,
                        Some((existing_pid, _)) => {
                            (*existing_pid == 0 && entry.pid != 0)
                                || (entry.remote_port == 0
                                    && (entry.pid != 0 || *existing_pid == 0))
                        }
                    };
                    if replace {
                        table.wildcard_v4.insert(key, (entry.pid, name.clone()));
                    }
                } else if entry.local_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
                    let key = (entry.proto, entry.local_port);
                    let replace = match table.wildcard_v6.get(&key) {
                        None => true,
                        Some((existing_pid, _)) => {
                            (*existing_pid == 0 && entry.pid != 0)
                                || (entry.remote_port == 0
                                    && (entry.pid != 0 || *existing_pid == 0))
                        }
                    };
                    if replace {
                        table.wildcard_v6.insert(key, (entry.pid, name.clone()));
                    }
                }
            }
        }
        table
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.local_ip_port.is_empty()
            && self.wildcard_v4.is_empty()
            && self.wildcard_v6.is_empty()
    }

    fn lookup_exact(
        &self,
        proto: u8,
        local_ip: IpAddr,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
    ) -> Option<&(u32, Option<String>)> {
        match (local_ip, remote_ip) {
            (IpAddr::V4(lv4), IpAddr::V4(rv4)) => self
                .exact
                .get(&(proto, local_ip, local_port, remote_ip, remote_port))
                .or_else(|| {
                    self.exact.get(&(
                        proto,
                        IpAddr::V6(lv4.to_ipv6_mapped()),
                        local_port,
                        IpAddr::V6(rv4.to_ipv6_mapped()),
                        remote_port,
                    ))
                }),
            (IpAddr::V6(lv6), IpAddr::V6(rv6)) => self
                .exact
                .get(&(proto, local_ip, local_port, remote_ip, remote_port))
                .or_else(|| {
                    let lv4 = lv6.to_ipv4_mapped()?;
                    let rv4 = rv6.to_ipv4_mapped()?;
                    self.exact.get(&(
                        proto,
                        IpAddr::V4(lv4),
                        local_port,
                        IpAddr::V4(rv4),
                        remote_port,
                    ))
                }),
            _ => None,
        }
    }

    fn lookup_local_ip_port(
        &self,
        proto: u8,
        local_ip: IpAddr,
        local_port: u16,
    ) -> Option<&(u32, Option<String>)> {
        match local_ip {
            IpAddr::V4(lv4) => self
                .local_ip_port
                .get(&(proto, local_ip, local_port))
                .or_else(|| {
                    self.local_ip_port
                        .get(&(proto, IpAddr::V6(lv4.to_ipv6_mapped()), local_port))
                }),
            IpAddr::V6(lv6) => self
                .local_ip_port
                .get(&(proto, local_ip, local_port))
                .or_else(|| {
                    let lv4 = lv6.to_ipv4_mapped()?;
                    self.local_ip_port
                        .get(&(proto, IpAddr::V4(lv4), local_port))
                }),
        }
    }

    fn lookup_wildcard(
        &self,
        proto: u8,
        local_ip: IpAddr,
        local_port: u16,
    ) -> Option<&(u32, Option<String>)> {
        match local_ip {
            IpAddr::V4(_) => self
                .wildcard_v4
                .get(&(proto, local_port))
                .or_else(|| self.wildcard_v6.get(&(proto, local_port))),
            IpAddr::V6(lv6) => self.wildcard_v6.get(&(proto, local_port)).or_else(|| {
                lv6.to_ipv4_mapped()?;
                self.wildcard_v4.get(&(proto, local_port))
            }),
        }
    }

    fn lookup_oriented(
        &self,
        proto: u8,
        local_ip: IpAddr,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
    ) -> Option<&(u32, Option<String>)> {
        self.lookup_exact(proto, local_ip, local_port, remote_ip, remote_port)
            .or_else(|| self.lookup_local_ip_port(proto, local_ip, local_port))
            .or_else(|| self.lookup_wildcard(proto, local_ip, local_port))
    }

    /// Resolve a frame flow tuple to a process attribution, respecting known
    /// packet direction and preferring exact matches over bound/wildcard ones.
    pub fn resolve_tuple(
        &self,
        tuple: &FrameFlowTuple,
        direction: Option<PacketDirection>,
    ) -> Option<ProcessAttribution> {
        let hit = match direction {
            Some(PacketDirection::Outbound) => self.lookup_oriented(
                tuple.proto,
                tuple.src_ip,
                tuple.src_port,
                tuple.dst_ip,
                tuple.dst_port,
            ),
            Some(PacketDirection::Inbound) => self.lookup_oriented(
                tuple.proto,
                tuple.dst_ip,
                tuple.dst_port,
                tuple.src_ip,
                tuple.src_port,
            ),
            None => self
                .lookup_exact(
                    tuple.proto,
                    tuple.src_ip,
                    tuple.src_port,
                    tuple.dst_ip,
                    tuple.dst_port,
                )
                .or_else(|| {
                    self.lookup_exact(
                        tuple.proto,
                        tuple.dst_ip,
                        tuple.dst_port,
                        tuple.src_ip,
                        tuple.src_port,
                    )
                })
                .or_else(|| self.lookup_local_ip_port(tuple.proto, tuple.src_ip, tuple.src_port))
                .or_else(|| self.lookup_local_ip_port(tuple.proto, tuple.dst_ip, tuple.dst_port))
                .or_else(|| self.lookup_wildcard(tuple.proto, tuple.src_ip, tuple.src_port))
                .or_else(|| self.lookup_wildcard(tuple.proto, tuple.dst_ip, tuple.dst_port)),
        };
        hit.and_then(|(pid, name)| {
            let pid_i32 = i32::try_from(*pid).ok();
            if pid_i32.is_none() && name.is_none() {
                return None;
            }
            Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: pid_i32,
                    name: name.clone(),
                }),
                effective_process: None,
            })
        })
    }
}

/// Portable Windows capture parsers, timestamp helpers, and command-argument builders.
/// Compiled on all platforms so unit tests execute on macOS, Linux, and Windows.
pub mod windows_parse {
    use super::ErrorKind;
    use std::net::Ipv4Addr;

    /// 100-nanosecond ticks between Windows epoch (1601-01-01) and Unix epoch (1970-01-01).
    pub const WINDOWS_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;

    /// Linktype for honest Layer-3 IP observations from `SIO_RCVALL` (`LINKTYPE_RAW`).
    pub const LINKTYPE_RAW: u32 = 101;
    /// Linktype for Layer-2 Ethernet observations (`LINKTYPE_ETHERNET`).
    pub const LINKTYPE_ETHERNET: u32 = 1;
    /// `pktmon start` log mode: single-file circular ETL required by `pktmon etl2pcap`.
    pub const PKTMON_LOG_MODE: &str = "circular";
    /// Maximum circular ETL buffer size in MiB for `pktmon start --file-size`.
    pub const PKTMON_FILE_SIZE_MB: u32 = 256;
    /// Win32 `ERROR_INSUFFICIENT_BUFFER` (122).
    pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    /// Maximum retry attempts when a variable-sized Windows table grows between calls.
    pub const IP_ADDR_TABLE_MAX_ATTEMPTS: usize = 4;
    /// Receive buffer size for Windows `SOCK_RAW` + `SIO_RCVALL` reads.
    /// Sized to absorb LSO/TSO/RSC jumbo datagrams (>64 KiB) without triggering `WSAEMSGSIZE`.
    pub const RAW_RECV_BUFFER_LEN: usize = 262_144;
    /// WinSock `WSAEINTR` (10004): interrupted blocking call.
    pub const WSAEINTR: i32 = 10004;
    /// WinSock `WSAEMSGSIZE` (10040): datagram exceeded the receive buffer.
    pub const WSAEMSGSIZE: i32 = 10040;
    /// WinSock `WSAECONNRESET` (10054): connection reset on raw/UDP socket.
    pub const WSAECONNRESET: i32 = 10054;
    /// WinSock `WSAETIMEDOUT` (10060): receive timeout (`SO_RCVTIMEO`).
    pub const WSAETIMEDOUT: i32 = 10060;

    /// Action to take after a `WSAGetLastError()` from `recv()` on a `SIO_RCVALL` raw socket.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RawRecvErrorAction {
        Retry,
        RejectAndContinue,
        Fail,
    }

    /// Classify a WinSock `recv()` error code on a `SIO_RCVALL` raw socket.
    /// `WSAEMSGSIZE` (10040) is non-fatal so oversized LSO/TSO/RSC frames never kill live capture.
    pub fn classify_raw_recv_error(code: i32) -> RawRecvErrorAction {
        match code {
            WSAETIMEDOUT | WSAEINTR | WSAECONNRESET => RawRecvErrorAction::Retry,
            WSAEMSGSIZE => RawRecvErrorAction::RejectAndContinue,
            _ => RawRecvErrorAction::Fail,
        }
    }

    /// Validate that an IPv4 address can be bound for Windows `SIO_RCVALL` live capture.
    /// Rejects `0.0.0.0` and loopback (`127.0.0.0/8`), which Windows rejects with `WSAEINVAL` (10022).
    pub fn validate_raw_socket_ipv4(ip: Ipv4Addr) -> Result<(), super::CaptureError> {
        if ip.is_unspecified() {
            return Err(super::CaptureError::new(
                ErrorKind::InvalidInput,
                "请选择具体的本机 IPv4 地址。",
            ));
        }
        if ip.is_loopback() {
            return Err(super::CaptureError::new(
                ErrorKind::InvalidInput,
                "Windows 原始套接字（SIO_RCVALL）不支持环回地址（127.0.0.0/8），请选择局域网/Wi-Fi IPv4 网卡或 Packet Monitor 接口。",
            ));
        }
        Ok(())
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct PktmonComponent {
        pub id: u32,
        pub mac: String,
        pub name: String,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum WindowsInterfaceId {
        Raw(Ipv4Addr),
        Pktmon(u32),
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct RawPacketLengths {
        pub captured_len: usize,
        pub original_len: u32,
        pub truncated: bool,
    }

    /// Extract the raw interface ID from a UI dropdown label like `"raw:192.168.1.10 (Wi-Fi)"`.
    pub fn extract_interface_id(entry: &str) -> &str {
        let trimmed = entry.trim();
        trimmed
            .split_once(" (")
            .map_or(trimmed, |(prefix, _)| prefix.trim())
    }

    /// Strictly parse a Windows interface identifier (`"raw:<ipv4>"` or `"pktmon:<id>"`).
    pub fn parse_windows_interface_id(input: &str) -> Result<WindowsInterfaceId, String> {
        let trimmed = input.trim();
        if let Some(rest) = trimmed.strip_prefix("raw:") {
            if rest.is_empty() || rest.chars().any(char::is_whitespace) {
                return Err("无效的 raw 接口地址：应为 raw:<IPv4>".into());
            }
            let ip: Ipv4Addr = rest
                .parse()
                .map_err(|_| format!("无效的 IPv4 地址：{rest}"))?;
            if ip.is_unspecified() {
                return Err("不能选择 0.0.0.0 作为 SIO_RCVALL 抓包地址".into());
            }
            return Ok(WindowsInterfaceId::Raw(ip));
        }
        if let Some(rest) = trimmed.strip_prefix("pktmon:") {
            if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
                return Err("无效的 pktmon 组件编号：应为 pktmon:<正整数>".into());
            }
            let id: u32 = rest
                .parse()
                .map_err(|_| format!("pktmon 组件编号超出范围：{rest}"))?;
            if id == 0 {
                return Err("pktmon 组件编号必须大于 0".into());
            }
            return Ok(WindowsInterfaceId::Pktmon(id));
        }
        Err("Windows 接口标识必须以 raw:<IPv4> 或 pktmon:<组件ID> 开头".into())
    }

    /// Convert Windows `FILETIME` (100ns ticks since 1601-01-01 UTC) to Unix epoch nanoseconds.
    /// Returns `None` for pre-1970 timestamps or values that overflow `u64` nanoseconds.
    pub fn filetime_to_unix_ns(low: u32, high: u32) -> Option<u64> {
        let ticks_100ns = (u64::from(high) << 32) | u64::from(low);
        let unix_100ns = ticks_100ns.checked_sub(WINDOWS_EPOCH_DIFF_100NS)?;
        unix_100ns.checked_mul(100)
    }

    /// Compute captured vs declared original lengths for a raw IPv4 buffer from `SIO_RCVALL`.
    /// Never discards received bytes and always preserves `captured_len <= original_len`.
    pub fn raw_ipv4_packet_lengths(data: &[u8]) -> Option<RawPacketLengths> {
        if data.is_empty() {
            return None;
        }
        let received = data.len();
        let received_u32 = u32::try_from(received).ok()?;
        if received >= 4 && (data[0] >> 4) == 4 {
            let ihl = usize::from(data[0] & 0x0f) * 4;
            let declared = usize::from(u16::from_be_bytes([data[2], data[3]]));
            // Ignore declared == 0 (common with TCP Segmentation Offload) or impossible < IHL.
            if ihl >= 20 && declared >= ihl {
                let truncated = declared > received;
                let original_len = u32::try_from(received.max(declared)).ok()?;
                return Some(RawPacketLengths {
                    captured_len: received,
                    original_len,
                    truncated,
                });
            }
        }
        Some(RawPacketLengths {
            captured_len: received,
            original_len: received_u32,
            truncated: false,
        })
    }

    /// Parse a 6-octet MAC address (`AA-BB-CC-DD-EE-FF` or `AA:BB:CC:DD:EE:FF`)
    /// and normalize it to uppercase colon-separated form (`AA:BB:CC:DD:EE:FF`).
    fn parse_mac_token(token: &str) -> Option<String> {
        let cleaned = token.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
        if cleaned.len() != 17 {
            return None;
        }
        let sep = cleaned.as_bytes()[2];
        if sep != b'-' && sep != b':' {
            return None;
        }
        let bytes = cleaned.as_bytes();
        for i in 0..6 {
            let base = i * 3;
            if !bytes[base].is_ascii_hexdigit() || !bytes[base + 1].is_ascii_hexdigit() {
                return None;
            }
            if i < 5 && bytes[base + 2] != sep {
                return None;
            }
        }
        let mut normalized = String::with_capacity(17);
        for i in 0..6 {
            if i > 0 {
                normalized.push(':');
            }
            let base = i * 3;
            normalized.push((bytes[base] as char).to_ascii_uppercase());
            normalized.push((bytes[base + 1] as char).to_ascii_uppercase());
        }
        Some(normalized)
    }

    fn find_mac_span(text: &str) -> Option<(usize, usize, String)> {
        let bytes = text.as_bytes();
        if bytes.len() < 17 {
            return None;
        }
        for start in 0..=bytes.len() - 17 {
            if start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
                continue;
            }
            let end = start + 17;
            if end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
                continue;
            }
            if let Ok(slice) = std::str::from_utf8(&bytes[start..end]) {
                if let Some(mac) = parse_mac_token(slice) {
                    return Some((start, end, mac));
                }
            }
        }
        None
    }

    fn parse_leading_id(line: &str) -> Option<(u32, &str)> {
        let trimmed = line.trim_start();
        let digits_len = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 {
            return None;
        }
        let id: u32 = trimmed[..digits_len].parse().ok()?;
        if id == 0 {
            return None;
        }
        let rest = &trimmed[digits_len..];
        let after_sep = rest
            .strip_prefix(':')
            .or_else(|| rest.strip_prefix('：'))
            .or_else(|| rest.strip_prefix(' '))
            .or_else(|| rest.strip_prefix('\t'))?;
        Some((id, after_sep.trim()))
    }

    fn parse_kv_value<'a>(line: &'a str, keys: &[&str]) -> Option<&'a str> {
        let trimmed = line.trim();
        for key in keys {
            if trimmed
                .get(..key.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(key))
            {
                let rest = trimmed[key.len()..].trim_start();
                if let Some(val) = rest
                    .strip_prefix(':')
                    .or_else(|| rest.strip_prefix('：'))
                    .or_else(|| rest.strip_prefix('='))
                {
                    return Some(val.trim());
                }
            }
        }
        None
    }

    fn clean_adapter_name(raw: &str) -> String {
        let trimmed = raw
            .trim()
            .trim_start_matches(['-', '—', '–', ':', '：', ','])
            .trim();
        trimmed.to_owned()
    }

    /// Parse `pktmon comp list` output (English, Chinese, inline, key-value, tabular,
    /// or multiline formats) into NIC components with a valid component ID and MAC address.
    /// Virtual filter drivers and protocol components without a MAC are ignored.
    pub fn parse_pktmon_comp_list(output: &str) -> Vec<PktmonComponent> {
        let mut results: Vec<PktmonComponent> = Vec::new();
        let mut pending_id: Option<u32> = None;
        let mut pending_mac: Option<String> = None;
        let mut pending_name: Option<String> = None;

        let flush_pending = |results: &mut Vec<PktmonComponent>,
                             pending_id: &mut Option<u32>,
                             pending_mac: &mut Option<String>,
                             pending_name: &mut Option<String>| {
            if let (Some(id), Some(mac)) = (*pending_id, pending_mac.take()) {
                let name = pending_name
                    .take()
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| format!("NIC #{id}"));
                if !results.iter().any(|existing| existing.id == id) {
                    results.push(PktmonComponent { id, mac, name });
                }
            } else {
                *pending_mac = None;
                *pending_name = None;
            }
            *pending_id = None;
        };

        for raw_line in output.lines() {
            let line = raw_line.trim();
            if line.is_empty()
                || line
                    .bytes()
                    .all(|b| matches!(b, b'-' | b'=' | b' ' | b'\t'))
            {
                flush_pending(
                    &mut results,
                    &mut pending_id,
                    &mut pending_mac,
                    &mut pending_name,
                );
                continue;
            }

            // Key-value single-line form: "ID: 12, MAC: AA-BB-CC-DD-EE-FF, Name: Realtek ..."
            if let Some(rest) = parse_kv_value(line, &["id", "编号", "组件id", "组件编号"])
            {
                if let Some((mac_start, mac_end, mac)) = find_mac_span(line) {
                    let id_str = rest
                        .split(|c: char| !c.is_ascii_digit())
                        .next()
                        .unwrap_or_default();
                    if let Ok(id) = id_str.parse::<u32>() {
                        if id > 0 {
                            flush_pending(
                                &mut results,
                                &mut pending_id,
                                &mut pending_mac,
                                &mut pending_name,
                            );
                            let after_mac = line[mac_end..].trim();
                            let name = after_mac
                                .trim_start_matches([',', ';', ' '])
                                .split_once(':')
                                .or_else(|| {
                                    after_mac
                                        .trim_start_matches([',', ';', ' '])
                                        .split_once('：')
                                })
                                .map(|(_, v)| clean_adapter_name(v))
                                .filter(|v| !v.is_empty())
                                .unwrap_or_else(|| {
                                    let before_mac = clean_adapter_name(&line[..mac_start]);
                                    if before_mac.is_empty() {
                                        format!("NIC #{id}")
                                    } else {
                                        before_mac
                                    }
                                });
                            if !results.iter().any(|existing| existing.id == id) {
                                results.push(PktmonComponent { id, mac, name });
                            }
                            continue;
                        }
                    }
                } else {
                    // Start of a multiline key-value block (`Id: 7` followed by `MAC:` / `Name:`).
                    let id_str = rest
                        .split(|c: char| !c.is_ascii_digit())
                        .next()
                        .unwrap_or_default();
                    if let Ok(id) = id_str.parse::<u32>() {
                        if id > 0 {
                            flush_pending(
                                &mut results,
                                &mut pending_id,
                                &mut pending_mac,
                                &mut pending_name,
                            );
                            pending_id = Some(id);
                            continue;
                        }
                    }
                }
            }

            // Multiline continuation fields for an open pending component.
            if pending_id.is_some() {
                if let Some(val) = parse_kv_value(
                    line,
                    &["mac", "mac address", "mac地址", "mac 地址", "物理地址"],
                ) {
                    if let Some((_, _, mac)) = find_mac_span(val) {
                        pending_mac = Some(mac);
                        continue;
                    }
                }
                if let Some(val) =
                    parse_kv_value(line, &["name", "description", "名称", "描述", "适配器"])
                {
                    let cleaned = clean_adapter_name(val);
                    if !cleaned.is_empty() {
                        pending_name = Some(cleaned);
                        continue;
                    }
                }
            }

            // Standard `pktmon comp list` line: `<id>: <MAC> - <Name>` or tabular `<id>  <Name>  <MAC>`
            if let Some((id, rest)) = parse_leading_id(line) {
                if let Some((mac_start, mac_end, mac)) = find_mac_span(rest) {
                    flush_pending(
                        &mut results,
                        &mut pending_id,
                        &mut pending_mac,
                        &mut pending_name,
                    );
                    let after = clean_adapter_name(&rest[mac_end..]);
                    let before = clean_adapter_name(&rest[..mac_start]);
                    if !after.is_empty() {
                        let name = if before.is_empty() { after } else { before };
                        if !results.iter().any(|existing| existing.id == id) {
                            results.push(PktmonComponent { id, mac, name });
                        }
                    } else if !before.is_empty() {
                        if !results.iter().any(|existing| existing.id == id) {
                            results.push(PktmonComponent {
                                id,
                                mac,
                                name: before,
                            });
                        }
                    } else {
                        // `<id>: <MAC>` with name potentially on the following line.
                        pending_id = Some(id);
                        pending_mac = Some(mac);
                    }
                    continue;
                } else {
                    // Non-MAC component line (e.g. `3: NdisImPlatformMp`, `25: TCPIP`).
                    flush_pending(
                        &mut results,
                        &mut pending_id,
                        &mut pending_mac,
                        &mut pending_name,
                    );
                    continue;
                }
            }
        }

        flush_pending(
            &mut results,
            &mut pending_id,
            &mut pending_mac,
            &mut pending_name,
        );
        results
    }

    /// Explicit retention warning surfaced wherever `pktmon` circular mode is used,
    /// so captures exceeding the 256 MB circular buffer are never misrepresented as lossless.
    pub fn pktmon_retention_warning() -> &'static str {
        "pktmon uses circular ETL logging capped at 256 MB (required for single-file etl2pcap conversion); captures exceeding 256 MB overwrite the oldest packets and are not guaranteed lossless"
    }

    /// Build `pktmon start` argv for full Layer-2 capture into a bounded circular ETL file
    /// (256 MB cap; see `pktmon_retention_warning()`).
    pub fn pktmon_start_args(component_id: u32, etl_path: &str) -> Vec<String> {
        vec![
            "start".into(),
            "--capture".into(),
            "--comp".into(),
            component_id.to_string(),
            "--pkt-size".into(),
            "0".into(),
            "--log-mode".into(),
            PKTMON_LOG_MODE.into(),
            "--file-size".into(),
            PKTMON_FILE_SIZE_MB.to_string(),
            "--file-name".into(),
            etl_path.into(),
        ]
    }

    /// Resolve the system `pktmon.exe` path dynamically from `SystemRoot`,
    /// falling back to `C:\Windows\System32\pktmon.exe` when unset or blank.
    pub fn resolve_pktmon_exe_path(system_root: Option<&std::ffi::OsStr>) -> std::path::PathBuf {
        if let Some(root) = system_root {
            let root_str = root.to_string_lossy();
            let trimmed = root_str.trim().trim_end_matches(['\\', '/']);
            if !trimmed.is_empty() {
                return std::path::PathBuf::from(format!(r"{trimmed}\System32\pktmon.exe"));
            }
        }
        std::path::PathBuf::from(r"C:\Windows\System32\pktmon.exe")
    }

    /// Build `pktmon etl2pcap` argv for converting circular ETL capture output (256 MB cap) to PCAPNG.
    pub fn pktmon_etl2pcap_args(etl_path: &str, pcapng_path: &str) -> Vec<String> {
        vec![
            "etl2pcap".into(),
            etl_path.into(),
            "--out".into(),
            pcapng_path.into(),
        ]
    }

    /// Query a variable-sized Windows table (such as `GetIpAddrTable`) into a
    /// 4-byte-aligned `Vec<u32>` buffer, retrying up to `IP_ADDR_TABLE_MAX_ATTEMPTS`
    /// times whenever the table grows between calls and returns `ERROR_INSUFFICIENT_BUFFER`.
    pub fn fetch_aligned_u32_table<F>(mut call: F) -> Result<(Vec<u32>, usize), u32>
    where
        F: FnMut(Option<&mut [u32]>, &mut u32) -> u32,
    {
        let mut required_bytes = 0u32;
        let first = call(None, &mut required_bytes);
        if first != ERROR_INSUFFICIENT_BUFFER && first != 0 {
            return Err(first);
        }
        if required_bytes < 4 {
            return Ok((Vec::new(), 0));
        }
        let mut last_status = ERROR_INSUFFICIENT_BUFFER;
        for _ in 0..IP_ADDR_TABLE_MAX_ATTEMPTS {
            let words = (required_bytes as usize).div_ceil(std::mem::size_of::<u32>());
            let mut buf = vec![0u32; words];
            let mut size =
                u32::try_from(words.saturating_mul(std::mem::size_of::<u32>())).unwrap_or(u32::MAX);
            let status = call(Some(&mut buf), &mut size);
            if status == 0 {
                let valid_bytes = (size as usize).min(buf.len() * std::mem::size_of::<u32>());
                return Ok((buf, valid_bytes));
            }
            last_status = status;
            if status != ERROR_INSUFFICIENT_BUFFER {
                return Err(status);
            }
            if size < 4 {
                return Err(status);
            }
            required_bytes = size;
        }
        Err(last_status)
    }

    /// Coordinate `pktmon stop` -> conversion -> cleanup ordering:
    /// - `stopped` is set to `true` ONLY after `stop_fn` confirms termination.
    /// - `cleanup_fn` runs only after both stop and conversion succeed.
    pub fn run_pktmon_stop_and_convert<T, S, C, K>(
        stopped: &std::sync::atomic::AtomicBool,
        stop_fn: S,
        convert_fn: C,
        cleanup_fn: K,
    ) -> Result<T, super::CaptureError>
    where
        S: FnOnce() -> Result<(), super::CaptureError>,
        C: FnOnce() -> Result<T, super::CaptureError>,
        K: FnOnce(),
    {
        stop_fn()?;
        stopped.store(true, std::sync::atomic::Ordering::Release);
        let result = convert_fn()?;
        cleanup_fn();
        Ok(result)
    }

    /// Classify `pktmon.exe` stderr/stdout diagnostics.
    pub fn classify_pktmon_error(output: &str) -> ErrorKind {
        let lower = output.to_ascii_lowercase();
        if lower.contains("access is denied")
            || lower.contains("administrator")
            || lower.contains("elevat")
            || lower.contains("privilege")
            || output.contains("拒绝访问")
            || output.contains("管理员")
            || output.contains("权限")
        {
            ErrorKind::PermissionDenied
        } else {
            ErrorKind::Unavailable
        }
    }

    /// Map a WinSock `WSAGetLastError()` code to an actionable error kind and Chinese message.
    pub fn classify_winsock_error(code: i32) -> (ErrorKind, String) {
        match code {
            10013 => (
                ErrorKind::PermissionDenied,
                "Windows 免驱动原始抓包需要以管理员身份运行，无需安装 Npcap（WSAEACCES 10013）。"
                    .into(),
            ),
            10049 => (
                ErrorKind::InvalidInput,
                "所选本机 IPv4 地址不可用或已断开（WSAEADDRNOTAVAIL 10049）。".into(),
            ),
            10022 => (
                ErrorKind::InvalidInput,
                "原始套接字参数无效（WSAEINVAL 10022）。".into(),
            ),
            other => (
                ErrorKind::Unavailable,
                format!("Windows 原始套接字调用失败（WSA 错误码 {other}）。"),
            ),
        }
    }
}

/// Maximum frame count in a Windows pktmon conversion batch.
pub const PKTMON_BATCH_MAX_FRAMES: usize = 2_048;
/// Maximum captured packet bytes in a Windows pktmon conversion batch.
pub const PKTMON_BATCH_MAX_BYTES: usize = 8 * 1024 * 1024;

#[cfg(test)]
fn stream_pktmon_batches(
    stream: &mut crate::FileCaptureStream<impl std::io::Read>,
    mut prepare: impl FnMut(&mut crate::ObservedFrame),
    mut sink: impl FnMut(Vec<crate::ObservedFrame>) -> Result<(), CaptureError>,
) -> Result<(), CaptureError> {
    let mut batch = Vec::new();
    let mut bytes = 0;
    while let Some(mut frame) = stream.next_frame().map_err(|error| {
        CaptureError::new(
            ErrorKind::Stream,
            format!("读取 pktmon PCAPNG 帧失败：{error}"),
        )
    })? {
        let len = frame.observation.data.len();
        if len > PKTMON_BATCH_MAX_BYTES {
            return Err(CaptureError::new(
                ErrorKind::Stream,
                "pktmon 单帧超出批次字节上限。",
            ));
        }
        if batch.len() == PKTMON_BATCH_MAX_FRAMES || bytes + len > PKTMON_BATCH_MAX_BYTES {
            sink(std::mem::take(&mut batch))?;
            bytes = 0;
        }
        prepare(&mut frame);
        bytes += len;
        batch.push(frame);
    }
    if !batch.is_empty() {
        sink(batch)?;
    }
    Ok(())
}

/// Background snapshot refresher with periodic interval, coalesced rate-limited
/// cache-miss nudges, and clean stop + join on `Drop`.
#[cfg(any(target_os = "windows", test))]
mod background_refresh {
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    struct Control {
        stop: bool,
        nudge: bool,
    }

    struct Shared<T> {
        snapshot: Mutex<Arc<T>>,
        control: Mutex<Control>,
        cv: Condvar,
    }

    pub(super) struct BackgroundRefresher<T: Default + Send + Sync + 'static> {
        shared: Arc<Shared<T>>,
        last_nudge: Option<Instant>,
        min_nudge_interval: Duration,
        worker: Option<thread::JoinHandle<()>>,
    }

    impl<T: Default + Send + Sync + 'static> BackgroundRefresher<T> {
        pub(super) fn start<F>(
            name: &str,
            refresh_interval: Duration,
            min_nudge_interval: Duration,
            mut produce: F,
        ) -> Self
        where
            F: FnMut() -> T + Send + 'static,
        {
            let shared = Arc::new(Shared {
                snapshot: Mutex::new(Arc::new(T::default())),
                control: Mutex::new(Control {
                    stop: false,
                    nudge: true,
                }),
                cv: Condvar::new(),
            });
            let worker_shared = shared.clone();
            let worker = thread::Builder::new()
                .name(name.into())
                .spawn(move || {
                    let mut last_refresh: Option<Instant> = None;
                    loop {
                        {
                            let mut ctrl = worker_shared
                                .control
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            loop {
                                if ctrl.stop {
                                    return;
                                }
                                let wait_for = match last_refresh {
                                    None => Duration::ZERO,
                                    Some(last) => {
                                        let elapsed =
                                            Instant::now().saturating_duration_since(last);
                                        let target = if ctrl.nudge {
                                            min_nudge_interval
                                        } else {
                                            refresh_interval
                                        };
                                        target.saturating_sub(elapsed)
                                    }
                                };
                                if wait_for.is_zero() {
                                    ctrl.nudge = false;
                                    break;
                                }
                                let (guard, _) = worker_shared
                                    .cv
                                    .wait_timeout(ctrl, wait_for)
                                    .unwrap_or_else(|e| e.into_inner());
                                ctrl = guard;
                            }
                        }
                        let next = Arc::new(produce());
                        *worker_shared
                            .snapshot
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = next;
                        last_refresh = Some(Instant::now());
                    }
                })
                .ok();
            Self {
                shared,
                last_nudge: None,
                min_nudge_interval,
                worker,
            }
        }

        pub(super) fn snapshot(&self) -> Arc<T> {
            self.shared
                .snapshot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }

        pub(super) fn nudge(&mut self, now: Instant) {
            if self
                .last_nudge
                .is_some_and(|t| now.saturating_duration_since(t) < self.min_nudge_interval)
            {
                return;
            }
            self.last_nudge = Some(now);
            let mut ctrl = self
                .shared
                .control
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !ctrl.nudge {
                ctrl.nudge = true;
                self.shared.cv.notify_one();
            }
        }
    }

    impl<T: Default + Send + Sync + 'static> Drop for BackgroundRefresher<T> {
        fn drop(&mut self) {
            {
                let mut ctrl = self
                    .shared
                    .control
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                ctrl.stop = true;
                self.shared.cv.notify_all();
            }
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod native {
    mod monitor;
    use super::background_refresh::BackgroundRefresher;
    use super::windows_parse::{
        classify_raw_recv_error, classify_winsock_error, fetch_aligned_u32_table,
        filetime_to_unix_ns, raw_ipv4_packet_lengths, validate_raw_socket_ipv4, PktmonComponent,
        RawRecvErrorAction, WindowsInterfaceId, LINKTYPE_RAW, RAW_RECV_BUFFER_LEN,
    };
    use super::{
        extract_ethernet_ip_addrs, extract_raw_ip_addrs, extract_raw_ip_flow_tuple,
        infer_ip_direction, normalize_process_image_name, CaptureError, ErrorKind, Outcome, State,
        Stats, WindowsBackendKind, WindowsInterface, WindowsProcessTable, WindowsSocketEntry,
        RAW_SOCKET_BACKEND,
    };
    use crate::linux::{extract_frame_flow_tuple, FrameFlowTuple};
    use crate::pktap::{ProcessAttribution, ProcessIdentity};
    use crate::{Observation, ObservedFrame, PacketDirection, SourceMetadata};
    use std::{
        collections::{HashMap, HashSet},
        ffi::c_void,
        mem,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        ptr,
        sync::{
            atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
            mpsc::{self, Receiver, SyncSender, TrySendError},
            Arc, Condvar, Mutex,
        },
        thread,
        time::{Duration, Instant},
    };

    const QUEUE_CAPACITY: usize = 2_048;
    const QUEUE_BYTES: usize = 8 * 1024 * 1024;
    const SOCKET_RECV_TIMEOUT_MS: u32 = 50;
    const SOCKET_RECV_BUFFER_BYTES: i32 = 4 * 1024 * 1024;
    const PROCESS_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
    const PROCESS_MISS_REFRESH_INTERVAL: Duration = Duration::from_millis(250);
    const PROCESS_RECENT_TTL: Duration = Duration::from_secs(5);
    const PROCESS_RECENT_MAX_ENTRIES: usize = 4_096;
    const PID_NAME_CACHE_TTL: Duration = Duration::from_secs(5);
    const PID_NAME_CACHE_MAX_ENTRIES: usize = 4_096;
    mod sys {
        use std::ffi::c_void;

        pub type Socket = usize;
        pub const INVALID_SOCKET: Socket = usize::MAX;
        pub const SOCKET_ERROR: i32 = -1;
        pub const AF_INET: i32 = 2;
        pub const AF_INET6: u32 = 23;
        pub const SOCK_RAW: i32 = 3;
        pub const IPPROTO_IP: i32 = 0;
        pub const SOL_SOCKET: i32 = 0xFFFF;
        pub const SO_RCVBUF: i32 = 0x1002;
        pub const SO_RCVTIMEO: i32 = 0x1006;
        pub const SIO_RCVALL: u32 = 0x9800_0001;
        pub const RCVALL_ON: u32 = 1;
        pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
        pub const MIB_IPADDR_DISCONNECTED: u16 = 0x0008;
        pub const MIB_IPADDR_DELETED: u16 = 0x0040;
        pub const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
        pub const UDP_TABLE_OWNER_PID: u32 = 1;
        pub const MIB_TCP_STATE_LISTEN: u32 = 2;
        pub const MIB_TCP_STATE_TIME_WAIT: u32 = 11;
        pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        pub const CP_ACP: u32 = 0;

        #[repr(C)]
        pub struct WsaData {
            pub _opaque: [u64; 64],
        }

        #[repr(C)]
        pub struct SockAddrIn {
            pub sin_family: u16,
            pub sin_port: u16,
            pub sin_addr: u32,
            pub sin_zero: [u8; 8],
        }

        #[repr(C)]
        pub struct FileTime {
            pub dw_low_date_time: u32,
            pub dw_high_date_time: u32,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct MibIpAddrRow {
            pub dw_addr: u32,
            pub dw_index: u32,
            pub dw_mask: u32,
            pub dw_bcast_addr: u32,
            pub dw_reasm_size: u32,
            pub unused1: u16,
            pub w_type: u16,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct MibTcpRowOwnerPid {
            pub dw_state: u32,
            pub dw_local_addr: u32,
            pub dw_local_port: u32,
            pub dw_remote_addr: u32,
            pub dw_remote_port: u32,
            pub dw_owning_pid: u32,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct MibTcp6RowOwnerPid {
            pub uc_local_addr: [u8; 16],
            pub dw_local_scope_id: u32,
            pub dw_local_port: u32,
            pub uc_remote_addr: [u8; 16],
            pub dw_remote_scope_id: u32,
            pub dw_remote_port: u32,
            pub dw_state: u32,
            pub dw_owning_pid: u32,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct MibUdpRowOwnerPid {
            pub dw_local_addr: u32,
            pub dw_local_port: u32,
            pub dw_owning_pid: u32,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct MibUdp6RowOwnerPid {
            pub uc_local_addr: [u8; 16],
            pub dw_local_scope_id: u32,
            pub dw_local_port: u32,
            pub dw_owning_pid: u32,
        }

        #[repr(C)]
        pub struct MibIfRow {
            pub wsz_name: [u16; 256],
            pub dw_index: u32,
            pub dw_type: u32,
            pub dw_mtu: u32,
            pub dw_speed: u32,
            pub dw_phys_addr_len: u32,
            pub b_phys_addr: [u8; 8],
            pub dw_admin_status: u32,
            pub dw_oper_status: u32,
            pub dw_last_change: u32,
            pub dw_in_octets: u32,
            pub dw_in_ucast_pkts: u32,
            pub dw_in_nucast_pkts: u32,
            pub dw_in_discards: u32,
            pub dw_in_errors: u32,
            pub dw_in_unknown_protos: u32,
            pub dw_out_octets: u32,
            pub dw_out_ucast_pkts: u32,
            pub dw_out_nucast_pkts: u32,
            pub dw_out_discards: u32,
            pub dw_out_errors: u32,
            pub dw_out_qlen: u32,
            pub dw_descr_len: u32,
            pub b_descr: [u8; 256],
        }

        #[link(name = "ws2_32")]
        extern "system" {
            pub fn WSAStartup(version_requested: u16, wsa_data: *mut WsaData) -> i32;
            pub fn WSACleanup() -> i32;
            pub fn WSAGetLastError() -> i32;
            pub fn WSASocketW(
                af: i32,
                kind: i32,
                protocol: i32,
                protocol_info: *mut c_void,
                group: u32,
                flags: u32,
            ) -> Socket;
            pub fn bind(s: Socket, name: *const SockAddrIn, namelen: i32) -> i32;
            pub fn setsockopt(
                s: Socket,
                level: i32,
                optname: i32,
                optval: *const c_void,
                optlen: i32,
            ) -> i32;
            pub fn WSAIoctl(
                s: Socket,
                io_control_code: u32,
                in_buffer: *mut c_void,
                cb_in_buffer: u32,
                out_buffer: *mut c_void,
                cb_out_buffer: u32,
                lpcb_bytes_returned: *mut u32,
                overlapped: *mut c_void,
                completion_routine: *mut c_void,
            ) -> i32;
            pub fn recv(s: Socket, buf: *mut u8, len: i32, flags: i32) -> i32;
            pub fn closesocket(s: Socket) -> i32;
        }

        #[link(name = "iphlpapi")]
        extern "system" {
            pub fn GetIpAddrTable(ip_addr_table: *mut u8, size: *mut u32, order: i32) -> u32;
            pub fn GetIfEntry(if_row: *mut MibIfRow) -> u32;
            pub fn GetExtendedTcpTable(
                tcp_table: *mut c_void,
                size: *mut u32,
                order: i32,
                ul_af: u32,
                table_class: u32,
                reserved: u32,
            ) -> u32;
            pub fn GetExtendedUdpTable(
                udp_table: *mut c_void,
                size: *mut u32,
                order: i32,
                ul_af: u32,
                table_class: u32,
                reserved: u32,
            ) -> u32;
        }

        #[link(name = "kernel32")]
        extern "system" {
            pub fn GetSystemTimePreciseAsFileTime(lp_system_time_as_file_time: *mut FileTime);
            pub fn GetLastError() -> u32;
            pub fn OpenProcess(
                desired_access: u32,
                inherit_handle: i32,
                process_id: u32,
            ) -> *mut c_void;
            pub fn QueryFullProcessImageNameW(
                process: *mut c_void,
                flags: u32,
                exe_name: *mut u16,
                size: *mut u32,
            ) -> i32;
            pub fn CloseHandle(object: *mut c_void) -> i32;
            pub fn MultiByteToWideChar(
                code_page: u32,
                flags: u32,
                multi_byte_str: *const u8,
                cb_multi_byte: i32,
                wide_char_str: *mut u16,
                cch_wide_char: i32,
            ) -> i32;
        }
    }

    fn decode_ansi_bytes(bytes: &[u8]) -> String {
        if bytes.is_empty() {
            return String::new();
        }
        if bytes.is_ascii() {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let Ok(byte_len) = i32::try_from(bytes.len()) else {
            return String::from_utf8_lossy(bytes).into_owned();
        };
        let needed = unsafe {
            sys::MultiByteToWideChar(sys::CP_ACP, 0, bytes.as_ptr(), byte_len, ptr::null_mut(), 0)
        };
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = unsafe {
            sys::MultiByteToWideChar(
                sys::CP_ACP,
                0,
                bytes.as_ptr(),
                byte_len,
                wide.as_mut_ptr(),
                needed,
            )
        };
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let used = (written as usize).min(wide.len());
        String::from_utf16_lossy(&wide[..used])
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    sys::CloseHandle(self.0);
                }
            }
        }
    }

    fn query_process_image_name(pid: u32) -> Option<String> {
        if pid == 0 {
            return Some("System Idle".to_owned());
        }
        if pid == 4 {
            return Some("System".to_owned());
        }
        let handle = unsafe { sys::OpenProcess(sys::PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let _guard = HandleGuard(handle);

        let mut stack_buf = [0u16; 1024];
        let mut len = stack_buf.len() as u32;
        let ok =
            unsafe { sys::QueryFullProcessImageNameW(handle, 0, stack_buf.as_mut_ptr(), &mut len) };
        if ok != 0 {
            let used = (len as usize).min(stack_buf.len());
            let decoded = String::from_utf16_lossy(&stack_buf[..used]);
            return normalize_process_image_name(&decoded);
        }

        if unsafe { sys::GetLastError() } != sys::ERROR_INSUFFICIENT_BUFFER {
            return None;
        }

        let mut heap_buf = vec![0u16; 8_192];
        let mut heap_len = heap_buf.len() as u32;
        let ok = unsafe {
            sys::QueryFullProcessImageNameW(handle, 0, heap_buf.as_mut_ptr(), &mut heap_len)
        };
        if ok == 0 {
            return None;
        }
        let used = (heap_len as usize).min(heap_buf.len());
        let decoded = String::from_utf16_lossy(&heap_buf[..used]);
        normalize_process_image_name(&decoded)
    }

    fn collect_tcp4_entries(out: &mut Vec<WindowsSocketEntry>) {
        let Ok((aligned_buf, valid_bytes)) = fetch_aligned_u32_table(|buf, size| {
            let ptr = match buf {
                Some(words) => words.as_mut_ptr().cast::<c_void>(),
                None => ptr::null_mut(),
            };
            unsafe {
                sys::GetExtendedTcpTable(
                    ptr,
                    size,
                    0,
                    sys::AF_INET as u32,
                    sys::TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            }
        }) else {
            return;
        };
        if valid_bytes < 4 || aligned_buf.is_empty() {
            return;
        }
        let bytes =
            unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), valid_bytes) };
        let count = aligned_buf[0] as usize;
        let row_size = mem::size_of::<sys::MibTcpRowOwnerPid>();
        for i in 0..count {
            let Some(offset) = i.checked_mul(row_size).and_then(|v| v.checked_add(4)) else {
                break;
            };
            if offset + row_size > bytes.len() {
                break;
            }
            let row = unsafe {
                ptr::read_unaligned(bytes.as_ptr().add(offset).cast::<sys::MibTcpRowOwnerPid>())
            };
            if row.dw_owning_pid == 0 && row.dw_state == sys::MIB_TCP_STATE_TIME_WAIT {
                continue;
            }
            let local_ip = IpAddr::V4(Ipv4Addr::from(row.dw_local_addr.to_ne_bytes()));
            let local_port = u16::from_be(row.dw_local_port as u16);
            let (remote_ip, remote_port) = if row.dw_state == sys::MIB_TCP_STATE_LISTEN {
                (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            } else {
                (
                    IpAddr::V4(Ipv4Addr::from(row.dw_remote_addr.to_ne_bytes())),
                    u16::from_be(row.dw_remote_port as u16),
                )
            };
            out.push(WindowsSocketEntry {
                proto: 6,
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                pid: row.dw_owning_pid,
            });
        }
    }

    fn collect_tcp6_entries(out: &mut Vec<WindowsSocketEntry>) {
        let Ok((aligned_buf, valid_bytes)) = fetch_aligned_u32_table(|buf, size| {
            let ptr = match buf {
                Some(words) => words.as_mut_ptr().cast::<c_void>(),
                None => ptr::null_mut(),
            };
            unsafe {
                sys::GetExtendedTcpTable(
                    ptr,
                    size,
                    0,
                    sys::AF_INET6,
                    sys::TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            }
        }) else {
            return;
        };
        if valid_bytes < 4 || aligned_buf.is_empty() {
            return;
        }
        let bytes =
            unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), valid_bytes) };
        let count = aligned_buf[0] as usize;
        let row_size = mem::size_of::<sys::MibTcp6RowOwnerPid>();
        for i in 0..count {
            let Some(offset) = i.checked_mul(row_size).and_then(|v| v.checked_add(4)) else {
                break;
            };
            if offset + row_size > bytes.len() {
                break;
            }
            let row = unsafe {
                ptr::read_unaligned(bytes.as_ptr().add(offset).cast::<sys::MibTcp6RowOwnerPid>())
            };
            if row.dw_owning_pid == 0 && row.dw_state == sys::MIB_TCP_STATE_TIME_WAIT {
                continue;
            }
            let local_ip = IpAddr::V6(Ipv6Addr::from(row.uc_local_addr));
            let local_port = u16::from_be(row.dw_local_port as u16);
            let (remote_ip, remote_port) = if row.dw_state == sys::MIB_TCP_STATE_LISTEN {
                (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                (
                    IpAddr::V6(Ipv6Addr::from(row.uc_remote_addr)),
                    u16::from_be(row.dw_remote_port as u16),
                )
            };
            out.push(WindowsSocketEntry {
                proto: 6,
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                pid: row.dw_owning_pid,
            });
        }
    }

    fn collect_udp4_entries(out: &mut Vec<WindowsSocketEntry>) {
        let Ok((aligned_buf, valid_bytes)) = fetch_aligned_u32_table(|buf, size| {
            let ptr = match buf {
                Some(words) => words.as_mut_ptr().cast::<c_void>(),
                None => ptr::null_mut(),
            };
            unsafe {
                sys::GetExtendedUdpTable(
                    ptr,
                    size,
                    0,
                    sys::AF_INET as u32,
                    sys::UDP_TABLE_OWNER_PID,
                    0,
                )
            }
        }) else {
            return;
        };
        if valid_bytes < 4 || aligned_buf.is_empty() {
            return;
        }
        let bytes =
            unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), valid_bytes) };
        let count = aligned_buf[0] as usize;
        let row_size = mem::size_of::<sys::MibUdpRowOwnerPid>();
        for i in 0..count {
            let Some(offset) = i.checked_mul(row_size).and_then(|v| v.checked_add(4)) else {
                break;
            };
            if offset + row_size > bytes.len() {
                break;
            }
            let row = unsafe {
                ptr::read_unaligned(bytes.as_ptr().add(offset).cast::<sys::MibUdpRowOwnerPid>())
            };
            out.push(WindowsSocketEntry {
                proto: 17,
                local_ip: IpAddr::V4(Ipv4Addr::from(row.dw_local_addr.to_ne_bytes())),
                local_port: u16::from_be(row.dw_local_port as u16),
                remote_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                pid: row.dw_owning_pid,
            });
        }
    }

    fn collect_udp6_entries(out: &mut Vec<WindowsSocketEntry>) {
        let Ok((aligned_buf, valid_bytes)) = fetch_aligned_u32_table(|buf, size| {
            let ptr = match buf {
                Some(words) => words.as_mut_ptr().cast::<c_void>(),
                None => ptr::null_mut(),
            };
            unsafe {
                sys::GetExtendedUdpTable(ptr, size, 0, sys::AF_INET6, sys::UDP_TABLE_OWNER_PID, 0)
            }
        }) else {
            return;
        };
        if valid_bytes < 4 || aligned_buf.is_empty() {
            return;
        }
        let bytes =
            unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), valid_bytes) };
        let count = aligned_buf[0] as usize;
        let row_size = mem::size_of::<sys::MibUdp6RowOwnerPid>();
        for i in 0..count {
            let Some(offset) = i.checked_mul(row_size).and_then(|v| v.checked_add(4)) else {
                break;
            };
            if offset + row_size > bytes.len() {
                break;
            }
            let row = unsafe {
                ptr::read_unaligned(bytes.as_ptr().add(offset).cast::<sys::MibUdp6RowOwnerPid>())
            };
            out.push(WindowsSocketEntry {
                proto: 17,
                local_ip: IpAddr::V6(Ipv6Addr::from(row.uc_local_addr)),
                local_port: u16::from_be(row.dw_local_port as u16),
                remote_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                remote_port: 0,
                pid: row.dw_owning_pid,
            });
        }
    }

    fn canonical_flow_key(tuple: &FrameFlowTuple) -> (u8, IpAddr, u16, IpAddr, u16) {
        if (tuple.src_ip, tuple.src_port) <= (tuple.dst_ip, tuple.dst_port) {
            (
                tuple.proto,
                tuple.src_ip,
                tuple.src_port,
                tuple.dst_ip,
                tuple.dst_port,
            )
        } else {
            (
                tuple.proto,
                tuple.dst_ip,
                tuple.dst_port,
                tuple.src_ip,
                tuple.src_port,
            )
        }
    }

    struct PidNameCache {
        entries: HashMap<u32, (Instant, Option<String>)>,
    }

    impl PidNameCache {
        fn new() -> Self {
            Self {
                entries: HashMap::new(),
            }
        }

        fn resolve(&mut self, pid: u32, now: Instant) -> Option<String> {
            if pid == 0 {
                return Some("System Idle".to_owned());
            }
            if pid == 4 {
                return Some("System".to_owned());
            }
            if let Some((cached_at, cached_name)) = self.entries.get(&pid) {
                if now.saturating_duration_since(*cached_at) <= PID_NAME_CACHE_TTL {
                    return cached_name.clone();
                }
            }
            if self.entries.len() >= PID_NAME_CACHE_MAX_ENTRIES && !self.entries.contains_key(&pid)
            {
                self.entries
                    .retain(|_, (ts, _)| now.saturating_duration_since(*ts) <= PID_NAME_CACHE_TTL);
                if self.entries.len() >= PID_NAME_CACHE_MAX_ENTRIES {
                    self.entries.clear();
                }
            }
            let resolved = query_process_image_name(pid);
            self.entries.insert(pid, (now, resolved.clone()));
            resolved
        }
    }

    fn collect_process_table(pid_cache: &mut PidNameCache) -> WindowsProcessTable {
        let mut entries = Vec::new();
        collect_tcp4_entries(&mut entries);
        collect_tcp6_entries(&mut entries);
        collect_udp4_entries(&mut entries);
        collect_udp6_entries(&mut entries);

        let now = Instant::now();
        let unique_pids: HashSet<u32> = entries.iter().map(|entry| entry.pid).collect();
        let mut pid_names = HashMap::with_capacity(unique_pids.len());
        for pid in unique_pids {
            if let Some(name) = pid_cache.resolve(pid, now) {
                pid_names.insert(pid, name);
            }
        }
        WindowsProcessTable::from_entries(&entries, &pid_names)
    }

    /// Non-blocking Windows process attribution backed by a background refresh
    /// worker reading IP Helper TCP/UDP owner-PID tables and cached
    /// `QueryFullProcessImageNameW` lookups.
    pub struct WindowsProcessResolver {
        refresher: BackgroundRefresher<WindowsProcessTable>,
        recent: HashMap<(u8, IpAddr, u16, IpAddr, u16), (Instant, ProcessIdentity)>,
    }

    impl Default for WindowsProcessResolver {
        fn default() -> Self {
            Self::new()
        }
    }

    impl WindowsProcessResolver {
        pub fn new() -> Self {
            let mut pid_cache = PidNameCache::new();
            let refresher = BackgroundRefresher::start(
                "windows-proc-refresh",
                PROCESS_REFRESH_INTERVAL,
                PROCESS_MISS_REFRESH_INTERVAL,
                move || collect_process_table(&mut pid_cache),
            );
            Self {
                refresher,
                recent: HashMap::new(),
            }
        }

        pub fn resolve_raw(
            &mut self,
            frame: &[u8],
            local_ips: &[IpAddr],
        ) -> (Option<ProcessAttribution>, Option<PacketDirection>) {
            let Some(tuple) = extract_raw_ip_flow_tuple(frame) else {
                let direction = extract_raw_ip_addrs(frame)
                    .and_then(|(src, dst)| infer_ip_direction(local_ips, src, dst));
                return (None, direction);
            };
            let direction = infer_ip_direction(local_ips, tuple.src_ip, tuple.dst_ip);
            let attribution = self.resolve_tuple(&tuple, direction);
            (attribution, direction)
        }

        pub fn resolve_ethernet(
            &mut self,
            frame: &[u8],
            direction: Option<PacketDirection>,
            local_ips: &[IpAddr],
        ) -> (Option<ProcessAttribution>, Option<PacketDirection>) {
            let Some(tuple) = extract_frame_flow_tuple(frame) else {
                let effective_dir = direction.or_else(|| {
                    extract_ethernet_ip_addrs(frame)
                        .and_then(|(src, dst)| infer_ip_direction(local_ips, src, dst))
                });
                return (None, effective_dir);
            };
            let effective_dir =
                direction.or_else(|| infer_ip_direction(local_ips, tuple.src_ip, tuple.dst_ip));
            let attribution = self.resolve_tuple(&tuple, effective_dir);
            (attribution, effective_dir)
        }

        fn resolve_tuple(
            &mut self,
            tuple: &FrameFlowTuple,
            direction: Option<PacketDirection>,
        ) -> Option<ProcessAttribution> {
            let table = self.refresher.snapshot();
            let resolved = table.resolve_tuple(tuple, direction);
            let now = Instant::now();
            let key = canonical_flow_key(tuple);
            if let Some(attr) = resolved {
                if let Some(ref identity) = attr.process {
                    if self.recent.len() >= PROCESS_RECENT_MAX_ENTRIES
                        && !self.recent.contains_key(&key)
                    {
                        self.recent.retain(|_, (ts, _)| {
                            now.saturating_duration_since(*ts) <= PROCESS_RECENT_TTL
                        });
                        if self.recent.len() >= PROCESS_RECENT_MAX_ENTRIES {
                            self.recent.clear();
                        }
                    }
                    self.recent.insert(key, (now, identity.clone()));
                }
                return Some(attr);
            }

            let expired = match self.recent.get(&key) {
                Some((seen, identity))
                    if now.saturating_duration_since(*seen) <= PROCESS_RECENT_TTL =>
                {
                    return Some(ProcessAttribution {
                        process: Some(identity.clone()),
                        effective_process: None,
                    });
                }
                Some(_) => true,
                None => false,
            };
            if expired {
                self.recent.remove(&key);
            }
            self.refresher.nudge(now);
            None
        }

        /// Request a rate-limited asynchronous refresh of the socket-to-PID table.
        pub fn refresh(&mut self) {
            self.refresher.nudge(Instant::now());
        }
    }

    fn list_local_ipv4_addrs() -> Vec<IpAddr> {
        let Ok((aligned_buf, valid_bytes)) = fetch_aligned_u32_table(|buf, size| {
            let ptr = match buf {
                Some(words) => words.as_mut_ptr().cast::<u8>(),
                None => ptr::null_mut(),
            };
            unsafe { sys::GetIpAddrTable(ptr, size, 0) }
        }) else {
            return Vec::new();
        };
        if valid_bytes < 4 || aligned_buf.is_empty() {
            return Vec::new();
        }
        let buf =
            unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), valid_bytes) };
        let count = aligned_buf[0] as usize;
        let row_size = mem::size_of::<sys::MibIpAddrRow>();
        let mut out = Vec::new();
        for i in 0..count {
            let Some(offset) = i.checked_mul(row_size).and_then(|v| v.checked_add(4)) else {
                break;
            };
            if offset + row_size > buf.len() {
                break;
            }
            let row = unsafe {
                ptr::read_unaligned(buf.as_ptr().add(offset).cast::<sys::MibIpAddrRow>())
            };
            if row.w_type & (sys::MIB_IPADDR_DISCONNECTED | sys::MIB_IPADDR_DELETED) != 0 {
                continue;
            }
            let ip = Ipv4Addr::from(row.dw_addr.to_ne_bytes());
            if ip.is_unspecified() || ip.is_loopback() {
                continue;
            }
            let addr = IpAddr::V4(ip);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
        out
    }

    struct WsaGuard;
    impl WsaGuard {
        fn init() -> Result<Self, CaptureError> {
            let mut data = sys::WsaData { _opaque: [0; 64] };
            let status = unsafe { sys::WSAStartup(0x0202, &mut data) };
            if status != 0 {
                let (kind, msg) = classify_winsock_error(status);
                return Err(CaptureError::new(kind, msg));
            }
            Ok(Self)
        }
    }
    impl Drop for WsaGuard {
        fn drop(&mut self) {
            unsafe {
                sys::WSACleanup();
            }
        }
    }

    struct RawSocket {
        handle: sys::Socket,
        _wsa: WsaGuard,
    }
    impl RawSocket {
        fn open(ip: Ipv4Addr) -> Result<Self, CaptureError> {
            validate_raw_socket_ipv4(ip)?;
            let wsa = WsaGuard::init()?;
            let handle = unsafe {
                sys::WSASocketW(
                    sys::AF_INET,
                    sys::SOCK_RAW,
                    sys::IPPROTO_IP,
                    ptr::null_mut(),
                    0,
                    0,
                )
            };
            if handle == sys::INVALID_SOCKET {
                let (kind, msg) = classify_winsock_error(unsafe { sys::WSAGetLastError() });
                return Err(CaptureError::new(kind, msg));
            }
            let socket = Self { handle, _wsa: wsa };

            let addr = sys::SockAddrIn {
                sin_family: sys::AF_INET as u16,
                sin_port: 0,
                sin_addr: u32::from_ne_bytes(ip.octets()),
                sin_zero: [0; 8],
            };
            if unsafe {
                sys::bind(
                    socket.handle,
                    &addr,
                    mem::size_of::<sys::SockAddrIn>() as i32,
                )
            } == sys::SOCKET_ERROR
            {
                let (kind, msg) = classify_winsock_error(unsafe { sys::WSAGetLastError() });
                return Err(CaptureError::new(kind, msg));
            }

            let timeout_ms = SOCKET_RECV_TIMEOUT_MS;
            if unsafe {
                sys::setsockopt(
                    socket.handle,
                    sys::SOL_SOCKET,
                    sys::SO_RCVTIMEO,
                    (&timeout_ms as *const u32).cast::<c_void>(),
                    mem::size_of::<u32>() as i32,
                )
            } == sys::SOCKET_ERROR
            {
                let (kind, msg) = classify_winsock_error(unsafe { sys::WSAGetLastError() });
                return Err(CaptureError::new(kind, msg));
            }

            // Best-effort receive buffer sizing to absorb short bursts.
            let rcvbuf = SOCKET_RECV_BUFFER_BYTES;
            unsafe {
                sys::setsockopt(
                    socket.handle,
                    sys::SOL_SOCKET,
                    sys::SO_RCVBUF,
                    (&rcvbuf as *const i32).cast::<c_void>(),
                    mem::size_of::<i32>() as i32,
                );
            }

            let mut rcvall = sys::RCVALL_ON;
            let mut bytes_returned = 0u32;
            if unsafe {
                sys::WSAIoctl(
                    socket.handle,
                    sys::SIO_RCVALL,
                    (&mut rcvall as *mut u32).cast::<c_void>(),
                    mem::size_of::<u32>() as u32,
                    ptr::null_mut(),
                    0,
                    &mut bytes_returned,
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            } == sys::SOCKET_ERROR
            {
                let (kind, msg) = classify_winsock_error(unsafe { sys::WSAGetLastError() });
                return Err(CaptureError::new(kind, msg));
            }

            Ok(socket)
        }
    }
    impl Drop for RawSocket {
        fn drop(&mut self) {
            unsafe {
                sys::closesocket(self.handle);
            }
        }
    }

    fn adapter_description_and_mac(if_index: u32) -> (String, Option<String>) {
        let mut row: sys::MibIfRow = unsafe { mem::zeroed() };
        row.dw_index = if_index;
        if unsafe { sys::GetIfEntry(&mut row) } != 0 {
            return ("IPv4 适配器".into(), None);
        }
        let desc_len = (row.dw_descr_len as usize).min(row.b_descr.len());
        let raw_desc = &row.b_descr[..desc_len];
        let trimmed_len = raw_desc
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_desc.len());
        let name = decode_ansi_bytes(&raw_desc[..trimmed_len])
            .trim()
            .to_owned();
        let name = if name.is_empty() {
            "IPv4 适配器".into()
        } else {
            name
        };
        let mac = if row.dw_phys_addr_len == 6 {
            Some(format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                row.b_phys_addr[0],
                row.b_phys_addr[1],
                row.b_phys_addr[2],
                row.b_phys_addr[3],
                row.b_phys_addr[4],
                row.b_phys_addr[5]
            ))
        } else {
            None
        };
        (name, mac)
    }

    /// Enumerate active Windows IPv4 adapter addresses selectable for `SIO_RCVALL` live capture.
    pub fn list_raw_interfaces() -> Result<Vec<WindowsInterface>, CaptureError> {
        let (aligned_buf, valid_bytes) = fetch_aligned_u32_table(|buf, size| {
            let ptr = match buf {
                Some(words) => words.as_mut_ptr().cast::<u8>(),
                None => ptr::null_mut(),
            };
            unsafe { sys::GetIpAddrTable(ptr, size, 1) }
        })
        .map_err(|status| {
            CaptureError::new(
                ErrorKind::Unavailable,
                format!("读取 Windows IPv4 适配器表失败（错误码 {status}）。"),
            )
        })?;
        if valid_bytes < 4 || aligned_buf.is_empty() {
            return Ok(Vec::new());
        }
        let buf =
            unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), valid_bytes) };
        let count = aligned_buf[0] as usize;
        let row_size = mem::size_of::<sys::MibIpAddrRow>();
        let mut out = Vec::new();
        for i in 0..count {
            let offset = 4 + i * row_size;
            if offset + row_size > buf.len() {
                break;
            }
            let row = unsafe {
                ptr::read_unaligned(buf.as_ptr().add(offset).cast::<sys::MibIpAddrRow>())
            };
            if row.w_type & (sys::MIB_IPADDR_DISCONNECTED | sys::MIB_IPADDR_DELETED) != 0 {
                continue;
            }
            let ip = Ipv4Addr::from(row.dw_addr.to_ne_bytes());
            if ip.is_unspecified() || ip.is_loopback() {
                continue;
            }
            let id = format!("raw:{ip}");
            if out
                .iter()
                .any(|existing: &WindowsInterface| existing.id == id)
            {
                continue;
            }
            let (name, mac) = adapter_description_and_mac(row.dw_index);
            out.push(WindowsInterface {
                id,
                backend: WindowsBackendKind::RawSocket,
                name,
                mac,
            });
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// Return only adapters selectable through independent Packet Monitor sessions.
    pub fn list_pktmon_components()->Result<Vec<PktmonComponent>,CaptureError>{
        monitor::list()
    }

    /// List both driverless `raw:<ip>` (real-time L3) and `pktmon:<id>` (full L2 Ethernet) interfaces.
    pub fn list_interfaces() -> Result<Vec<WindowsInterface>, CaptureError> {
        let mut items = list_raw_interfaces().unwrap_or_default();
        if let Ok(components) = list_pktmon_components() {
            for comp in components {
                items.push(WindowsInterface {
                    id: format!("pktmon:{}", comp.id),
                    backend: WindowsBackendKind::Pktmon,
                    name: format!("{} [以太网实时]", comp.name),
                    mac: (!comp.mac.is_empty()).then_some(comp.mac),
                });
            }
        }
        if items.is_empty() {
            return Err(CaptureError::new(
                ErrorKind::Unavailable,
                "未发现可用的 Windows 网络接口（SIO_RCVALL 与 pktmon 均为空）。",
            ));
        }
        Ok(items)
    }

    struct Progress {
        stop: AtomicBool,
        state: Mutex<State>,
        decoded: AtomicU64,
        queue_dropped: AtomicU64,
        stream_missed: AtomicU64,
        rejected: AtomicU64,
        stop_wake: Mutex<Option<SyncSender<Option<ObservedFrame>>>>,
        worker_done: Mutex<bool>,
        worker_done_cv: Condvar,
    }

    impl Progress {
        fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
            self.state.lock().unwrap_or_else(|e| e.into_inner())
        }

        fn set_stop_wake(&self, tx: Option<SyncSender<Option<ObservedFrame>>>) {
            *self.stop_wake.lock().unwrap_or_else(|e| e.into_inner()) = tx;
        }

        fn wake_stop(&self) {
            if let Some(tx) = self
                .stop_wake
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                let _ = tx.try_send(None);
            }
        }

        fn mark_worker_done(&self) {
            *self.worker_done.lock().unwrap_or_else(|e| e.into_inner()) = true;
            self.worker_done_cv.notify_all();
        }

        fn wait_worker_done(&self, timeout: Duration) -> bool {
            let deadline = Instant::now() + timeout;
            let mut done = self.worker_done.lock().unwrap_or_else(|e| e.into_inner());
            while !*done {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    return false;
                };
                if remaining.is_zero() {
                    return false;
                }
                let (guard, result) = self
                    .worker_done_cv
                    .wait_timeout(done, remaining)
                    .unwrap_or_else(|e| e.into_inner());
                done = guard;
                if result.timed_out() {
                    return *done;
                }
            }
            true
        }
    }

    /// Both Windows adapters have the same lifecycle. The agent uses only
    /// the IPv4 adapter and does not activate Packet Monitor automatically.
    pub struct WindowsLiveCapture {
        selected: WindowsInterfaceId,
        rx: Option<Receiver<ObservedFrame>>,
        queued_bytes: Arc<AtomicUsize>,
        progress: Arc<Progress>,
        worker: Option<thread::JoinHandle<()>>,
    }
    pub type WindowsRawCapture = WindowsLiveCapture;
    impl WindowsLiveCapture {
        pub fn start(ip: Ipv4Addr, filter: &str) -> Result<Self, CaptureError> {
            Self::start_interface(WindowsInterfaceId::Raw(ip), filter, true)
        }
        pub fn start_interface(
            selected: WindowsInterfaceId,
            filter: &str,
            attribution: bool,
        ) -> Result<Self, CaptureError> {
            if !filter.trim().is_empty() {
                return Err(CaptureError::new(
                    ErrorKind::InvalidInput,
                    "Windows 不支持采集前的 BPF 条件，请清空条件后在工作台筛选。",
                ));
            }
            let socket = match selected {
                WindowsInterfaceId::Raw(ip) => Some((RawSocket::open(ip)?, ip)),
                WindowsInterfaceId::Pktmon(0) => {
                    return Err(CaptureError::new(
                        ErrorKind::InvalidInput,
                        "请重新选择网卡。",
                    ));
                }
                WindowsInterfaceId::Pktmon(_) => None,
            };
            let (tx, rx) = mpsc::sync_channel(QUEUE_CAPACITY);
            let queued_bytes = Arc::new(AtomicUsize::new(0));
            let bg_bytes = queued_bytes.clone();
            let progress = Arc::new(Progress {
                stop: AtomicBool::new(false),
                state: Mutex::new(if socket.is_some() {
                    State::Running
                } else {
                    State::Starting
                }),
                decoded: AtomicU64::new(0),
                queue_dropped: AtomicU64::new(0),
                stream_missed: AtomicU64::new(0),
                rejected: AtomicU64::new(0),
                stop_wake: Mutex::new(None),
                worker_done: Mutex::new(false),
                worker_done_cv: Condvar::new(),
            });
            let bg = progress.clone();
            let worker = thread::Builder::new()
                .name("windows-capture".into())
                .spawn(move || {
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        if let Some((raw, ip)) = socket {
                            raw_read_loop(raw, ip, &bg, &tx, &bg_bytes, attribution)
                        } else if let WindowsInterfaceId::Pktmon(id) = selected {
                            monitor::run(id, attribution, &bg, &tx, &bg_bytes)
                        } else {
                            unreachable!()
                        }
                    }))
                    .unwrap_or_else(|_| {
                        Outcome::Failed(CaptureError::new(
                            ErrorKind::Stream,
                            "Windows 采集线程已中断。",
                        ))
                    });
                    *bg.lock_state() = State::Finished(outcome);
                    bg.mark_worker_done();
                })
                .map_err(|e| CaptureError::new(ErrorKind::Unavailable, e.to_string()))?;
            Ok(Self {
                selected,
                rx: Some(rx),
                queued_bytes,
                progress,
                worker: Some(worker),
            })
        }
        pub fn stop(&self) {
            {
                let mut state = self.progress.lock_state();
                if !matches!(*state, State::Finished(_)) {
                    self.progress.stop.store(true, Ordering::Release);
                    *state = State::Stopping;
                }
            }
            self.progress.wake_stop();
        }

        pub fn drain_observed(&self, max: usize) -> Vec<ObservedFrame> {
            let Some(rx) = &self.rx else {
                return Vec::new();
            };
            rx.try_iter()
                .take(max)
                .map(|frame| {
                    self.queued_bytes
                        .fetch_sub(frame.observation.data.capacity(), Ordering::AcqRel);
                    frame
                })
                .collect()
        }

        pub fn drain(&self, max: usize) -> Vec<Observation> {
            self.drain_observed(max)
                .into_iter()
                .map(|frame| frame.observation)
                .collect()
        }

        pub fn state(&self) -> State {
            self.progress.lock_state().clone()
        }

        pub fn stats(&self) -> Stats {
            Stats {
                decoded: self.progress.decoded.load(Ordering::Relaxed),
                queue_dropped: self.progress.queue_dropped.load(Ordering::Relaxed),
                kernel_dropped: None,
                stream_missed:self.progress.stream_missed.load(Ordering::Relaxed),
                rejected:self.progress.rejected.load(Ordering::Relaxed),
            }
        }
        pub fn source(&self) -> SourceMetadata {
            match self.selected {
                WindowsInterfaceId::Raw(ip)=>SourceMetadata {
                    backend: RAW_SOCKET_BACKEND.to_owned(),
                    interface: Some(format!("raw:{ip}")),
                    clock: Some("Windows GetSystemTimePreciseAsFileTime (UTC, 100ns)".to_owned()),
                },
                WindowsInterfaceId::Pktmon(id)=>SourceMetadata {
                    backend:"Windows Packet Monitor · Ethernet (9000 B limit)".into(),
                    interface:Some(format!("pktmon:{id}")),
                    clock:Some("Windows Packet Monitor KeQuerySystemTime (UTC, 100ns)".into()),
                }
            }
        }
    }
    impl Drop for WindowsLiveCapture {
        fn drop(&mut self) {
            self.stop();
            // Drop the UI receiver first so the worker skips draining discarded
            // frames and tears down its kernel PktMon Session / RawSocket immediately.
            let _ = self.rx.take();
            if let Some(worker) = self.worker.take() {
                const DROP_JOIN_TIMEOUT: Duration = Duration::from_millis(500);
                if self.progress.wait_worker_done(DROP_JOIN_TIMEOUT) || worker.is_finished() {
                    let _ = worker.join();
                }
            }
        }
    }

    fn reserve_bytes(bytes: &AtomicUsize, weight: usize, limit: usize) -> bool {
        let mut current = bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(weight).filter(|next| *next <= limit) else {
                return false;
            };
            match bytes.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn raw_read_loop(
        socket: RawSocket,
        local_ip: Ipv4Addr,
        progress: &Progress,
        tx: &SyncSender<ObservedFrame>,
        queued_bytes: &AtomicUsize,
        attribution: bool,
    ) -> Outcome {
        let mut buf = vec![0u8; RAW_RECV_BUFFER_LEN];
        let mut resolver = attribution.then(WindowsProcessResolver::new);
        let local_ips = [IpAddr::V4(local_ip)];
        loop {
            if progress.stop.load(Ordering::Acquire) {
                return Outcome::UserStopped;
            }
            let received =
                unsafe { sys::recv(socket.handle, buf.as_mut_ptr(), buf.len() as i32, 0) };
            if received == sys::SOCKET_ERROR {
                let code = unsafe { sys::WSAGetLastError() };
                match classify_raw_recv_error(code) {
                    RawRecvErrorAction::Retry => continue,
                    RawRecvErrorAction::RejectAndContinue => {
                        progress.rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    RawRecvErrorAction::Fail => {}
                }
                if progress.stop.load(Ordering::Acquire) {
                    return Outcome::UserStopped;
                }
                let (kind, msg) = classify_winsock_error(code);
                return Outcome::Failed(CaptureError::new(kind, msg));
            }
            if received <= 0 {
                continue;
            }
            let mut ft = sys::FileTime {
                dw_low_date_time: 0,
                dw_high_date_time: 0,
            };
            unsafe {
                sys::GetSystemTimePreciseAsFileTime(&mut ft);
            }
            let unix_ns = filetime_to_unix_ns(ft.dw_low_date_time, ft.dw_high_date_time);
            let slice = &buf[..received as usize];
            let Some(lengths) = raw_ipv4_packet_lengths(slice) else {
                continue;
            };
            let payload = &slice[..lengths.captured_len];
            let (attribution, direction) = match resolver.as_mut(){
                Some(r)=>r.resolve_raw(payload,&local_ips),
                None=>(None,extract_raw_ip_addrs(payload).and_then(|(a,b)|infer_ip_direction(&local_ips,a,b))),
            };
            let observation = Observation {
                timestamp_ticks: unix_ns,
                ticks_per_second: unix_ns.map(|_| 1_000_000_000),
                timestamp_offset_seconds: unix_ns.map(|_| 0),
                interface_id: 0,
                section: 0,
                linktype: LINKTYPE_RAW,
                original_len: lengths.original_len,
                data: payload.to_vec(),
            };
            progress.decoded.fetch_add(1,Ordering::Relaxed);
            let observed=ObservedFrame{observation,attribution,direction};
            if !monitor::submit(observed,tx,queued_bytes,progress){return Outcome::UserStopped}
        }
    }
}

#[cfg(target_os = "windows")]
pub use native::{
    list_interfaces, list_pktmon_components, list_raw_interfaces, WindowsLiveCapture,
    WindowsProcessResolver, WindowsRawCapture,
};

#[cfg(test)]
mod tests {
    use super::windows_parse::*;
    use super::{ErrorKind, WindowsBackendKind, WindowsInterface};
    use std::net::Ipv4Addr;

    #[test]
    fn pktmon_streaming_enforces_frame_and_byte_caps_and_propagates_sink_errors() {
        use super::{
            stream_pktmon_batches, CaptureError, PKTMON_BATCH_MAX_BYTES, PKTMON_BATCH_MAX_FRAMES,
        };
        use crate::FileCaptureStream;
        use std::io::Cursor;

        let fixture = |count: usize, size: usize| {
            let mut capture = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
            capture.extend([0; 8]);
            capture.extend((size as u32).to_le_bytes());
            capture.extend(1u32.to_le_bytes());
            for id in 0..count {
                capture.extend((id as u32).to_le_bytes());
                capture.extend(0u32.to_le_bytes());
                capture.extend((size as u32).to_le_bytes());
                capture.extend((size as u32).to_le_bytes());
                capture.resize(capture.len() + size, 0);
            }
            FileCaptureStream::new(Cursor::new(capture)).unwrap()
        };
        for (count, size, first_len) in [
            (PKTMON_BATCH_MAX_FRAMES + 1, 1, PKTMON_BATCH_MAX_FRAMES),
            (3, PKTMON_BATCH_MAX_BYTES / 2, 2),
        ] {
            let mut stream = fixture(count, size);
            let mut received = 0;
            let mut batch_sizes = Vec::new();
            stream_pktmon_batches(
                &mut stream,
                |_| {},
                |batch| {
                    batch_sizes.push(batch.len());
                    assert!(
                        batch
                            .iter()
                            .map(|f| f.observation.data.len())
                            .sum::<usize>()
                            <= PKTMON_BATCH_MAX_BYTES
                    );
                    for frame in batch {
                        assert_eq!(
                            frame.observation.timestamp_ticks,
                            Some(received * 1_000_000)
                        );
                        received += 1;
                    }
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(batch_sizes, [first_len, 1]);
            assert_eq!(received as usize, count);
        }
        let mut stream = fixture(PKTMON_BATCH_MAX_FRAMES + 1, 1);
        let error = stream_pktmon_batches(
            &mut stream,
            |_| {},
            |_| Err(CaptureError::new(ErrorKind::Cancelled, "sink cancelled")),
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Cancelled);
    }

    #[test]
    fn parse_pktmon_comp_list_handles_english_chinese_multiline_and_ignores_noise() {
        let english = "\
Network Adapters:
    1: 00-15-5D-01-23-45 - Microsoft Hyper-V Network Adapter
        3: NdisImPlatformMp
        4: vms_pp
        12: Psched (QoS Packet Scheduler)
    2: a4-bb-6d-11-22-33 - Intel(R) Wi-Fi 6 AX201 160MHz
        18: vwififlt
        19: NdisCap
Other Components:
    25: TCPIP
    26: HTTP
";
        let comps = parse_pktmon_comp_list(english);
        assert_eq!(
            comps,
            vec![
                PktmonComponent {
                    id: 1,
                    mac: "00:15:5D:01:23:45".into(),
                    name: "Microsoft Hyper-V Network Adapter".into(),
                },
                PktmonComponent {
                    id: 2,
                    mac: "A4:BB:6D:11:22:33".into(),
                    name: "Intel(R) Wi-Fi 6 AX201 160MHz".into(),
                },
            ]
        );

        let chinese_and_multiline = "\
网络适配器:
    7: 14-AB-C5-99-88-77 - Realtek Gaming 2.5GbE Family Controller
        9: Psched
    12: 10:20:30:40:50:60
        名称: USB 千兆以太网卡
    ID: 15, MAC: AA-BB-CC-DD-EE-FF, Name: Killer E3100G 2.5 Gigabit
其他组件:
    30: TCPIP
";
        let comps = parse_pktmon_comp_list(chinese_and_multiline);
        assert_eq!(
            comps,
            vec![
                PktmonComponent {
                    id: 7,
                    mac: "14:AB:C5:99:88:77".into(),
                    name: "Realtek Gaming 2.5GbE Family Controller".into(),
                },
                PktmonComponent {
                    id: 12,
                    mac: "10:20:30:40:50:60".into(),
                    name: "USB 千兆以太网卡".into(),
                },
                PktmonComponent {
                    id: 15,
                    mac: "AA:BB:CC:DD:EE:FF".into(),
                    name: "Killer E3100G 2.5 Gigabit".into(),
                },
            ]
        );

        let tabular = "\
Id  Name                                 MAC Address        Driver
--  ----                                 -----------        ------
4   Intel(R) Ethernet Controller I225-V  D8-5E-D3-01-02-03  e2f.sys
";
        let comps = parse_pktmon_comp_list(tabular);
        assert_eq!(
            comps,
            vec![PktmonComponent {
                id: 4,
                mac: "D8:5E:D3:01:02:03".into(),
                name: "Intel(R) Ethernet Controller I225-V".into(),
            }]
        );
    }

    #[test]
    fn filetime_to_unix_ns_converts_epoch_precision_and_rejects_pre_1970() {
        // Exact Unix epoch: 1970-01-01T00:00:00Z
        let low = (WINDOWS_EPOCH_DIFF_100NS & 0xFFFF_FFFF) as u32;
        let high = (WINDOWS_EPOCH_DIFF_100NS >> 32) as u32;
        assert_eq!(filetime_to_unix_ns(low, high), Some(0));

        // 1 second + 123_456_700 ns after Unix epoch
        let ticks = WINDOWS_EPOCH_DIFF_100NS + 10_000_000 + 1_234_567;
        assert_eq!(
            filetime_to_unix_ns((ticks & 0xFFFF_FFFF) as u32, (ticks >> 32) as u32),
            Some(1_123_456_700)
        );

        // Pre-1970 timestamps return None instead of underflowing.
        assert_eq!(filetime_to_unix_ns(0, 0), None);
        let pre = WINDOWS_EPOCH_DIFF_100NS - 1;
        assert_eq!(
            filetime_to_unix_ns((pre & 0xFFFF_FFFF) as u32, (pre >> 32) as u32),
            None
        );

        // Extreme far-future timestamp that overflows u64 nanoseconds returns None.
        assert_eq!(filetime_to_unix_ns(u32::MAX, u32::MAX), None);
    }

    #[test]
    fn raw_ipv4_packet_lengths_detects_truncation_and_preserves_invariants() {
        assert_eq!(raw_ipv4_packet_lengths(&[]), None);

        // Normal 40-byte IPv4 packet (version=4, IHL=5 -> 20 bytes, total_len=40).
        let mut normal = vec![0u8; 40];
        normal[0] = 0x45;
        normal[2..4].copy_from_slice(&40u16.to_be_bytes());
        assert_eq!(
            raw_ipv4_packet_lengths(&normal),
            Some(RawPacketLengths {
                captured_len: 40,
                original_len: 40,
                truncated: false,
            })
        );

        // Truncated IPv4 packet: declared total_len=1500, only 64 bytes received.
        let mut truncated = vec![0u8; 64];
        truncated[0] = 0x45;
        truncated[2..4].copy_from_slice(&1500u16.to_be_bytes());
        assert_eq!(
            raw_ipv4_packet_lengths(&truncated),
            Some(RawPacketLengths {
                captured_len: 64,
                original_len: 1500,
                truncated: true,
            })
        );

        // Outbound TSO packet with declared total_len=0 must keep received length honestly.
        let mut tso = vec![0u8; 2920];
        tso[0] = 0x45;
        tso[2..4].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            raw_ipv4_packet_lengths(&tso),
            Some(RawPacketLengths {
                captured_len: 2920,
                original_len: 2920,
                truncated: false,
            })
        );

        // Received longer than declared total_len keeps all received bytes (never violates data.len() <= original_len).
        let mut padded = vec![0u8; 60];
        padded[0] = 0x45;
        padded[2..4].copy_from_slice(&40u16.to_be_bytes());
        assert_eq!(
            raw_ipv4_packet_lengths(&padded),
            Some(RawPacketLengths {
                captured_len: 60,
                original_len: 60,
                truncated: false,
            })
        );
    }

    #[test]
    fn windows_interface_id_parsing_and_command_builders_validate_inputs() {
        assert_eq!(
            parse_windows_interface_id("raw:192.168.1.10").unwrap(),
            WindowsInterfaceId::Raw(Ipv4Addr::new(192, 168, 1, 10))
        );
        assert_eq!(
            parse_windows_interface_id("raw:127.0.0.1").unwrap(),
            WindowsInterfaceId::Raw(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            parse_windows_interface_id("pktmon:12").unwrap(),
            WindowsInterfaceId::Pktmon(12)
        );

        let entry = WindowsInterface {
            id: "raw:192.168.1.10".into(),
            backend: WindowsBackendKind::RawSocket,
            name: "Intel(R) Wi-Fi 6".into(),
            mac: None,
        };
        assert_eq!(
            extract_interface_id(&entry.display_entry()),
            "raw:192.168.1.10"
        );

        for invalid in [
            "",
            "en0",
            "raw:",
            "raw:0.0.0.0",
            "raw:not-an-ip",
            "raw:192.168.1.10 extra",
            "pktmon:",
            "pktmon:0",
            "pktmon:-1",
            "pktmon:abc",
            "pktmon:12;whoami",
        ] {
            assert!(
                parse_windows_interface_id(invalid).is_err(),
                "expected invalid interface id: {invalid:?}"
            );
        }

        assert_eq!(
            pktmon_start_args(12, r"C:\Temp\cap.etl"),
            vec![
                "start",
                "--capture",
                "--comp",
                "12",
                "--pkt-size",
                "0",
                "--log-mode",
                "circular",
                "--file-size",
                "256",
                "--file-name",
                r"C:\Temp\cap.etl",
            ]
        );
        assert_eq!(
            pktmon_etl2pcap_args(r"C:\Temp\cap.etl", r"C:\Temp\cap.pcapng"),
            vec![
                "etl2pcap",
                r"C:\Temp\cap.etl",
                "--out",
                r"C:\Temp\cap.pcapng",
            ]
        );
        assert_eq!(
            classify_pktmon_error("Access is denied. Run as administrator."),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            classify_pktmon_error("拒绝访问，需要管理员权限"),
            ErrorKind::PermissionDenied
        );
        assert_eq!(classify_winsock_error(10013).0, ErrorKind::PermissionDenied);
        let warning = pktmon_retention_warning();
        assert!(warning.contains("circular") && warning.contains("256 MB"));
    }

    #[test]
    fn fetch_aligned_u32_table_retries_on_insufficient_buffer_up_to_limit() {
        let mut calls = 0usize;
        let (buf, valid) = fetch_aligned_u32_table(|slot, size| {
            calls += 1;
            match slot {
                None => {
                    *size = 28;
                    ERROR_INSUFFICIENT_BUFFER
                }
                Some(words) => {
                    assert_eq!(words.as_ptr() as usize % std::mem::align_of::<u32>(), 0);
                    if calls <= 3 {
                        // Table grew concurrently twice before stabilizing.
                        *size = 28 + (calls as u32) * 24;
                        ERROR_INSUFFICIENT_BUFFER
                    } else {
                        words[0] = 2;
                        *size = 52;
                        0
                    }
                }
            }
        })
        .unwrap();
        assert_eq!(calls, 4);
        assert_eq!(valid, 52);
        assert_eq!(buf[0], 2);

        // Exceeding IP_ADDR_TABLE_MAX_ATTEMPTS returns ERROR_INSUFFICIENT_BUFFER.
        let mut attempts = 0usize;
        let err = fetch_aligned_u32_table(|slot, size| {
            if slot.is_some() {
                attempts += 1;
            }
            *size = (*size).saturating_add(24).max(28);
            ERROR_INSUFFICIENT_BUFFER
        })
        .unwrap_err();
        assert_eq!(err, ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(attempts, IP_ADDR_TABLE_MAX_ATTEMPTS);

        // Non-buffer errors abort immediately without retry.
        let mut non_buf_calls = 0usize;
        let err = fetch_aligned_u32_table(|_, _| {
            non_buf_calls += 1;
            5 // ERROR_ACCESS_DENIED
        })
        .unwrap_err();
        assert_eq!(err, 5);
        assert_eq!(non_buf_calls, 1);
    }

    #[test]
    fn pktmon_stop_failure_does_not_mark_stopped_or_delete_etl() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let stopped = AtomicBool::new(false);
        let mut converted = false;
        let mut cleaned = false;
        let err = run_pktmon_stop_and_convert::<(), _, _, _>(
            &stopped,
            || {
                Err(super::CaptureError::new(
                    ErrorKind::PermissionDenied,
                    "stop failed",
                ))
            },
            || {
                converted = true;
                Ok(())
            },
            || cleaned = true,
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::PermissionDenied);
        assert!(
            !stopped.load(Ordering::Acquire),
            "failed stop must leave stopped=false so Drop can still retry"
        );
        assert!(!converted, "conversion must not run if pktmon stop failed");
        assert!(!cleaned, "ETL must not be deleted if pktmon stop failed");

        // Confirmed stop marks stopped=true, but failed conversion retains the ETL.
        let stopped_ok = AtomicBool::new(false);
        let mut cleaned_ok = false;
        let conv_err = run_pktmon_stop_and_convert::<(), _, _, _>(
            &stopped_ok,
            || Ok(()),
            || {
                Err(super::CaptureError::new(
                    ErrorKind::Stream,
                    "etl2pcap failed",
                ))
            },
            || cleaned_ok = true,
        )
        .unwrap_err();
        assert_eq!(conv_err.kind, ErrorKind::Stream);
        assert!(stopped_ok.load(Ordering::Acquire));
        assert!(!cleaned_ok);

        let mut cleaned = false;
        let converted = run_pktmon_stop_and_convert(
            &AtomicBool::new(false),
            || Ok(()),
            || Ok("converted recording"),
            || cleaned = true,
        )
        .unwrap();
        assert_eq!(converted, "converted recording");
        assert!(cleaned);
    }

    #[test]
    fn extract_raw_ip_flow_tuple_handles_ipv4_ipv6_extensions_and_rejects_fragments_and_truncated()
    {
        use super::extract_raw_ip_flow_tuple;
        use crate::linux::FrameFlowTuple;
        use std::net::{IpAddr, Ipv6Addr};

        // Raw IPv4 TCP (IHL = 6 -> 24 bytes with 4 bytes options, total_len = 44).
        let mut v4_tcp = vec![0u8; 44];
        v4_tcp[0] = 0x46;
        v4_tcp[2..4].copy_from_slice(&44u16.to_be_bytes());
        v4_tcp[9] = 6;
        v4_tcp[12..16].copy_from_slice(&[192, 168, 1, 10]);
        v4_tcp[16..20].copy_from_slice(&[93, 184, 216, 34]);
        v4_tcp[24..26].copy_from_slice(&54321u16.to_be_bytes());
        v4_tcp[26..28].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(
            extract_raw_ip_flow_tuple(&v4_tcp),
            Some(FrameFlowTuple {
                proto: 6,
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                src_port: 54321,
                dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                dst_port: 443,
            })
        );

        // Raw IPv4 outbound TSO packet with total_len == 0 still extracts 5-tuple.
        let mut v4_tso = v4_tcp.clone();
        v4_tso[2..4].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            extract_raw_ip_flow_tuple(&v4_tso),
            extract_raw_ip_flow_tuple(&v4_tcp)
        );

        // Raw IPv4 UDP.
        let mut v4_udp = vec![0u8; 28];
        v4_udp[0] = 0x45;
        v4_udp[2..4].copy_from_slice(&28u16.to_be_bytes());
        v4_udp[9] = 17;
        v4_udp[12..16].copy_from_slice(&[10, 0, 0, 5]);
        v4_udp[16..20].copy_from_slice(&[8, 8, 8, 8]);
        v4_udp[20..22].copy_from_slice(&60000u16.to_be_bytes());
        v4_udp[22..24].copy_from_slice(&53u16.to_be_bytes());
        assert_eq!(
            extract_raw_ip_flow_tuple(&v4_udp),
            Some(FrameFlowTuple {
                proto: 17,
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                src_port: 60000,
                dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                dst_port: 53,
            })
        );

        // Non-initial IPv4 fragment -> None.
        let mut v4_frag = v4_udp.clone();
        v4_frag[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
        assert_eq!(extract_raw_ip_flow_tuple(&v4_frag), None);

        // Truncated before L4 ports -> None.
        assert_eq!(extract_raw_ip_flow_tuple(&v4_udp[..22]), None);
        assert_eq!(extract_raw_ip_flow_tuple(&[]), None);

        // Non-TCP/UDP (ICMPv4 = 1) -> None.
        let mut v4_icmp = v4_udp.clone();
        v4_icmp[9] = 1;
        assert_eq!(extract_raw_ip_flow_tuple(&v4_icmp), None);

        // Raw IPv6 with Hop-by-Hop (0) + initial Fragment (44) + TCP (6).
        let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst_v6: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let mut v6 = vec![0u8; 40 + 8 + 8 + 20];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&(8u16 + 8 + 20).to_be_bytes());
        v6[6] = 0; // Hop-by-Hop
        v6[8..24].copy_from_slice(&src_v6.octets());
        v6[24..40].copy_from_slice(&dst_v6.octets());
        // Hop-by-Hop (8 bytes) -> next = Fragment (44)
        v6[40] = 44;
        v6[41] = 0;
        // Fragment (8 bytes, offset = 0, M = 1) -> next = TCP (6)
        v6[48] = 6;
        v6[50..52].copy_from_slice(&0x0001u16.to_be_bytes());
        // TCP ports at offset 56
        v6[56..58].copy_from_slice(&49152u16.to_be_bytes());
        v6[58..60].copy_from_slice(&8443u16.to_be_bytes());
        assert_eq!(
            extract_raw_ip_flow_tuple(&v6),
            Some(FrameFlowTuple {
                proto: 6,
                src_ip: IpAddr::V6(src_v6),
                src_port: 49152,
                dst_ip: IpAddr::V6(dst_v6),
                dst_port: 8443,
            })
        );

        // Non-initial IPv6 fragment (offset = 1 -> bits 0x0008) -> None.
        let mut v6_non_initial = v6.clone();
        v6_non_initial[50..52].copy_from_slice(&0x0008u16.to_be_bytes());
        assert_eq!(extract_raw_ip_flow_tuple(&v6_non_initial), None);

        // Truncated IPv6 before L4 ports -> None.
        assert_eq!(extract_raw_ip_flow_tuple(&v6[..58]), None);
    }

    #[test]
    fn infer_ip_direction_handles_outbound_inbound_loopback_both_and_neither() {
        use super::infer_ip_direction;
        use crate::PacketDirection;
        use std::net::{IpAddr, Ipv6Addr};

        let local_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let local_v4_alt = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let local_v6 = IpAddr::V6("2001:db8::10".parse().unwrap());
        let remote_v4 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let remote_v4_b = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let remote_v6 = IpAddr::V6("2001:db8::99".parse().unwrap());
        let locals = [local_v4, local_v4_alt, local_v6];

        assert_eq!(
            infer_ip_direction(&locals, local_v4, remote_v4),
            Some(PacketDirection::Outbound)
        );
        assert_eq!(
            infer_ip_direction(&locals, remote_v4, local_v4),
            Some(PacketDirection::Inbound)
        );
        assert_eq!(
            infer_ip_direction(&locals, local_v6, remote_v6),
            Some(PacketDirection::Outbound)
        );
        assert_eq!(
            infer_ip_direction(&locals, remote_v6, local_v6),
            Some(PacketDirection::Inbound)
        );

        // IPv4-mapped IPv6 matches local IPv4.
        let mapped_local = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 10).to_ipv6_mapped());
        assert_eq!(
            infer_ip_direction(&locals, mapped_local, remote_v4),
            Some(PacketDirection::Outbound)
        );

        // Loopback, both-local, and neither-local return None.
        let lo_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let lo_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let lo_mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        assert_eq!(infer_ip_direction(&[lo_v4], lo_v4, remote_v4), None);
        assert_eq!(infer_ip_direction(&[lo_v4], lo_v4, lo_v4), None);
        assert_eq!(infer_ip_direction(&[lo_v6], lo_v6, remote_v6), None);
        assert_eq!(infer_ip_direction(&locals, lo_mapped, local_v4), None);
        assert_eq!(infer_ip_direction(&locals, local_v4, local_v4_alt), None);
        assert_eq!(infer_ip_direction(&locals, remote_v4, remote_v4_b), None);
    }

    #[test]
    fn windows_process_table_resolves_exact_v4_v6_mapped_dual_stack_and_orientation_preference() {
        use super::{WindowsProcessTable, WindowsSocketEntry};
        use crate::linux::FrameFlowTuple;
        use crate::pktap::{ProcessAttribution, ProcessIdentity};
        use crate::PacketDirection;
        use std::collections::HashMap;
        use std::net::{IpAddr, Ipv6Addr};

        let local_v4 = Ipv4Addr::new(192, 168, 1, 10);
        let remote_v4 = Ipv4Addr::new(93, 184, 216, 34);
        let local_v6: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let remote_v6: Ipv6Addr = "2001:db8::20".parse().unwrap();

        let entries = vec![
            // Exact IPv4 TCP connection (PID 1001 = chrome)
            WindowsSocketEntry {
                proto: 6,
                local_ip: IpAddr::V4(local_v4),
                local_port: 50001,
                remote_ip: IpAddr::V4(remote_v4),
                remote_port: 443,
                pid: 1001,
            },
            // Exact IPv6 TCP connection (PID 1002 = firefox)
            WindowsSocketEntry {
                proto: 6,
                local_ip: IpAddr::V6(local_v6),
                local_port: 50002,
                remote_ip: IpAddr::V6(remote_v6),
                remote_port: 443,
                pid: 1002,
            },
            // IPv4-mapped IPv6 socket (PID 1003 = msedge)
            WindowsSocketEntry {
                proto: 6,
                local_ip: IpAddr::V6(local_v4.to_ipv6_mapped()),
                local_port: 50003,
                remote_ip: IpAddr::V6(remote_v4.to_ipv6_mapped()),
                remote_port: 8443,
                pid: 1003,
            },
            // Dual-stack wildcard IPv6 UDP listener on port 5353 (PID 1004 = svchost)
            WindowsSocketEntry {
                proto: 17,
                local_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                local_port: 5353,
                remote_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                remote_port: 0,
                pid: 1004,
            },
            // Local-bound TCP listener on port 8080 (PID 1005 = nginx)
            WindowsSocketEntry {
                proto: 6,
                local_ip: IpAddr::V4(local_v4),
                local_port: 8080,
                remote_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                pid: 1005,
            },
            // Wildcard TCP listener on port 9000 (PID 1006 = wildcard_srv)
            WindowsSocketEntry {
                proto: 6,
                local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                local_port: 9000,
                remote_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                pid: 1006,
            },
            // Exact TCP connection on dst=9000 -> src=8080 to verify exact > local > wildcard
            WindowsSocketEntry {
                proto: 6,
                local_ip: IpAddr::V4(remote_v4),
                local_port: 9000,
                remote_ip: IpAddr::V4(local_v4),
                remote_port: 8080,
                pid: 1007,
            },
        ];

        let mut names = HashMap::new();
        names.insert(1001, "chrome".into());
        names.insert(1002, "firefox".into());
        names.insert(1003, "msedge".into());
        names.insert(1004, "svchost".into());
        names.insert(1005, "nginx".into());
        names.insert(1006, "wildcard_srv".into());
        names.insert(1007, "exact_client".into());

        let table = WindowsProcessTable::from_entries(&entries, &names);
        assert!(!table.is_empty());

        let attr = |pid: i32, name: &str| {
            Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: Some(pid),
                    name: Some(name.into()),
                }),
                effective_process: None,
            })
        };

        // 1. Exact IPv4 outbound & inbound.
        let v4_out = FrameFlowTuple {
            proto: 6,
            src_ip: IpAddr::V4(local_v4),
            src_port: 50001,
            dst_ip: IpAddr::V4(remote_v4),
            dst_port: 443,
        };
        assert_eq!(
            table.resolve_tuple(&v4_out, Some(PacketDirection::Outbound)),
            attr(1001, "chrome")
        );
        let v4_in = FrameFlowTuple {
            proto: 6,
            src_ip: IpAddr::V4(remote_v4),
            src_port: 443,
            dst_ip: IpAddr::V4(local_v4),
            dst_port: 50001,
        };
        assert_eq!(
            table.resolve_tuple(&v4_in, Some(PacketDirection::Inbound)),
            attr(1001, "chrome")
        );
        // Wrong direction does not falsely match exact v4 entry.
        assert_eq!(
            table.resolve_tuple(&v4_in, Some(PacketDirection::Outbound)),
            None
        );

        // 2. Exact IPv6.
        let v6_out = FrameFlowTuple {
            proto: 6,
            src_ip: IpAddr::V6(local_v6),
            src_port: 50002,
            dst_ip: IpAddr::V6(remote_v6),
            dst_port: 443,
        };
        assert_eq!(
            table.resolve_tuple(&v6_out, Some(PacketDirection::Outbound)),
            attr(1002, "firefox")
        );

        // 3. IPv4 packet matching IPv4-mapped IPv6 socket.
        let mapped_v4 = FrameFlowTuple {
            proto: 6,
            src_ip: IpAddr::V4(local_v4),
            src_port: 50003,
            dst_ip: IpAddr::V4(remote_v4),
            dst_port: 8443,
        };
        assert_eq!(
            table.resolve_tuple(&mapped_v4, Some(PacketDirection::Outbound)),
            attr(1003, "msedge")
        );

        // 4. Dual-stack IPv6 wildcard (`::`) serving an IPv4 UDP packet.
        let udp_v4 = FrameFlowTuple {
            proto: 17,
            src_ip: IpAddr::V4(local_v4),
            src_port: 5353,
            dst_ip: IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
            dst_port: 5353,
        };
        assert_eq!(
            table.resolve_tuple(&udp_v4, Some(PacketDirection::Outbound)),
            attr(1004, "svchost")
        );

        // 5. Unknown direction (`None`) prefers exact > local_ip_port > wildcard across orientations.
        let pref_exact = FrameFlowTuple {
            proto: 6,
            src_ip: IpAddr::V4(local_v4),
            src_port: 8080,
            dst_ip: IpAddr::V4(remote_v4),
            dst_port: 9000,
        };
        // Even though `src` matches `local_ip_port` (1005) and `dst` matches `wildcard` (1006),
        // the reverse orientation matches `exact` (1007), which MUST win!
        assert_eq!(
            table.resolve_tuple(&pref_exact, None),
            attr(1007, "exact_client")
        );

        // When no exact match exists, `local_ip_port` (1005) beats `wildcard` (1006).
        let pref_local = FrameFlowTuple {
            proto: 6,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            src_port: 9000,
            dst_ip: IpAddr::V4(local_v4),
            dst_port: 8080,
        };
        assert_eq!(table.resolve_tuple(&pref_local, None), attr(1005, "nginx"));
    }

    #[test]
    fn normalize_process_image_name_extracts_clean_display_names() {
        use super::normalize_process_image_name;

        assert_eq!(
            normalize_process_image_name(r"C:\Program Files\Chrome\chrome.exe"),
            Some("chrome".into())
        );
        assert_eq!(
            normalize_process_image_name(r"\Device\HarddiskVolume3\Windows\System32\msedge.EXE"),
            Some("msedge".into())
        );
        assert_eq!(
            normalize_process_image_name("foo/bar/firefox.exe"),
            Some("firefox".into())
        );
        assert_eq!(
            normalize_process_image_name(r"C:\工具\网络分析.exe"),
            Some("网络分析".into())
        );
        assert_eq!(
            normalize_process_image_name("System"),
            Some("System".into())
        );
        assert_eq!(
            normalize_process_image_name("System Idle"),
            Some("System Idle".into())
        );
        // Empty stem falls back to basename.
        assert_eq!(normalize_process_image_name(".exe"), Some(".exe".into()));
        assert_eq!(
            normalize_process_image_name(r"C:\dir\.EXE"),
            Some(".EXE".into())
        );
        // Trailing slash / empty inputs return None.
        assert_eq!(normalize_process_image_name(r"C:\Program Files\"), None);
        assert_eq!(normalize_process_image_name("/usr/bin/"), None);
        assert_eq!(normalize_process_image_name(""), None);
        assert_eq!(normalize_process_image_name("   \0 "), None);
    }

    #[test]
    fn resolve_pktmon_exe_path_uses_system_root_and_falls_back_cleanly() {
        use std::ffi::OsStr;
        use std::path::PathBuf;

        assert_eq!(
            resolve_pktmon_exe_path(Some(OsStr::new(r"D:\Windows"))),
            PathBuf::from(r"D:\Windows\System32\pktmon.exe")
        );
        assert_eq!(
            resolve_pktmon_exe_path(Some(OsStr::new(r"E:\Win\"))),
            PathBuf::from(r"E:\Win\System32\pktmon.exe")
        );
        assert_eq!(
            resolve_pktmon_exe_path(None),
            PathBuf::from(r"C:\Windows\System32\pktmon.exe")
        );
        assert_eq!(
            resolve_pktmon_exe_path(Some(OsStr::new("   "))),
            PathBuf::from(r"C:\Windows\System32\pktmon.exe")
        );
    }

    #[test]
    fn extract_ip_addrs_supports_raw_and_vlan_ethernet_non_tcp_frames() {
        use super::{extract_ethernet_ip_addrs, extract_raw_ip_addrs};
        use std::net::IpAddr;

        // Raw IPv4 ICMP packet (no TCP/UDP ports, still yields src/dst IP).
        let mut icmp = vec![0u8; 28];
        icmp[0] = 0x45;
        icmp[9] = 1;
        icmp[12..16].copy_from_slice(&[192, 168, 1, 10]);
        icmp[16..20].copy_from_slice(&[8, 8, 8, 8]);
        assert_eq!(
            extract_raw_ip_addrs(&icmp),
            Some((
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            ))
        );

        // Ethernet + 802.1Q VLAN + IPv4 ICMP.
        let mut eth = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // dst MAC
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // src MAC
            0x81, 0x00, 0x00, 0x0a, // 802.1Q VLAN 10
            0x08, 0x00, // IPv4
        ];
        eth.extend_from_slice(&icmp);
        assert_eq!(
            extract_ethernet_ip_addrs(&eth),
            Some((
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            ))
        );
    }

    #[test]
    fn raw_recv_error_classification_jumbo_lso_and_loopback_validation() {
        assert_eq!(RAW_RECV_BUFFER_LEN, 262_144);
        assert_eq!(WSAEMSGSIZE, 10040);
        assert_eq!(
            classify_raw_recv_error(WSAEMSGSIZE),
            RawRecvErrorAction::RejectAndContinue
        );
        assert_eq!(
            classify_raw_recv_error(WSAETIMEDOUT),
            RawRecvErrorAction::Retry
        );
        assert_eq!(classify_raw_recv_error(WSAEINTR), RawRecvErrorAction::Retry);
        assert_eq!(
            classify_raw_recv_error(WSAECONNRESET),
            RawRecvErrorAction::Retry
        );
        assert_eq!(classify_raw_recv_error(10013), RawRecvErrorAction::Fail);

        // LSO/TSO jumbo IPv4 datagram (> 65_535 bytes, total_len == 0) keeps honest lengths.
        let mut jumbo = vec![0u8; 131_072];
        jumbo[0] = 0x45;
        jumbo[2..4].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            raw_ipv4_packet_lengths(&jumbo),
            Some(RawPacketLengths {
                captured_len: 131_072,
                original_len: 131_072,
                truncated: false,
            })
        );

        assert_eq!(
            validate_raw_socket_ipv4(Ipv4Addr::UNSPECIFIED)
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInput
        );
        assert_eq!(
            validate_raw_socket_ipv4(Ipv4Addr::LOCALHOST)
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInput
        );
        assert_eq!(
            validate_raw_socket_ipv4(Ipv4Addr::new(127, 1, 2, 3))
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInput
        );
        assert!(validate_raw_socket_ipv4(Ipv4Addr::new(192, 168, 1, 10)).is_ok());
    }

    #[test]
    fn background_refresher_is_nonblocking_coalesces_nudges_and_joins_on_drop() {
        use super::background_refresh::BackgroundRefresher;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use std::time::{Duration, Instant};

        let calls = Arc::new(AtomicUsize::new(0));
        let worker_calls = calls.clone();
        let started = Instant::now();
        let mut refresher = BackgroundRefresher::<usize>::start(
            "test-proc-refresh",
            Duration::from_secs(60),
            Duration::from_millis(60),
            move || {
                std::thread::sleep(Duration::from_millis(25));
                worker_calls.fetch_add(1, Ordering::AcqRel) + 1
            },
        );
        // Constructor must not block waiting for the slow initial OS snapshot.
        assert!(started.elapsed() < Duration::from_millis(20));

        // Wait for the initial background refresh to publish snapshot 1.
        let deadline = Instant::now() + Duration::from_secs(2);
        while *refresher.snapshot() < 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(*refresher.snapshot(), 1);

        // Burst of rapid nudges must coalesce into at most one rate-limited refresh.
        let now = Instant::now();
        for _ in 0..50 {
            refresher.nudge(now);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while *refresher.snapshot() < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(*refresher.snapshot(), 2);
        assert_eq!(calls.load(Ordering::Acquire), 2);

        // Drop stops and joins the worker promptly (well below the 60s periodic interval).
        let drop_start = Instant::now();
        drop(refresher);
        assert!(drop_start.elapsed() < Duration::from_secs(2));
    }
}
