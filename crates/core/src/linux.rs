//! Bounded Ethernet AF_PACKET capture. No promiscuous mode or interface changes.

use crate::pktap::{ProcessAttribution, ProcessIdentity};
use crate::PacketDirection;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Linux `TP_STATUS_VLAN_VALID` bit in `tpacket_auxdata.tp_status`.
pub const TP_STATUS_VLAN_VALID: u32 = 1 << 4;
/// Linux `TP_STATUS_VLAN_TPID_VALID` bit in `tpacket_auxdata.tp_status`.
pub const TP_STATUS_VLAN_TPID_VALID: u32 = 1 << 6;
/// Default 802.1Q Tag Protocol Identifier when `TP_STATUS_VLAN_TPID_VALID` is unset.
pub const ETH_P_8021Q: u16 = 0x8100;

/// Linux `PACKET_HOST` (`sll_pkttype` = 0): packet addressed to local host.
pub const PACKET_HOST: u8 = 0;
/// Linux `PACKET_BROADCAST` (`sll_pkttype` = 1): broadcast packet received on interface.
pub const PACKET_BROADCAST: u8 = 1;
/// Linux `PACKET_MULTICAST` (`sll_pkttype` = 2): multicast packet received on interface.
pub const PACKET_MULTICAST: u8 = 2;
/// Linux `PACKET_OUTGOING` (`sll_pkttype` = 4): packet originating from local host.
pub const PACKET_OUTGOING: u8 = 4;

/// Map Linux `sockaddr_ll.sll_pkttype` to a capture direction.
pub fn direction_from_sll_pkttype(pkttype: u8) -> Option<PacketDirection> {
    match pkttype {
        PACKET_OUTGOING => Some(PacketDirection::Outbound),
        PACKET_HOST | PACKET_BROADCAST | PACKET_MULTICAST => Some(PacketDirection::Inbound),
        _ => None,
    }
}

/// Extracted L3/L4 5-tuple from a raw Ethernet frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameFlowTuple {
    pub proto: u8,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

/// Extract the TCP (6) or UDP (17) 5-tuple from an Ethernet frame (with up to 4
/// stacked 802.1Q / 802.1ad VLAN tags) without heap allocations.
pub fn extract_frame_flow_tuple(frame: &[u8]) -> Option<FrameFlowTuple> {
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
        0x0800 => extract_ipv4_tuple(frame.get(offset..)?),
        0x86DD => extract_ipv6_tuple(frame.get(offset..)?),
        _ => None,
    }
}

fn extract_ipv4_tuple(ip: &[u8]) -> Option<FrameFlowTuple> {
    if ip.len() < 20 || (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ihl < 20 || ihl > ip.len() {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total_len < ihl {
        return None;
    }
    let frag_offset = u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff;
    if frag_offset != 0 {
        return None;
    }
    let proto = ip[9];
    if proto != 6 && proto != 17 {
        return None;
    }
    let ip_end = total_len.min(ip.len());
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

fn extract_ipv6_tuple(ip: &[u8]) -> Option<FrameFlowTuple> {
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

/// Parse an 8-character hex IPv4 word from Linux `/proc/net/{tcp,udp}`.
pub fn parse_proc_ipv4(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let word = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(word.to_ne_bytes()))
}

/// Parse a 32-character hex IPv6 address (four 32-bit host-endian words) from
/// Linux `/proc/net/{tcp6,udp6}`.
pub fn parse_proc_ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let chunk = &hex[i * 8..(i + 1) * 8];
        let word = u32::from_str_radix(chunk, 16).ok()?;
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
    }
    Some(Ipv6Addr::from(bytes))
}

fn parse_proc_addr_port(token: &str, ipv6: bool) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = token.split_once(':')?;
    if port_hex.is_empty() || port_hex.len() > 4 || !port_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let ip = if ipv6 {
        IpAddr::V6(parse_proc_ipv6(addr_hex)?)
    } else {
        IpAddr::V4(parse_proc_ipv4(addr_hex)?)
    };
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((ip, port))
}

/// One active socket row parsed from `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcSocketEntry {
    pub proto: u8,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub inode: u64,
}

/// Parse `/proc/net/{tcp,tcp6,udp,udp6}` table contents, skipping the header
/// line and rows with `inode == 0`.
pub fn parse_proc_net_table(proto: u8, text: &str, ipv6: bool) -> Vec<ProcSocketEntry> {
    let mut entries = Vec::new();
    for line in text.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(_sl) = cols.next() else {
            continue;
        };
        let Some(local_str) = cols.next() else {
            continue;
        };
        let Some(remote_str) = cols.next() else {
            continue;
        };
        // Skip st (3), tx_queue:rx_queue (4), tr:tm->when (5), retrnsmt (6), uid (7), timeout (8).
        let Some(inode_str) = cols.nth(6) else {
            continue;
        };
        let Ok(inode) = inode_str.parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let Some((local_ip, local_port)) = parse_proc_addr_port(local_str, ipv6) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_proc_addr_port(remote_str, ipv6) else {
            continue;
        };
        entries.push(ProcSocketEntry {
            proto,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            inode,
        });
    }
    entries
}

/// Indexed snapshot of Linux socket-to-process mappings built from `/proc/net/*`
/// and `/proc/<pid>/fd/*`.
#[derive(Clone, Debug, Default)]
pub struct LinuxProcessTable {
    exact: HashMap<(u8, IpAddr, u16, IpAddr, u16), (i32, String)>,
    local_ip_port: HashMap<(u8, IpAddr, u16), (i32, String)>,
    wildcard_v4: HashMap<(u8, u16), (i32, String)>,
    wildcard_v6: HashMap<(u8, u16), (i32, String)>,
}

impl LinuxProcessTable {
    pub fn from_entries(entries: &[ProcSocketEntry], inodes: &HashMap<u64, (i32, String)>) -> Self {
        let mut table = Self::default();
        for entry in entries {
            let Some((pid, name)) = inodes.get(&entry.inode) else {
                continue;
            };
            if entry.remote_port != 0 {
                table
                    .exact
                    .entry((
                        entry.proto,
                        entry.local_ip,
                        entry.local_port,
                        entry.remote_ip,
                        entry.remote_port,
                    ))
                    .or_insert_with(|| (*pid, name.clone()));
            }
            if entry.local_port != 0 {
                if !entry.local_ip.is_unspecified() {
                    let key = (entry.proto, entry.local_ip, entry.local_port);
                    if entry.remote_port == 0 {
                        table.local_ip_port.insert(key, (*pid, name.clone()));
                    } else {
                        table
                            .local_ip_port
                            .entry(key)
                            .or_insert_with(|| (*pid, name.clone()));
                    }
                } else if entry.local_ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
                    let key = (entry.proto, entry.local_port);
                    if entry.remote_port == 0 {
                        table.wildcard_v4.insert(key, (*pid, name.clone()));
                    } else {
                        table
                            .wildcard_v4
                            .entry(key)
                            .or_insert_with(|| (*pid, name.clone()));
                    }
                } else if entry.local_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
                    let key = (entry.proto, entry.local_port);
                    if entry.remote_port == 0 {
                        table.wildcard_v6.insert(key, (*pid, name.clone()));
                    } else {
                        table
                            .wildcard_v6
                            .entry(key)
                            .or_insert_with(|| (*pid, name.clone()));
                    }
                }
            }
        }
        table
    }

    fn lookup_exact(
        &self,
        proto: u8,
        local_ip: IpAddr,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
    ) -> Option<&(i32, String)> {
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
            (IpAddr::V6(_), IpAddr::V6(_)) => {
                self.exact
                    .get(&(proto, local_ip, local_port, remote_ip, remote_port))
            }
            _ => None,
        }
    }

    fn lookup_local_ip_port(
        &self,
        proto: u8,
        local_ip: IpAddr,
        local_port: u16,
    ) -> Option<&(i32, String)> {
        match local_ip {
            IpAddr::V4(lv4) => self
                .local_ip_port
                .get(&(proto, local_ip, local_port))
                .or_else(|| {
                    self.local_ip_port
                        .get(&(proto, IpAddr::V6(lv4.to_ipv6_mapped()), local_port))
                }),
            IpAddr::V6(_) => self.local_ip_port.get(&(proto, local_ip, local_port)),
        }
    }

    fn lookup_wildcard(
        &self,
        proto: u8,
        local_ip: IpAddr,
        local_port: u16,
    ) -> Option<&(i32, String)> {
        match local_ip {
            IpAddr::V4(_) => self
                .wildcard_v4
                .get(&(proto, local_port))
                .or_else(|| self.wildcard_v6.get(&(proto, local_port))),
            IpAddr::V6(_) => self.wildcard_v6.get(&(proto, local_port)),
        }
    }

    fn lookup_oriented(
        &self,
        proto: u8,
        local_ip: IpAddr,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
    ) -> Option<&(i32, String)> {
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
        hit.map(|(pid, name)| ProcessAttribution {
            process: Some(ProcessIdentity {
                pid: Some(*pid),
                name: Some(name.clone()),
            }),
            effective_process: None,
        })
    }
}

/// Extract `(tpid, tci)` from Linux `tpacket_auxdata` fields when the kernel
/// reports a hardware-stripped VLAN tag.
pub fn vlan_from_auxdata(
    tp_status: u32,
    tp_vlan_tpid: u16,
    tp_vlan_tci: u16,
) -> Option<(u16, u16)> {
    if tp_status & TP_STATUS_VLAN_VALID == 0 {
        return None;
    }
    let tpid = if tp_status & TP_STATUS_VLAN_TPID_VALID != 0 && tp_vlan_tpid != 0 {
        tp_vlan_tpid
    } else {
        ETH_P_8021Q
    };
    Some((tpid, tp_vlan_tci))
}

/// Reinsert a hardware-stripped 4-byte 802.1Q / 802.1ad VLAN tag at Ethernet
/// offset 12 (immediately after destination and source MAC addresses) and adjust
/// `orig_len` by +4. Frames shorter than 12 bytes are left unmodified.
pub fn reinsert_vlan_tag(frame: &mut Vec<u8>, orig_len: &mut u32, tpid: u16, tci: u16) {
    if frame.len() < 12 {
        return;
    }
    let [tpid_hi, tpid_lo] = tpid.to_be_bytes();
    let [tci_hi, tci_lo] = tci.to_be_bytes();
    frame.splice(12..12, [tpid_hi, tpid_lo, tci_hi, tci_lo]);
    *orig_len = orig_len.saturating_add(4);
}

#[cfg(target_os = "linux")]
#[path="linux/packet_ring.rs"]
mod packet_ring;

#[cfg(target_os = "linux")]
mod native {
    use super::packet_ring;
    use super::{
        direction_from_sll_pkttype, extract_frame_flow_tuple, parse_proc_net_table,
        reinsert_vlan_tag, vlan_from_auxdata, FrameFlowTuple, LinuxProcessTable,
    };
    use crate::pktap::{ProcessAttribution, ProcessIdentity};
    use crate::{Observation, ObservedFrame, PacketDirection, SourceMetadata};
    use pcap_file::{
        pcap::{PcapHeader, PcapPacket, PcapWriter},
        DataLink, TsResolution,
    };
    use std::{
        collections::{HashMap, HashSet},
        ffi::CString,
        fmt, io, mem,
        net::IpAddr,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        path::Path,
        sync::{
            atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
            mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError},
            Arc, Mutex, RwLock,
        },
        thread,
        time::{Duration, Instant},
    };

    pub const SNAPLEN: usize = 65_535;
    const QUEUE_CAPACITY: usize = 2_048;
    const QUEUE_BYTES: usize = 8 * 1024 * 1024;
    const LIVE_RECEIVE_BUFFER_BYTES: i32 = 4 * 1024 * 1024;
    const RECEIVE_POLL_TIMEOUT: Duration = Duration::from_millis(50);

    #[derive(Debug)]
    pub struct InterfaceInfo {
        pub name: String,
        pub hardware_type: Option<u32>,
        pub state: Option<String>,
        pub supported: bool,
    }

    pub fn list_interfaces() -> Result<Vec<InterfaceInfo>, String> {
        let mut result = Vec::new();
        for item in std::fs::read_dir("/sys/class/net").map_err(|e| e.to_string())? {
            let item = item.map_err(|e| e.to_string())?;
            let name = item.file_name().to_string_lossy().into_owned();
            let hardware_type = std::fs::read_to_string(item.path().join("type"))
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok());
            let state = std::fs::read_to_string(item.path().join("operstate"))
                .ok()
                .map(|s| s.trim().to_owned());
            result.push(InterfaceInfo {
                name,
                hardware_type,
                state,
                supported: matches!(hardware_type, Some(1) | Some(772)),
            });
        }
        result.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(result)
    }

    pub struct CapturedFrame<'a> {
        pub timestamp: Duration,
        pub original_len: u32,
        pub direction: Option<PacketDirection>,
        pub data: &'a [u8],
    }

    /// Owns one bound raw socket and one bounded reusable receive buffer.
    /// `SO_RCVBUF` is optional so the existing CLI keeps the operating system default.
    pub struct PacketSocket {
        // Unmap before closing the underlying socket.
        ring: Option<packet_ring::Rx>,
        fd: OwnedFd,
        data: Vec<u8>,
    }

    impl PacketSocket {
        pub fn open(interface: &str, receive_buffer_bytes: Option<i32>) -> io::Result<Self> {
            Self::open_mode(interface,receive_buffer_bytes,false)
        }

        /// Prefer a bounded receive ring. Retain the original packet socket
        /// when the running kernel cannot allocate a V3 mapping. No sysctls,
        /// capabilities or device configuration change.
        pub fn buffered(interface:&str, fallback_bytes:i32)->io::Result<Self>{
            Self::open_mode(interface,Some(fallback_bytes),true)
        }
        pub fn uses_rx_ring(&self)->bool{self.ring.is_some()}

        fn open_mode(interface:&str,receive_buffer_bytes:Option<i32>,use_ring:bool)->io::Result<Self>{
            if interface.is_empty() || interface.contains('/') || matches!(interface, "." | "..") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid interface name",
                ));
            }
            let kind = std::fs::read_to_string(format!("/sys/class/net/{interface}/type"))?;
            if !matches!(kind.trim(), "1" | "772") {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "only Ethernet and Linux loopback interfaces are supported for live capture",
                ));
            }
            let name = CString::new(interface)?;
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            if index == 0 {
                return Err(io::Error::last_os_error());
            }
            // Protocol zero initially disables receive, so frames can only be received after bind.
            let fd =
                unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            let mut data = Vec::with_capacity(SNAPLEN + 4);
            let ring=if use_ring {
                match packet_ring::Rx::open(&fd){
                    Ok(ring)=>Some(ring),
                    Err(_)=>{
                        // PACKET_VERSION may already be changed. Close the
                        // unbound descriptor and retry on a clean socket.
                        drop(fd);
                        return Self::open(interface,receive_buffer_bytes)
                    }
                }
            }else{data.resize(SNAPLEN,0);None};
            let socket = Self { ring,fd, data };
            if !use_ring {
                socket.set_option_at(libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, 1)?;
                socket.set_option_at(libc::SOL_PACKET, libc::PACKET_AUXDATA, 1)?;
                if let Some(bytes) = receive_buffer_bytes {
                    socket.set_option_at(libc::SOL_SOCKET, libc::SO_RCVBUF, bytes)?;
                }
            }
            let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
            addr.sll_family = libc::AF_PACKET as u16;
            addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
            addr.sll_ifindex = index as i32;
            if unsafe {
                libc::bind(
                    socket.fd.as_raw_fd(),
                    &addr as *const _ as *const libc::sockaddr,
                    mem::size_of_val(&addr) as libc::socklen_t,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(socket)
        }

        fn set_option_at(
            &self,
            level: libc::c_int,
            option: libc::c_int,
            value: libc::c_int,
        ) -> io::Result<()> {
            if unsafe {
                libc::setsockopt(
                    self.fd.as_raw_fd(),
                    level,
                    option,
                    &value as *const _ as *const _,
                    mem::size_of_val(&value) as _,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn receive_buffer_bytes(&self) -> io::Result<u32> {
            if self.uses_rx_ring(){return Ok(packet_ring::MAPPED as u32)}
            let mut size = 0u32;
            let mut len = mem::size_of_val(&size) as libc::socklen_t;
            if unsafe {
                libc::getsockopt(
                    self.fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    &mut size as *mut _ as *mut _,
                    &mut len,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(size)
        }

        /// Poll at most `timeout`, then return one frame or no frame on timeout/interruption.
        pub fn receive(&mut self, timeout: Duration) -> io::Result<Option<CapturedFrame<'_>>> {
            if let Some(ring)=&mut self.ring{
                let Some(packet)=ring.next(&self.fd,timeout)?else{return Ok(None)};
                let mut original_len=packet.wire_len;
                let data=if let Some((tpid,tci))=packet.vlan{
                    self.data.clear();
                    self.data.extend_from_slice(packet.bytes);
                    reinsert_vlan_tag(&mut self.data,&mut original_len,tpid,tci);
                    self.data.truncate(SNAPLEN);
                    &self.data[..]
                }else{packet.bytes};
                return Ok(Some(CapturedFrame{
                    timestamp:packet.timestamp,
                    original_len,
                    direction:direction_from_sll_pkttype(packet.packet_type),
                    data,
                }))
            }
            if !packet_ring::readable(&self.fd,timeout)?{return Ok(None)}
            self.data.resize(SNAPLEN, 0);
            let mut control = [0u64; 32];
            let mut src_addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: self.data.as_mut_ptr() as *mut _,
                iov_len: SNAPLEN,
            };
            let mut msg: libc::msghdr = unsafe { mem::zeroed() };
            msg.msg_name = &mut src_addr as *mut _ as *mut _;
            msg.msg_namelen = mem::size_of_val(&src_addr) as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr() as *mut _;
            // The 256-byte buffer fits both glibc's size_t and musl's socklen_t.
            msg.msg_controllen = mem::size_of_val(&control) as _;
            let size = unsafe {
                libc::recvmsg(
                    self.fd.as_raw_fd(),
                    &mut msg,
                    libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                )
            };
            if size < 0 {
                let error = io::Error::last_os_error();
                return if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    Ok(None)
                } else {
                    Err(error)
                };
            }
            let direction = if (msg.msg_namelen as usize)
                >= mem::offset_of!(libc::sockaddr_ll, sll_pkttype) + mem::size_of::<u8>()
            {
                direction_from_sll_pkttype(src_addr.sll_pkttype)
            } else {
                None
            };
            let mut timestamp = None;
            let mut vlan_tag = None;
            unsafe {
                let mut c = libc::CMSG_FIRSTHDR(&msg);
                while !c.is_null() {
                    if (*c).cmsg_level == libc::SOL_SOCKET
                        && (*c).cmsg_type == libc::SO_TIMESTAMPNS
                        && (*c).cmsg_len as usize
                            >= libc::CMSG_LEN(mem::size_of::<libc::timespec>() as _) as usize
                    {
                        let t =
                            std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::timespec);
                        if t.tv_sec >= 0 && (0..1_000_000_000).contains(&t.tv_nsec) {
                            timestamp = Some(Duration::new(t.tv_sec as u64, t.tv_nsec as u32));
                        }
                    } else if (*c).cmsg_level == libc::SOL_PACKET
                        && (*c).cmsg_type == libc::PACKET_AUXDATA
                        && (*c).cmsg_len as usize
                            >= libc::CMSG_LEN(mem::size_of::<libc::tpacket_auxdata>() as _) as usize
                    {
                        let aux = std::ptr::read_unaligned(
                            libc::CMSG_DATA(c) as *const libc::tpacket_auxdata
                        );
                        vlan_tag =
                            vlan_from_auxdata(aux.tp_status, aux.tp_vlan_tpid, aux.tp_vlan_tci);
                    }
                    c = libc::CMSG_NXTHDR(&msg, c);
                }
            }
            let timestamp = timestamp.ok_or_else(|| {
                io::Error::other("kernel packet timestamp missing; capture stopped")
            })?;
            let mut original_len = u32::try_from(size).map_err(io::Error::other)?;
            let len = (size as usize).min(SNAPLEN);
            self.data.truncate(len);
            if let Some((tpid, tci)) = vlan_tag {
                reinsert_vlan_tag(&mut self.data, &mut original_len, tpid, tci);
                if self.data.len() > SNAPLEN {
                    self.data.truncate(SNAPLEN);
                }
            }
            Ok(Some(CapturedFrame {
                timestamp,
                original_len,
                direction,
                data: &self.data,
            }))
        }

        /// Reading PACKET_STATISTICS resets the counters. Call once after capture.
        pub fn dropped(&self) -> Option<u32> {
            if self.uses_rx_ring() {
                let mut stats: libc::tpacket_stats_v3 = unsafe { mem::zeroed() };
                let mut sz = mem::size_of_val(&stats) as libc::socklen_t;
                let ok = unsafe {
                    libc::getsockopt(
                        self.fd.as_raw_fd(),
                        libc::SOL_PACKET,
                        libc::PACKET_STATISTICS,
                        &mut stats as *mut _ as *mut _,
                        &mut sz,
                    )
                } == 0;
                (ok && sz as usize >= mem::size_of_val(&stats)).then_some(stats.tp_drops)
            } else {
                let mut stats: libc::tpacket_stats = unsafe { mem::zeroed() };
                let mut sz = mem::size_of_val(&stats) as libc::socklen_t;
                let ok = unsafe {
                    libc::getsockopt(
                        self.fd.as_raw_fd(),
                        libc::SOL_PACKET,
                        libc::PACKET_STATISTICS,
                        &mut stats as *mut _ as *mut _,
                        &mut sz,
                    )
                } == 0;
                (ok && sz as usize >= mem::size_of_val(&stats)).then_some(stats.tp_drops)
            }
        }
    }

    pub struct CaptureStats {
        pub packets: u64,
        pub dropped: Option<u32>,
        pub truncated: u64,
    }

    pub fn capture_to_pcap(
        interface: &str,
        seconds: u64,
        destination: impl AsRef<Path>,
    ) -> Result<CaptureStats, String> {
        capture_to_pcap_interruptible(interface, seconds, destination, &AtomicBool::new(false))
    }

    pub fn capture_to_pcap_interruptible(
        interface: &str,
        seconds: u64,
        destination: impl AsRef<Path>,
        stop: &AtomicBool,
    ) -> Result<CaptureStats, String> {
        if seconds == 0 || seconds > 3600 {
            return Err("capture duration must be 1..=3600 seconds".into());
        }
        let mut socket = PacketSocket::open(interface, None).map_err(|error| {
            if error.kind() == io::ErrorKind::PermissionDenied {
                format!("AF_PACKET socket: {error} (capture permission required)")
            } else {
                error.to_string()
            }
        })?;
        let header = PcapHeader {
            datalink: DataLink::ETHERNET,
            snaplen: SNAPLEN as u32,
            ts_resolution: TsResolution::NanoSecond,
            ..Default::default()
        };
        let destination = destination.as_ref();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)
            .map_err(|e| format!("cannot create {}: {e}", destination.display()))?;
        (|| -> Result<CaptureStats, String> {
            let mut writer = PcapWriter::with_header(file, header).map_err(|e| e.to_string())?;
            let end = Instant::now() + Duration::from_secs(seconds);
            let mut count = 0;
            let mut truncated = 0;
            while Instant::now() < end && !stop.load(Ordering::Acquire) {
                let wait = end
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(100));
                if let Some(frame) = socket.receive(wait).map_err(|e| e.to_string())? {
                    truncated += u64::from(frame.original_len as usize > frame.data.len());
                    writer
                        .write_packet(&PcapPacket::new(
                            frame.timestamp,
                            frame.original_len,
                            frame.data,
                        ))
                        .map_err(|e| e.to_string())?;
                    count += 1;
                }
            }
            writer
                .into_writer()
                .sync_all()
                .map_err(|e| format!("capture sync failed: {e}"))?;
            Ok(CaptureStats {
                packets: count,
                dropped: socket.dropped(),
                truncated,
            })
        })()
        .map_err(|e| format!("{e}; partial capture retained at {}", destination.display()))
    }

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
        fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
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
        /// Populated once from PACKET_STATISTICS when the AF_PACKET socket stops.
        pub kernel_dropped: Option<u64>,
    }

    struct Progress {
        stop: AtomicBool,
        state: Mutex<State>,
        decoded: AtomicU64,
        queue_dropped: AtomicU64,
        kernel_dropped: Mutex<Option<u64>>,
    }

    impl Progress {
        fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
            self.state.lock().unwrap_or_else(|e| e.into_inner())
        }

        fn lock_kernel_dropped(&self) -> std::sync::MutexGuard<'_, Option<u64>> {
            self.kernel_dropped
                .lock()
                .unwrap_or_else(|e| e.into_inner())
        }
    }

    const PROCESS_PERIODIC_REFRESH: Duration = Duration::from_secs(3);
    const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
    const PROCESS_RECENT_TTL: Duration = Duration::from_secs(5);
    const PROCESS_RECENT_MAX_ENTRIES: usize = 4_096;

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

    fn parse_socket_symlink_inode(target: &str) -> Option<u64> {
        if let Some(rest) = target.strip_prefix("socket:[") {
            return rest.strip_suffix(']')?.parse::<u64>().ok();
        }
        if let Some(rest) = target.strip_prefix("[0000]:") {
            return rest.parse::<u64>().ok();
        }
        None
    }

    fn scan_proc_table(stop: &AtomicBool) -> LinuxProcessTable {
        let mut entries = Vec::new();
        for (path, proto, ipv6) in [
            ("/proc/net/tcp", 6u8, false),
            ("/proc/net/tcp6", 6u8, true),
            ("/proc/net/udp", 17u8, false),
            ("/proc/net/udp6", 17u8, true),
        ] {
            if stop.load(Ordering::Acquire) {
                return LinuxProcessTable::default();
            }
            if let Ok(text) = std::fs::read_to_string(path) {
                entries.extend(parse_proc_net_table(proto, &text, ipv6));
            }
        }

        let needed: HashSet<u64> = entries.iter().map(|entry| entry.inode).collect();
        let mut inodes: HashMap<u64, (i32, String)> = HashMap::with_capacity(needed.len());
        if !needed.is_empty() {
            if let Ok(proc_dir) = std::fs::read_dir("/proc") {
                for proc_entry in proc_dir.flatten() {
                    if stop.load(Ordering::Acquire) {
                        return LinuxProcessTable::default();
                    }
                    let file_name = proc_entry.file_name();
                    let Some(pid_str) = file_name.to_str() else {
                        continue;
                    };
                    if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                        continue;
                    }
                    let Ok(pid) = pid_str.parse::<i32>() else {
                        continue;
                    };
                    if pid <= 0 {
                        continue;
                    }
                    let pid_path = proc_entry.path();
                    let Ok(fds) = std::fs::read_dir(pid_path.join("fd")) else {
                        continue;
                    };
                    let mut comm: Option<String> = None;
                    for fd_entry in fds.flatten() {
                        let Ok(target) = std::fs::read_link(fd_entry.path()) else {
                            continue;
                        };
                        let Some(target_str) = target.to_str() else {
                            continue;
                        };
                        let Some(inode) = parse_socket_symlink_inode(target_str) else {
                            continue;
                        };
                        if !needed.contains(&inode) {
                            continue;
                        }
                        let proc_name = match comm.as_ref() {
                            Some(name) => name.clone(),
                            None => {
                                let Some(name) = std::fs::read_to_string(pid_path.join("comm"))
                                    .ok()
                                    .map(|s| s.trim_end_matches(['\n', '\r']).to_owned())
                                    .filter(|s| !s.is_empty())
                                else {
                                    break;
                                };
                                comm = Some(name.clone());
                                name
                            }
                        };
                        inodes.entry(inode).or_insert((pid, proc_name));
                    }
                    if inodes.len() == needed.len() {
                        break;
                    }
                }
            }
        }

        LinuxProcessTable::from_entries(&entries, &inodes)
    }

    fn proc_refresh_loop(
        table: &RwLock<LinuxProcessTable>,
        stop: &AtomicBool,
        wake_rx: &Receiver<()>,
    ) {
        let mut last_refresh = Instant::now();
        if !stop.load(Ordering::Acquire) {
            let snapshot = scan_proc_table(stop);
            if !stop.load(Ordering::Acquire) {
                let old = table
                    .write()
                    .ok()
                    .map(|mut guard| mem::replace(&mut *guard, snapshot));
                drop(old);
                last_refresh = Instant::now();
            }
        }

        loop {
            if stop.load(Ordering::Acquire) {
                break;
            }
            match wake_rx.recv_timeout(PROCESS_PERIODIC_REFRESH) {
                Ok(()) => {
                    while !stop.load(Ordering::Acquire) {
                        let elapsed = last_refresh.elapsed();
                        if elapsed >= MIN_REFRESH_INTERVAL {
                            break;
                        }
                        thread::sleep(
                            (MIN_REFRESH_INTERVAL - elapsed).min(Duration::from_millis(50)),
                        );
                    }
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
            // Coalesce any wake signals accumulated during the rate-limit window.
            while wake_rx.try_recv().is_ok() {}
            let snapshot = scan_proc_table(stop);
            if stop.load(Ordering::Acquire) {
                break;
            }
            let old = table
                .write()
                .ok()
                .map(|mut guard| mem::replace(&mut *guard, snapshot));
            drop(old);
            last_refresh = Instant::now();
        }
    }

    /// Best-effort Linux process attribution backed by `/proc/net/*` and
    /// `/proc/<pid>/fd/*` refreshed asynchronously on a low-priority background
    /// thread, with bounded local caching for closing flows.
    pub struct LinuxProcessResolver {
        table: Arc<RwLock<LinuxProcessTable>>,
        stop: Arc<AtomicBool>,
        wake: SyncSender<()>,
        recent: HashMap<(u8, IpAddr, u16, IpAddr, u16), (Instant, i32, String)>,
    }

    impl Default for LinuxProcessResolver {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for LinuxProcessResolver {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = self.wake.try_send(());
        }
    }

    impl LinuxProcessResolver {
        pub fn new() -> Self {
            let table = Arc::new(RwLock::new(LinuxProcessTable::default()));
            let stop = Arc::new(AtomicBool::new(false));
            let (wake, wake_rx) = mpsc::sync_channel::<()>(1);

            let bg_table = Arc::clone(&table);
            let bg_stop = Arc::clone(&stop);
            let _ = thread::Builder::new()
                .name("linux-proc-resolver".into())
                .spawn(move || {
                    // Best-effort lower scheduling priority so /proc scanning
                    // never competes with the AF_PACKET capture thread.
                    unsafe {
                        let _ = libc::nice(10);
                    }
                    proc_refresh_loop(&bg_table, &bg_stop, &wake_rx);
                });

            Self {
                table,
                stop,
                wake,
                recent: HashMap::new(),
            }
        }

        pub fn resolve(
            &mut self,
            frame: &[u8],
            direction: Option<PacketDirection>,
        ) -> Option<ProcessAttribution> {
            let tuple = extract_frame_flow_tuple(frame)?;
            // Never block the capture thread even while the background thread swaps the table.
            let resolved = self
                .table
                .try_read()
                .ok()
                .and_then(|guard| guard.resolve_tuple(&tuple, direction));

            let key = canonical_flow_key(&tuple);
            if let Some(attr) = resolved {
                if let Some(ProcessIdentity {
                    pid: Some(pid),
                    name: Some(ref name),
                }) = attr.process
                {
                    let seen = Instant::now();
                    if self.recent.len() >= PROCESS_RECENT_MAX_ENTRIES
                        && !self.recent.contains_key(&key)
                    {
                        self.recent.retain(|_, (ts, _, _)| {
                            seen.saturating_duration_since(*ts) <= PROCESS_RECENT_TTL
                        });
                        if self.recent.len() >= PROCESS_RECENT_MAX_ENTRIES {
                            self.recent.clear();
                        }
                    }
                    self.recent.insert(key, (seen, pid, name.clone()));
                }
                return Some(attr);
            }

            let now = Instant::now();
            let expired = match self.recent.get(&key) {
                Some((seen, pid, name))
                    if now.saturating_duration_since(*seen) <= PROCESS_RECENT_TTL =>
                {
                    return Some(ProcessAttribution {
                        process: Some(ProcessIdentity {
                            pid: Some(*pid),
                            name: Some(name.clone()),
                        }),
                        effective_process: None,
                    });
                }
                Some(_) => true,
                None => false,
            };
            if expired {
                self.recent.remove(&key);
            }
            // Non-blocking hint to background /proc scanner; zero /proc I/O on capture thread.
            let _ = self.wake.try_send(());
            None
        }
    }

    pub struct LinuxCapture {
        interface: String,
        rx: Receiver<ObservedFrame>,
        queued_bytes: Arc<AtomicUsize>,
        progress: Arc<Progress>,
        _worker: thread::JoinHandle<()>,
    }

    impl LinuxCapture {
        /// Start bounded live AF_PACKET capture on a Linux Ethernet or loopback interface.
        pub fn start(interface: &str, filter: &str) -> Result<Self, CaptureError> {
            Self::start_with_process_attribution(interface, filter, true)
        }

        /// Start bounded live AF_PACKET capture, optionally resolving per-packet process
        /// attribution via a background `/proc` scanner when `resolve_process` is true.
        pub fn start_with_process_attribution(
            interface: &str,
            filter: &str,
            resolve_process: bool,
        ) -> Result<Self, CaptureError> {
            if !filter.trim().is_empty() {
                return Err(CaptureError::new(
                ErrorKind::InvalidInput,
                "Linux AF_PACKET 暂未启用内核过滤表达式；请清空采集过滤后重试，或在左侧筛选栏过滤。",
            ));
            }
            let socket =
            PacketSocket::buffered(interface, LIVE_RECEIVE_BUFFER_BYTES).map_err(|error| {
                match error.kind() {
                    io::ErrorKind::PermissionDenied => CaptureError::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "未获网卡采集权限，请管理员检查 CAP_NET_RAW（{error}）"
                        ),
                    ),
                    io::ErrorKind::InvalidInput
                    | io::ErrorKind::NotFound
                    | io::ErrorKind::Unsupported => {
                        CaptureError::new(ErrorKind::InvalidInput, error.to_string())
                    }
                    _ => CaptureError::new(ErrorKind::Unavailable, error.to_string()),
                }
            })?;
            let (tx, rx) = mpsc::sync_channel(QUEUE_CAPACITY);
            let queued_bytes = Arc::new(AtomicUsize::new(0));
            let bg_bytes = Arc::clone(&queued_bytes);
            let progress = Arc::new(Progress {
                stop: AtomicBool::new(false),
                state: Mutex::new(State::Running),
                decoded: AtomicU64::new(0),
                queue_dropped: AtomicU64::new(0),
                kernel_dropped: Mutex::new(None),
            });
            let bg = Arc::clone(&progress);
            let worker = thread::Builder::new()
                .name("linux-af-packet".into())
                .spawn(move || {
                    let outcome =
                        read_loop(socket, &bg, &tx, &bg_bytes, QUEUE_BYTES, resolve_process);
                    *bg.lock_state() = State::Finished(outcome);
                })
                .map_err(|e| CaptureError::new(ErrorKind::Unavailable, e.to_string()))?;
            Ok(Self {
                interface: interface.to_owned(),
                rx,
                queued_bytes,
                progress,
                _worker: worker,
            })
        }

        pub fn stop(&self) {
            let mut state = self.progress.lock_state();
            if !matches!(*state, State::Finished(_)) {
                self.progress.stop.store(true, Ordering::Release);
                *state = State::Stopping;
            }
        }

        pub fn drain_observed(&self, max: usize) -> Vec<ObservedFrame> {
            self.rx
                .try_iter()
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
                kernel_dropped: *self.progress.lock_kernel_dropped(),
            }
        }

        pub fn source(&self) -> SourceMetadata {
            SourceMetadata {
                backend: "Linux AF_PACKET".to_owned(),
                interface: Some(self.interface.clone()),
                clock: Some("Linux SO_TIMESTAMPNS realtime clock (nanoseconds)".to_owned()),
            }
        }
    }

    impl Drop for LinuxCapture {
        fn drop(&mut self) {
            self.stop();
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

    fn read_loop(
        mut socket: PacketSocket,
        progress: &Progress,
        tx: &SyncSender<ObservedFrame>,
        queued_bytes: &AtomicUsize,
        byte_limit: usize,
        resolve_process: bool,
    ) -> Outcome {
        let mut resolver = resolve_process.then(LinuxProcessResolver::new);
        let outcome = loop {
            if progress.stop.load(Ordering::Acquire) {
                break Outcome::UserStopped;
            }
            match socket.receive(RECEIVE_POLL_TIMEOUT) {
                Ok(None) => continue,
                Ok(Some(frame)) => {
                    let Some(ticks) = frame
                        .timestamp
                        .as_secs()
                        .checked_mul(1_000_000_000)
                        .and_then(|sec| sec.checked_add(u64::from(frame.timestamp.subsec_nanos())))
                    else {
                        break Outcome::Failed(CaptureError::new(
                            ErrorKind::Stream,
                            "Linux packet timestamp overflowed u64 nanoseconds.",
                        ));
                    };
                    let attribution = resolver
                        .as_mut()
                        .and_then(|r| r.resolve(frame.data, frame.direction));
                    let observation = Observation {
                        timestamp_ticks: Some(ticks),
                        ticks_per_second: Some(1_000_000_000),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: frame.original_len,
                        data: frame.data.to_vec(),
                    };
                    let weight = observation.data.capacity();
                    let observed = ObservedFrame {
                        observation,
                        attribution,
                        direction: frame.direction,
                    };
                    progress.decoded.fetch_add(1, Ordering::Relaxed);
                    if !reserve_bytes(queued_bytes, weight, byte_limit) {
                        progress.queue_dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    match tx.try_send(observed) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_)) => {
                            queued_bytes.fetch_sub(weight, Ordering::AcqRel);
                            progress.queue_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(TrySendError::Disconnected(_)) => {
                            queued_bytes.fetch_sub(weight, Ordering::AcqRel);
                            progress.queue_dropped.fetch_add(1, Ordering::Relaxed);
                            break Outcome::UserStopped;
                        }
                    }
                }
                Err(error) => {
                    if progress.stop.load(Ordering::Acquire) {
                        break Outcome::UserStopped;
                    }
                    break Outcome::Failed(CaptureError::new(ErrorKind::Stream, error.to_string()));
                }
            }
        };
        *progress.lock_kernel_dropped() = socket.dropped().map(u64::from);
        outcome
    }
}

#[cfg(target_os = "linux")]
pub use native::{
    capture_to_pcap, capture_to_pcap_interruptible, list_interfaces, CaptureError, CaptureStats,
    CapturedFrame, ErrorKind, InterfaceInfo, LinuxCapture, LinuxProcessResolver, Outcome,
    PacketSocket, State, Stats, SNAPLEN,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reinsert_vlan_tag_inserts_8021q_and_8021ad_tags_and_updates_orig_len() {
        // Minimal Ethernet + IPv4 frame (14-byte Ethernet + 20-byte IPv4)
        let mut frame = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // dst MAC
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // src MAC
            0x08, 0x00, // EtherType IPv4
            0x45, 0x00, 0x00, 0x14,
        ];
        let mut orig_len = 1500u32;

        // 802.1Q VLAN ID 42 with PCP=3 (0x602a)
        reinsert_vlan_tag(&mut frame, &mut orig_len, 0x8100, 0x602a);
        assert_eq!(orig_len, 1504);
        assert_eq!(frame.len(), 22);
        assert_eq!(&frame[0..6], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(&frame[6..12], &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert_eq!(&frame[12..16], &[0x81, 0x00, 0x60, 0x2a]);
        assert_eq!(&frame[16..18], &[0x08, 0x00]);
        assert_eq!(&frame[18..22], &[0x45, 0x00, 0x00, 0x14]);

        // 802.1ad QinQ outer tag (TPID 0x88a8, TCI 0x0100)
        reinsert_vlan_tag(&mut frame, &mut orig_len, 0x88a8, 0x0100);
        assert_eq!(orig_len, 1508);
        assert_eq!(frame.len(), 26);
        assert_eq!(&frame[12..16], &[0x88, 0xa8, 0x01, 0x00]);
        assert_eq!(&frame[16..20], &[0x81, 0x00, 0x60, 0x2a]);
        assert_eq!(&frame[20..22], &[0x08, 0x00]);
    }

    #[test]
    fn reinsert_vlan_tag_ignores_frames_shorter_than_ethernet_mac_header() {
        let mut short = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        let mut orig_len = 11u32;
        reinsert_vlan_tag(&mut short, &mut orig_len, 0x8100, 0x0007);
        assert_eq!(short.len(), 11);
        assert_eq!(orig_len, 11);
    }

    #[test]
    fn vlan_from_auxdata_respects_valid_and_tpid_flags() {
        assert_eq!(vlan_from_auxdata(0, 0x88a8, 42), None);
        assert_eq!(
            vlan_from_auxdata(TP_STATUS_VLAN_VALID, 0x88a8, 42),
            Some((0x8100, 42))
        );
        assert_eq!(
            vlan_from_auxdata(TP_STATUS_VLAN_VALID | TP_STATUS_VLAN_TPID_VALID, 0x88a8, 42),
            Some((0x88a8, 42))
        );
        assert_eq!(
            vlan_from_auxdata(TP_STATUS_VLAN_VALID | TP_STATUS_VLAN_TPID_VALID, 0, 42),
            Some((0x8100, 42))
        );
    }

    #[test]
    fn direction_from_sll_pkttype_maps_known_linux_values() {
        assert_eq!(
            direction_from_sll_pkttype(0),
            Some(PacketDirection::Inbound)
        );
        assert_eq!(
            direction_from_sll_pkttype(1),
            Some(PacketDirection::Inbound)
        );
        assert_eq!(
            direction_from_sll_pkttype(2),
            Some(PacketDirection::Inbound)
        );
        assert_eq!(
            direction_from_sll_pkttype(4),
            Some(PacketDirection::Outbound)
        );
        assert_eq!(direction_from_sll_pkttype(3), None);
        assert_eq!(direction_from_sll_pkttype(255), None);
    }

    #[test]
    fn parse_proc_ipv4_decodes_linux_words_and_rejects_malformed() {
        assert_eq!(
            parse_proc_ipv4("2C6433C6"),
            Some(Ipv4Addr::new(198, 51, 100, 44))
        );
        assert_eq!(
            parse_proc_ipv4("6F00A8C0"),
            Some(Ipv4Addr::new(192, 168, 0, 111))
        );
        assert_eq!(parse_proc_ipv4("00000000"), Some(Ipv4Addr::UNSPECIFIED));
        assert_eq!(parse_proc_ipv4("0100007F"), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(parse_proc_ipv4("1234567"), None);
        assert_eq!(parse_proc_ipv4("+100007F"), None);
        assert_eq!(parse_proc_ipv4("ZZZZZZZZ"), None);
    }

    #[test]
    fn parse_proc_ipv6_decodes_linux_words_and_rejects_malformed() {
        assert_eq!(
            parse_proc_ipv6("000080FE00000000D467DF35ED1F122E"),
            Some("fe80::35df:67d4:2e12:1fed".parse::<Ipv6Addr>().unwrap())
        );
        assert_eq!(
            parse_proc_ipv6("00000000000000000000000001000000"),
            Some(Ipv6Addr::LOCALHOST)
        );
        assert_eq!(
            parse_proc_ipv6("0000000000000000FFFF00006F00A8C0"),
            Some(Ipv4Addr::new(192, 168, 0, 111).to_ipv6_mapped())
        );
        assert_eq!(parse_proc_ipv6("000080FE"), None);
        assert_eq!(parse_proc_ipv6("+00080FE00000000D467DF35ED1F122E"), None);
    }

    #[test]
    fn parse_proc_net_table_parses_tcp_tcp6_udp_udp6_and_skips_zero_inode() {
        let tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 6F00A8C0:A000 2C6433C6:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 55123 1 0000000000000000 20 4 30 10 -1
   1: 6F00A8C0:A001 2C6433C6:0050 06 00000000:00000000 03:00001770 00000000     0        0 0 2 0000000000000000
";
        let tcp_entries = parse_proc_net_table(6, tcp, false);
        assert_eq!(tcp_entries.len(), 1);
        assert_eq!(
            tcp_entries[0],
            ProcSocketEntry {
                proto: 6,
                local_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 111)),
                local_port: 0xA000,
                remote_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)),
                remote_port: 443,
                inode: 55123,
            }
        );

        let tcp6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 77001 1 0000000000000000 100 0 0 10 0
   1: 000080FE00000000D467DF35ED1F122E:0016 00000000000000000000000001000000:C350 01 00000000:00000000 00:00000000 00000000     0        0 0 1 0000000000000000
";
        let tcp6_entries = parse_proc_net_table(6, tcp6, true);
        assert_eq!(tcp6_entries.len(), 1);
        assert_eq!(
            tcp6_entries[0],
            ProcSocketEntry {
                proto: 6,
                local_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                local_port: 8080,
                remote_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                remote_port: 0,
                inode: 77001,
            }
        );

        let udp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  12: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 88200 2 0000000000000000 0
";
        let udp_entries = parse_proc_net_table(17, udp, false);
        assert_eq!(udp_entries.len(), 1);
        assert_eq!(udp_entries[0].proto, 17);
        assert_eq!(udp_entries[0].local_ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(udp_entries[0].local_port, 53);
        assert_eq!(udp_entries[0].inode, 88200);

        let udp6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   4: 000080FE00000000D467DF35ED1F122E:14E9 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000   102        0 99300 2 0000000000000000 0
";
        let udp6_entries = parse_proc_net_table(17, udp6, true);
        assert_eq!(udp6_entries.len(), 1);
        assert_eq!(udp6_entries[0].proto, 17);
        assert_eq!(
            udp6_entries[0].local_ip,
            IpAddr::V6("fe80::35df:67d4:2e12:1fed".parse().unwrap())
        );
        assert_eq!(udp6_entries[0].local_port, 5353);
        assert_eq!(udp6_entries[0].inode, 99300);
    }

    #[test]
    fn extract_frame_flow_tuple_handles_ipv4_vlan_ipv6_ext_and_fragments() {
        // 1. Ethernet + IPv4 + TCP
        let mut eth_ipv4_tcp = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // dst MAC
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // src MAC
            0x08, 0x00, // EtherType IPv4
        ];
        eth_ipv4_tcp.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x28, // ver=4, ihl=5, total_len=40
            0x12, 0x34, 0x40, 0x00, // id, DF=1, frag_offset=0
            0x40, 0x06, 0x00, 0x00, // ttl=64, proto=TCP(6)
            192, 168, 0, 111, // src IP
            198, 51, 100, 44, // dst IP
            0xc0, 0x01, 0x01, 0xbb, // src_port=49153, dst_port=443
            0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0x00, 0, 0, 0, 0,
        ]);
        assert_eq!(
            extract_frame_flow_tuple(&eth_ipv4_tcp),
            Some(FrameFlowTuple {
                proto: 6,
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 111)),
                src_port: 49153,
                dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)),
                dst_port: 443,
            })
        );

        // 2. QinQ VLAN-tagged (802.1ad + 802.1Q) IPv4 + UDP
        let mut vlan_ipv4_udp = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // dst MAC
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // src MAC
            0x88, 0xa8, 0x00, 0x64, // 802.1ad outer tag
            0x81, 0x00, 0x00, 0x2a, // 802.1Q inner tag
            0x08, 0x00, // EtherType IPv4
        ];
        vlan_ipv4_udp.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x1c, // ver=4, ihl=5, total_len=28
            0x00, 0x01, 0x00, 0x00, // frag_offset=0
            0x40, 0x11, 0x00, 0x00, // proto=UDP(17)
            10, 0, 0, 5, // src IP
            8, 8, 8, 8, // dst IP
            0xd4, 0x31, 0x00, 0x35, // src_port=54321, dst_port=53
            0x00, 0x08, 0x00, 0x00,
        ]);
        assert_eq!(
            extract_frame_flow_tuple(&vlan_ipv4_udp),
            Some(FrameFlowTuple {
                proto: 17,
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                src_port: 54321,
                dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                dst_port: 53,
            })
        );

        // 3. IPv6 + Hop-by-Hop + TCP
        let src6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst6: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let hbh = [6u8, 0, 0, 0, 0, 0, 0, 0]; // next=TCP(6), len=(0+1)*8=8
        let tcp_hdr = [0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 0]; // 40000 -> 443
        let mut eth_ipv6_hbh_tcp = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // dst MAC
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // src MAC
            0x86, 0xdd, // EtherType IPv6
        ];
        eth_ipv6_hbh_tcp.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        eth_ipv6_hbh_tcp.extend_from_slice(&((hbh.len() + tcp_hdr.len()) as u16).to_be_bytes());
        eth_ipv6_hbh_tcp.push(0); // Hop-by-Hop
        eth_ipv6_hbh_tcp.push(64);
        eth_ipv6_hbh_tcp.extend_from_slice(&src6.octets());
        eth_ipv6_hbh_tcp.extend_from_slice(&dst6.octets());
        eth_ipv6_hbh_tcp.extend_from_slice(&hbh);
        eth_ipv6_hbh_tcp.extend_from_slice(&tcp_hdr);
        assert_eq!(
            extract_frame_flow_tuple(&eth_ipv6_hbh_tcp),
            Some(FrameFlowTuple {
                proto: 6,
                src_ip: IpAddr::V6(src6),
                src_port: 40000,
                dst_ip: IpAddr::V6(dst6),
                dst_port: 443,
            })
        );

        // 4. IPv4 non-initial fragment returns None
        let mut ipv4_non_initial_frag = eth_ipv4_tcp.clone();
        ipv4_non_initial_frag[14 + 6] = 0x00;
        ipv4_non_initial_frag[14 + 7] = 0x05; // frag_offset = 5 (40 bytes)
        assert_eq!(extract_frame_flow_tuple(&ipv4_non_initial_frag), None);

        // 5. IPv6 non-initial fragment returns None
        let frag_hdr = [6u8, 0, 0x00, 0x08, 0, 0, 0, 1]; // offset = 1 (8 bytes)
        let mut eth_ipv6_frag = vec![0; 12];
        eth_ipv6_frag.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0]);
        eth_ipv6_frag.extend_from_slice(&((frag_hdr.len() + tcp_hdr.len()) as u16).to_be_bytes());
        eth_ipv6_frag.push(44); // Fragment
        eth_ipv6_frag.push(64);
        eth_ipv6_frag.extend_from_slice(&src6.octets());
        eth_ipv6_frag.extend_from_slice(&dst6.octets());
        eth_ipv6_frag.extend_from_slice(&frag_hdr);
        eth_ipv6_frag.extend_from_slice(&tcp_hdr);
        assert_eq!(extract_frame_flow_tuple(&eth_ipv6_frag), None);
    }

    #[test]
    fn linux_process_table_resolves_exact_dual_stack_mapped_and_directions() {
        let local_v4 = Ipv4Addr::new(192, 168, 0, 111);
        let remote_v4 = Ipv4Addr::new(198, 51, 100, 44);
        let entries = vec![
            // Exact IPv4 TCP socket (curl)
            ProcSocketEntry {
                proto: 6,
                local_ip: IpAddr::V4(local_v4),
                local_port: 51000,
                remote_ip: IpAddr::V4(remote_v4),
                remote_port: 443,
                inode: 1,
            },
            // Dual-stack IPv6 wildcard listener on [::]:8080 (python3)
            ProcSocketEntry {
                proto: 6,
                local_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                local_port: 8080,
                remote_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                remote_port: 0,
                inode: 2,
            },
            // IPv4-mapped IPv6 exact socket (node)
            ProcSocketEntry {
                proto: 6,
                local_ip: IpAddr::V6(local_v4.to_ipv6_mapped()),
                local_port: 52000,
                remote_ip: IpAddr::V6(remote_v4.to_ipv6_mapped()),
                remote_port: 8443,
                inode: 3,
            },
            // Wildcard IPv4 listener on 0.0.0.0:443 (nginx) to test exact > wildcard on unknown dir
            ProcSocketEntry {
                proto: 6,
                local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                local_port: 443,
                remote_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                inode: 4,
            },
        ];
        let inodes = HashMap::from([
            (1u64, (1001, "curl".to_owned())),
            (2u64, (2002, "python3".to_owned())),
            (3u64, (3003, "node".to_owned())),
            (4u64, (4004, "nginx".to_owned())),
        ]);
        let table = LinuxProcessTable::from_entries(&entries, &inodes);

        let expect_proc = |pid: i32, name: &str| {
            Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: Some(pid),
                    name: Some(name.to_owned()),
                }),
                effective_process: None,
            })
        };

        // 1. Exact IPv4 outbound match
        let outbound_curl = FrameFlowTuple {
            proto: 6,
            src_ip: IpAddr::V4(local_v4),
            src_port: 51000,
            dst_ip: IpAddr::V4(remote_v4),
            dst_port: 443,
        };
        assert_eq!(
            table.resolve_tuple(&outbound_curl, Some(PacketDirection::Outbound)),
            expect_proc(1001, "curl")
        );
        // Same tuple marked Inbound looks up (dst=remote:443, src=local:51000) -> wildcard nginx on 443, not curl!
        assert_eq!(
            table.resolve_tuple(&outbound_curl, Some(PacketDirection::Inbound)),
            expect_proc(4004, "nginx")
        );

        // 2. Inbound reply to curl: src=remote:443, dst=local:51000
        let inbound_curl = FrameFlowTuple {
            proto: 6,
            src_ip: IpAddr::V4(remote_v4),
            src_port: 443,
            dst_ip: IpAddr::V4(local_v4),
            dst_port: 51000,
        };
        assert_eq!(
            table.resolve_tuple(&inbound_curl, Some(PacketDirection::Inbound)),
            expect_proc(1001, "curl")
        );
        // Unknown direction MUST prefer exact match (curl via dst/src) over wildcard (nginx via src=443)!
        assert_eq!(
            table.resolve_tuple(&inbound_curl, None),
            expect_proc(1001, "curl")
        );

        // 3. Dual-stack IPv6 wildcard [::]:8080 matches IPv4 traffic to local_v4:8080
        let inbound_dual_stack = FrameFlowTuple {
            proto: 6,
            src_ip: IpAddr::V4(remote_v4),
            src_port: 60000,
            dst_ip: IpAddr::V4(local_v4),
            dst_port: 8080,
        };
        assert_eq!(
            table.resolve_tuple(&inbound_dual_stack, Some(PacketDirection::Inbound)),
            expect_proc(2002, "python3")
        );
        assert_eq!(
            table.resolve_tuple(&inbound_dual_stack, Some(PacketDirection::Outbound)),
            None
        );

        // 4. IPv4-mapped IPv6 exact socket matches IPv4 traffic
        let outbound_mapped = FrameFlowTuple {
            proto: 6,
            src_ip: IpAddr::V4(local_v4),
            src_port: 52000,
            dst_ip: IpAddr::V4(remote_v4),
            dst_port: 8443,
        };
        assert_eq!(
            table.resolve_tuple(&outbound_mapped, Some(PacketDirection::Outbound)),
            expect_proc(3003, "node")
        );
    }
}
