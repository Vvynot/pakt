//! Bounded frame decoding shared by offline files and live observations.
use crate::{pktap, BitField, Field, Icmpv4Kind, ProtocolKind, ProtocolLayer};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const DLT_NULL: u32 = 0;
const DLT_EN10MB: u32 = 1;
const DLT_RAW: u32 = 101;
const DLT_LOOP: u32 = 108;
const DLT_LINUX_SLL: u32 = 113;
const DLT_LINUX_SLL2: u32 = 276;

const ETH_IPV4: u16 = 0x0800;
const ETH_ARP: u16 = 0x0806;
const ETH_IPV6: u16 = 0x86dd;
const VLAN_TYPES: [u16; 3] = [0x8100, 0x88a8, 0x9100];

const MAX_IPV6_EXT_HEADERS: usize = 8;
const MAX_VLAN_TAGS: usize = 8;

/// Result of RFC 1071 Internet checksum verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChecksumStatus {
    /// Wire checksum matches RFC 1071 computation.
    Valid,
    /// Wire checksum does not match (often due to NIC checksum offload or corruption).
    Invalid { expected: u16 },
    /// Packet was truncated or fragmented so checksum cannot be verified.
    Truncated,
    /// UDP over IPv4 with checksum 0x0000 (RFC 768 optional checksum disabled).
    ZeroOptional,
}

impl ChecksumStatus {
    pub const fn is_invalid(self) -> bool {
        matches!(self, Self::Invalid { .. })
    }
}

/// Summary of RFC 1071 checksum verification results for a single frame (zero allocations).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameChecksums {
    pub ipv4: Option<ChecksumStatus>,
    pub transport: Option<(ProtocolKind, ChecksumStatus)>,
}

impl FrameChecksums {
    pub const fn has_invalid(self) -> bool {
        matches!(self.ipv4, Some(ChecksumStatus::Invalid { .. }))
            || matches!(self.transport, Some((_, ChecksumStatus::Invalid { .. })))
    }
}

/// Parsed TCP header metadata (zero allocations) for diagnostics and RTT/anomaly analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHeaderInfo {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub header_len: u8,
    pub flags: u8,
    pub window: u16,
    pub checksum: u16,
    pub urgent_ptr: u16,
    pub payload_len: usize,
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    pub ts_val: Option<u32>,
    pub ts_ecr: Option<u32>,
}

/// Zero-allocation reference to a frame's TCP or UDP payload and transport metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportPayloadRef<'a> {
    pub is_tcp: bool,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: Option<u8>,
    pub tcp_window: Option<u16>,
    pub payload: &'a [u8],
    pub payload_offset: usize,
}

/// Summary-only decode result that skips per-field allocations and RFC 1071
/// checksum computation while preserving exact protocol, summary, endpoints,
/// ports, TCP flags, and ICMPv4 kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedFrameSummary {
    pub protocol: String,
    pub protocol_kind: ProtocolKind,
    pub summary: String,
    pub source_mac: Option<String>,
    pub destination_mac: Option<String>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub tcp_flags: Option<u8>,
    pub icmpv4_kind: Option<Icmpv4Kind>,
}

/// Lightweight summary of a single frame's link, network, and transport headers.
/// Avoids constructing a `Capture` or allocating per-field inspection records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameHeaderSummary {
    pub protocol: String,
    pub protocol_kind: ProtocolKind,
    pub summary: String,
    pub source_mac: Option<String>,
    pub destination_mac: Option<String>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub icmpv4_kind: Option<Icmpv4Kind>,
}

/// Lightweight address and protocol filter over `FrameHeaderSummary`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacketAddressFilter {
    pub src_mac: Option<String>,
    pub dst_mac: Option<String>,
    pub mac: Option<String>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub ip: Option<String>,
    pub protocol: Option<String>,
}

impl PacketAddressFilter {
    pub fn is_empty(&self) -> bool {
        self.src_mac.is_none()
            && self.dst_mac.is_none()
            && self.mac.is_none()
            && self.src_ip.is_none()
            && self.dst_ip.is_none()
            && self.ip.is_none()
            && self.protocol.is_none()
    }

    pub fn normalize_mac(text: &str) -> Result<String, String> {
        let delimiter = if text.as_bytes().get(2) == Some(&b'-') {
            '-'
        } else {
            ':'
        };
        let mut address = [0u8; 6];
        let mut fields = text.split(delimiter);
        for byte in &mut address {
            *byte = fields
                .next()
                .filter(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|part| u8::from_str_radix(part, 16).ok())
                .ok_or_else(|| "invalid MAC address filter".to_owned())?;
        }
        if fields.next().is_some() {
            return Err("invalid MAC address filter".to_owned());
        }
        Ok(format_mac(&address))
    }

    pub fn normalize_ip(text: &str) -> Result<String, String> {
        text.parse::<IpAddr>()
            .map(|value| value.to_string())
            .map_err(|_| "invalid IP address filter".to_owned())
    }

    pub fn normalize_protocol(text: &str) -> Result<String, String> {
        if text.is_empty()
            || text.len() > 64
            || !text.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err("invalid protocol filter".to_owned());
        }
        Ok(if text.eq_ignore_ascii_case("icmpv4") {
            "ICMP".into()
        } else {
            text.to_owned()
        })
    }

    pub fn matches(&self, frame: &FrameHeaderSummary) -> bool {
        let mac_matches = |expected: &str, actual: Option<&str>| -> bool {
            let Some(actual) = actual else {
                return false;
            };
            if actual.eq_ignore_ascii_case(expected) {
                return true;
            }
            Self::normalize_mac(expected).is_ok_and(|normalized| actual == normalized)
        };
        let ip_matches = |expected: &str, actual: Option<&str>| -> bool {
            let Some(actual) = actual else {
                return false;
            };
            if actual == expected {
                return true;
            }
            Self::normalize_ip(expected).is_ok_and(|normalized| actual == normalized)
        };

        self.src_mac
            .as_deref()
            .is_none_or(|expected| mac_matches(expected, frame.source_mac.as_deref()))
            && self
                .dst_mac
                .as_deref()
                .is_none_or(|expected| mac_matches(expected, frame.destination_mac.as_deref()))
            && self.mac.as_deref().is_none_or(|expected| {
                mac_matches(expected, frame.source_mac.as_deref())
                    || mac_matches(expected, frame.destination_mac.as_deref())
            })
            && self
                .src_ip
                .as_deref()
                .is_none_or(|expected| ip_matches(expected, frame.source_ip.as_deref()))
            && self
                .dst_ip
                .as_deref()
                .is_none_or(|expected| ip_matches(expected, frame.destination_ip.as_deref()))
            && self.ip.as_deref().is_none_or(|expected| {
                ip_matches(expected, frame.source_ip.as_deref())
                    || ip_matches(expected, frame.destination_ip.as_deref())
            })
            && self.protocol.as_deref().is_none_or(|expected| {
                let target = if expected.eq_ignore_ascii_case("icmpv4") {
                    "ICMP"
                } else {
                    expected
                };
                frame.protocol.eq_ignore_ascii_case(target)
            })
    }
}

// ---------------------------------------------------------------------------
// RFC 1071 Internet Checksum Engine (zero allocations)
// ---------------------------------------------------------------------------

#[inline]
fn ones_complement_sum(mut sum: u64, bytes: &[u8]) -> u64 {
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        sum += u64::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u64::from(u16::from_be_bytes([last, 0]));
    }
    sum
}

#[inline]
fn fold_ones_complement(mut sum: u64) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
fn ipv4_pseudo_header_sum(src: [u8; 4], dst: [u8; 4], proto: u8, upper_len: u16) -> u64 {
    let mut sum = 0u64;
    sum += u64::from(u16::from_be_bytes([src[0], src[1]]));
    sum += u64::from(u16::from_be_bytes([src[2], src[3]]));
    sum += u64::from(u16::from_be_bytes([dst[0], dst[1]]));
    sum += u64::from(u16::from_be_bytes([dst[2], dst[3]]));
    sum += u64::from(proto);
    sum += u64::from(upper_len);
    sum
}

#[inline]
fn ipv6_pseudo_header_sum(src: [u8; 16], dst: [u8; 16], next_header: u8, upper_len: u32) -> u64 {
    let mut sum = ones_complement_sum(0, &src);
    sum = ones_complement_sum(sum, &dst);
    sum += u64::from((upper_len >> 16) as u16);
    sum += u64::from((upper_len & 0xffff) as u16);
    sum += u64::from(next_header);
    sum
}

/// Compute expected 16-bit RFC 1071 checksum with the 2-byte field at `csum_offset` (must be even)
/// treated as zero.
#[inline]
fn compute_checksum_with_zeroed_field(pseudo_sum: u64, data: &[u8], csum_offset: usize) -> u16 {
    debug_assert!(csum_offset % 2 == 0 && csum_offset + 2 <= data.len());
    let sum = ones_complement_sum(pseudo_sum, &data[..csum_offset]);
    let sum = ones_complement_sum(sum, &data[csum_offset + 2..]);
    fold_ones_complement(sum)
}

fn verify_standard_checksum(pseudo_sum: u64, data: &[u8], csum_offset: usize) -> ChecksumStatus {
    let Some(received) = read_u16(data, csum_offset) else {
        return ChecksumStatus::Truncated;
    };
    let expected = compute_checksum_with_zeroed_field(pseudo_sum, data, csum_offset);
    if received == expected || (expected == 0 && received == 0xffff) {
        ChecksumStatus::Valid
    } else {
        ChecksumStatus::Invalid { expected }
    }
}

fn verify_udp_checksum(
    pseudo_sum: u64,
    udp_slice: &[u8],
    is_ipv6: bool,
    complete: bool,
) -> ChecksumStatus {
    let Some(received) = read_u16(udp_slice, 6) else {
        return ChecksumStatus::Truncated;
    };
    if received == 0 && !is_ipv6 {
        return ChecksumStatus::ZeroOptional;
    }
    if !complete {
        return ChecksumStatus::Truncated;
    }
    let raw_expected = compute_checksum_with_zeroed_field(pseudo_sum, udp_slice, 6);
    // RFC 768 / RFC 8200: a computed UDP checksum of 0x0000 is transmitted as 0xFFFF.
    let expected = if raw_expected == 0 {
        0xffff
    } else {
        raw_expected
    };
    if received == 0 && is_ipv6 {
        return ChecksumStatus::Invalid { expected };
    }
    if received == expected {
        ChecksumStatus::Valid
    } else {
        ChecksumStatus::Invalid { expected }
    }
}

fn format_checksum_status(value: u16, status: ChecksumStatus) -> String {
    match status {
        ChecksumStatus::Valid => format!("0x{value:04x} (校验通过)"),
        ChecksumStatus::Invalid { expected } => {
            format!("0x{value:04x} (校验异常 · 期望 0x{expected:04x}，可能硬件 offload)")
        }
        ChecksumStatus::Truncated => format!("0x{value:04x} (未完整捕获)"),
        ChecksumStatus::ZeroOptional => format!("0x{value:04x} (IPv4 未启用)"),
    }
}

// ---------------------------------------------------------------------------
// IPv6 Extension Header Walker (shared by decode, layers, transport, checksums)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub(crate) struct Ipv6ExtStep {
    pub kind: u8,
    pub offset: usize,
    pub len: usize,
    pub next_header: u8,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Ipv6ExtWalk {
    pub steps: [Ipv6ExtStep; MAX_IPV6_EXT_HEADERS],
    pub step_count: usize,
    /// Offset relative to the start of the IPv6 header where upper-layer payload begins.
    pub payload_offset: usize,
    /// Final next header after walking extension headers.
    pub next_header: u8,
    /// True if a Fragment header was encountered with non-zero fragment offset.
    pub is_non_initial_fragment: bool,
    /// True if any Fragment header had More Fragments or non-zero fragment offset.
    pub is_fragmented: bool,
    /// True if an extension header was truncated or invalid before completion.
    pub truncated: bool,
}

/// Walk IPv6 extension headers (Hop-by-Hop 0, Routing 43, Fragment 44, AH 51, Dest Options 60)
/// starting at offset 40 within `ip_packet` (already bounded to `min(captured, 40 + payload_len)`).
pub(crate) fn walk_ipv6_extensions(ip_packet: &[u8]) -> Option<Ipv6ExtWalk> {
    if ip_packet.len() < 40 || ip_packet[0] >> 4 != 6 {
        return None;
    }
    let mut steps = [Ipv6ExtStep {
        kind: 0,
        offset: 0,
        len: 0,
        next_header: 0,
    }; MAX_IPV6_EXT_HEADERS];
    let mut step_count = 0usize;
    let mut pos = 40usize;
    let mut next_header = ip_packet[6];
    let mut is_non_initial_fragment = false;
    let mut is_fragmented = false;
    let mut truncated = false;

    for _ in 0..MAX_IPV6_EXT_HEADERS {
        let ext_len = match next_header {
            0 | 43 | 60 => {
                if pos + 2 > ip_packet.len() {
                    truncated = true;
                    break;
                }
                (usize::from(ip_packet[pos + 1]) + 1) * 8
            }
            44 => {
                if pos + 8 > ip_packet.len() {
                    truncated = true;
                    break;
                }
                8
            }
            51 => {
                // RFC 4302 §2.2: IPv6 AH length is (Payload Len + 2) * 4 bytes and must be
                // 8-byte aligned (minimum 16 bytes; reject 12-byte or misaligned headers).
                if pos + 2 > ip_packet.len() {
                    truncated = true;
                    break;
                }
                let words = usize::from(ip_packet[pos + 1]);
                let ah_len = (words + 2) * 4;
                if ah_len < 16 || ah_len % 8 != 0 {
                    truncated = true;
                    break;
                }
                ah_len
            }
            _ => break,
        };
        if pos
            .checked_add(ext_len)
            .is_none_or(|end| end > ip_packet.len())
        {
            truncated = true;
            break;
        }
        let nh = ip_packet[pos];
        steps[step_count] = Ipv6ExtStep {
            kind: next_header,
            offset: pos,
            len: ext_len,
            next_header: nh,
        };
        step_count += 1;

        if next_header == 44 {
            let frag_field = u16::from_be_bytes([ip_packet[pos + 2], ip_packet[pos + 3]]);
            let frag_off = frag_field >> 3;
            let mf = (frag_field & 1) != 0;
            if frag_off != 0 || mf {
                is_fragmented = true;
            }
            pos += ext_len;
            next_header = nh;
            if frag_off != 0 {
                is_non_initial_fragment = true;
                break;
            }
            continue;
        }

        pos += ext_len;
        next_header = nh;
    }

    Some(Ipv6ExtWalk {
        steps,
        step_count,
        payload_offset: pos,
        next_header,
        is_non_initial_fragment,
        is_fragmented,
        truncated,
    })
}

// ---------------------------------------------------------------------------
// Fast Zero-Allocation Link Locator, Checksum Verifier & TCP Header Inspector
// ---------------------------------------------------------------------------

/// Ordered VLAN VIDs, with unoccupied slots distinguished from valid VID 0.
pub(crate) type VlanVids = [u16; MAX_VLAN_TAGS];
pub(crate) const NO_VLAN_VIDS: VlanVids = [u16::MAX; MAX_VLAN_TAGS];

/// Locate the inner IPv4/IPv6 slice and VLAN scope without allocating.
pub(crate) fn locate_ip_packet_with_offset(
    linktype: u32,
    data: &[u8],
) -> Option<(u16, usize, &[u8], VlanVids)> {
    let (inner_dlt, base_offset, inner_data) = if linktype == pktap::DLT_PKTAP {
        let view = pktap::inner_frame_view(data)?;
        if view.linktype == pktap::DLT_PKTAP {
            return None;
        }
        (
            view.linktype,
            view.payload_offset,
            data.get(view.payload_offset..)?,
        )
    } else {
        (linktype, 0usize, data)
    };

    let (mut ethertype, mut offset) = match inner_dlt {
        DLT_EN10MB => {
            if inner_data.len() < 14 {
                return None;
            }
            (read_u16(inner_data, 12)?, 14usize)
        }
        DLT_LINUX_SLL => {
            if inner_data.len() < 16 {
                return None;
            }
            (read_u16(inner_data, 14)?, 16usize)
        }
        DLT_LINUX_SLL2 => {
            if inner_data.len() < 20 {
                return None;
            }
            (read_u16(inner_data, 0)?, 20usize)
        }
        DLT_RAW => {
            let et = match inner_data.first()? >> 4 {
                4 => ETH_IPV4,
                6 => ETH_IPV6,
                _ => return None,
            };
            return Some((et, base_offset, inner_data, NO_VLAN_VIDS));
        }
        DLT_NULL | DLT_LOOP => {
            if inner_data.len() < 5 {
                return None;
            }
            let et = match_loopback_family(inner_dlt, inner_data)?;
            return Some((
                et,
                base_offset.checked_add(4)?,
                &inner_data[4..],
                NO_VLAN_VIDS,
            ));
        }
        _ => return None,
    };

    let mut vids = NO_VLAN_VIDS;
    let mut tags = 0usize;
    while VLAN_TYPES.contains(&ethertype) && tags < MAX_VLAN_TAGS {
        if inner_data.len().saturating_sub(offset) < 4 {
            return None;
        }
        vids[tags] = read_u16(inner_data, offset)? & 0x0fff;
        ethertype = read_u16(inner_data, offset + 2)?;
        offset += 4;
        tags += 1;
    }

    if ethertype == ETH_IPV4 || ethertype == ETH_IPV6 {
        let abs_offset = base_offset.checked_add(offset)?;
        Some((ethertype, abs_offset, inner_data.get(offset..)?, vids))
    } else {
        None
    }
}

/// Locate the inner IPv4/IPv6 slice `(ethertype, ip_slice)` without allocating.
fn locate_ip_packet(linktype: u32, data: &[u8]) -> Option<(u16, &[u8])> {
    let (ethertype, _, ip, _) = locate_ip_packet_with_offset(linktype, data)?;
    Some((ethertype, ip))
}

/// IP header and captured upper-layer bytes, bounded by the declared IP length.
pub(crate) struct IpPacketView<'a> {
    pub(crate) proto: u8,
    pub(crate) src_ip: IpAddr,
    pub(crate) dst_ip: IpAddr,
    pub(crate) transport: Option<&'a [u8]>,
    header_len: usize,
    protocol_offset: usize,
    declared_len: usize,
    captured_len: usize,
}

impl<'a> IpPacketView<'a> {
    fn parse(ip: &'a [u8]) -> Option<Self> {
        match ip.first()? >> 4 {
            4 => {
                let header_len = usize::from(ip[0] & 0x0f) * 4;
                let declared_len = usize::from(read_u16(ip, 2)?);
                let captured_len = declared_len.min(ip.len());
                if !(20..=captured_len).contains(&header_len) {
                    return None;
                }
                Some(Self {
                    proto: ip[9],
                    src_ip: Ipv4Addr::from(<[u8; 4]>::try_from(&ip[12..16]).ok()?).into(),
                    dst_ip: Ipv4Addr::from(<[u8; 4]>::try_from(&ip[16..20]).ok()?).into(),
                    transport: (read_u16(ip, 6)? & 0x1fff == 0)
                        .then_some(&ip[header_len..captured_len]),
                    header_len,
                    protocol_offset: 9,
                    declared_len,
                    captured_len,
                })
            }
            6 => {
                let declared_len = 40 + usize::from(read_u16(ip, 4)?);
                let captured_len = declared_len.min(ip.len());
                let walk = walk_ipv6_extensions(&ip[..captured_len])?;
                let protocol_offset = walk
                    .step_count
                    .checked_sub(1)
                    .map_or(6, |last| walk.steps[last].offset);
                Some(Self {
                    proto: walk.next_header,
                    src_ip: Ipv6Addr::from(<[u8; 16]>::try_from(&ip[8..24]).ok()?).into(),
                    dst_ip: Ipv6Addr::from(<[u8; 16]>::try_from(&ip[24..40]).ok()?).into(),
                    transport: (!walk.truncated && !walk.is_non_initial_fragment)
                        .then_some(&ip[walk.payload_offset..captured_len]),
                    header_len: walk.payload_offset,
                    protocol_offset,
                    declared_len,
                    captured_len,
                })
            }
            _ => None,
        }
    }

    pub(crate) fn transport_len(&self) -> usize {
        self.declared_len - self.header_len
    }

    pub(crate) fn transport_payload(
        &self,
        ip_abs_offset: usize,
    ) -> Option<TransportPayloadRef<'a>> {
        let transport = self.transport?;
        let declared_transport_len = self.transport_len();
        match self.proto {
            6 => {
                if transport.len() < 20 {
                    return None;
                }
                let hdr_len = usize::from(transport[12] >> 4) * 4;
                if hdr_len < 20 || hdr_len > declared_transport_len || hdr_len > transport.len() {
                    return None;
                }
                let src_port = read_u16(transport, 0)?;
                let dst_port = read_u16(transport, 2)?;
                let flags = transport[13];
                let window = read_u16(transport, 14)?;
                let payload = transport.get(hdr_len..)?;
                let payload_offset = ip_abs_offset + self.header_len + hdr_len;
                Some(TransportPayloadRef {
                    is_tcp: true,
                    src_port,
                    dst_port,
                    tcp_flags: Some(flags),
                    tcp_window: Some(window),
                    payload,
                    payload_offset,
                })
            }
            17 => {
                if transport.len() < 8 {
                    return None;
                }
                let src_port = read_u16(transport, 0)?;
                let dst_port = read_u16(transport, 2)?;
                let udp_len = usize::from(read_u16(transport, 4)?);
                if udp_len < 8 || udp_len > declared_transport_len {
                    return None;
                }
                let captured_end = udp_len.min(transport.len());
                let payload = transport.get(8..captured_end)?;
                let payload_offset = ip_abs_offset + self.header_len + 8;
                Some(TransportPayloadRef {
                    is_tcp: false,
                    src_port,
                    dst_port,
                    tcp_flags: None,
                    tcp_window: None,
                    payload,
                    payload_offset,
                })
            }
            _ => None,
        }
    }

    pub(crate) fn trigger_fields(&self) -> Option<TriggerFields> {
        let transport = self.transport?;
        match self.proto {
            6 | 17 => Some(TriggerFields::Ports(
                read_u16(transport, 0)?,
                read_u16(transport, 2)?,
            )),
            _ => {
                let (_, id, seq) = icmp_echo(self.proto, transport)?;
                Some(TriggerFields::Echo(id, seq))
            }
        }
    }
}

pub(crate) fn frame_ip(linktype: u32, data: &[u8]) -> Option<(usize, IpPacketView<'_>)> {
    let (offset, ip, _) = frame_ip_with_vlans(linktype, data)?;
    Some((offset, ip))
}

pub(crate) fn frame_ip_with_vlans(
    linktype: u32,
    data: &[u8],
) -> Option<(usize, IpPacketView<'_>, VlanVids)> {
    let (ethertype, offset, ip, vids) = locate_ip_packet_with_offset(linktype, data)?;
    match (ethertype, ip.first()? >> 4) {
        (ETH_IPV4, 4) | (ETH_IPV6, 6) => Some((offset, IpPacketView::parse(ip)?, vids)),
        _ => None,
    }
}

/// Locate a frame's TCP or UDP payload slice and frame-absolute offset without allocating.
pub fn locate_transport_payload(linktype: u32, data: &[u8]) -> Option<TransportPayloadRef<'_>> {
    let (offset, ip) = frame_ip(linktype, data)?;
    ip.transport_payload(offset)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum TriggerFields {
    Ports(u16, u16),
    Echo(u16, u16),
}

/// Returns whether this is an Echo request, followed by its identifier and sequence.
pub(crate) fn icmp_echo(proto: u8, data: &[u8]) -> Option<(bool, u16, u16)> {
    if data.get(1).copied() != Some(0) {
        return None;
    }
    let request = match (proto, *data.first()?) {
        (1, 8) | (58, 128) => true,
        (1, 0) | (58, 129) => false,
        _ => return None,
    };
    Some((request, read_u16(data, 4)?, read_u16(data, 6)?))
}

/// The original IP packet quoted by an ICMP error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IcmpEmbeddedPacket {
    pub proto: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub icmp_id: Option<u16>,
    pub icmp_seq: Option<u16>,
    pub reason: String,
}

fn icmp_quote(proto: u8, icmp: &[u8]) -> Option<(&'static str, IpPacketView<'_>)> {
    let &[kind, code, ..] = icmp else {
        return None;
    };
    if !matches!((proto, kind), (1, 3 | 5 | 11 | 12) | (58, 1..=4)) {
        return None;
    }
    let description = describe_icmp(proto == 58, kind, code);
    let reason = description.code_zh.unwrap_or(description.type_zh);
    Some((reason, IpPacketView::parse(icmp.get(8..)?)?))
}

/// Decode an ICMPv4 or ICMPv6 error quote from a supported capture link type.
pub fn extract_icmp_embedded(frame: &[u8], linktype: u32) -> Option<IcmpEmbeddedPacket> {
    let (_, outer) = frame_ip(linktype, frame)?;
    let (reason, quote) = icmp_quote(outer.proto, outer.transport?)?;
    let mut embedded = IcmpEmbeddedPacket {
        proto: quote.proto,
        src_ip: quote.src_ip,
        dst_ip: quote.dst_ip,
        src_port: None,
        dst_port: None,
        icmp_id: None,
        icmp_seq: None,
        reason: reason.into(),
    };
    match quote.trigger_fields() {
        Some(TriggerFields::Ports(src, dst)) => {
            embedded.src_port = Some(src);
            embedded.dst_port = Some(dst);
        }
        Some(TriggerFields::Echo(id, seq)) => {
            embedded.icmp_id = Some(id);
            embedded.icmp_seq = Some(seq);
        }
        None => {}
    }
    Some(embedded)
}

/// Fast, allocation-free RFC 1071 checksum verifier for IPv4, ICMPv4, ICMPv6, TCP, and UDP.
pub fn verify_frame_checksums(linktype: u32, data: &[u8]) -> FrameChecksums {
    let Some((ethertype, ip)) = locate_ip_packet(linktype, data) else {
        return FrameChecksums::default();
    };
    let mut out = FrameChecksums::default();

    if ethertype == ETH_IPV4 {
        let Some(&first) = ip.first() else {
            return out;
        };
        if first >> 4 != 4 {
            return out;
        }
        let ihl = usize::from(first & 0x0f) * 4;
        if ihl < 20 {
            return out;
        }
        if ip.len() < ihl {
            out.ipv4 = Some(ChecksumStatus::Truncated);
            return out;
        }
        let total_len = read_u16(ip, 2).map(usize::from).unwrap_or(0);
        if total_len < ihl {
            return out;
        }
        out.ipv4 = Some(verify_standard_checksum(0, &ip[..ihl], 10));

        let frag = read_u16(ip, 6).unwrap_or(0);
        let proto = ip[9];
        let src: [u8; 4] = ip[12..16].try_into().unwrap();
        let dst: [u8; 4] = ip[16..20].try_into().unwrap();
        let complete_ip = ip.len() >= total_len;
        let ip_end = ip.len().min(total_len);
        let payload = &ip[ihl..ip_end];
        let ip_payload_declared = total_len - ihl;
        let fragmented = (frag & 0x3fff) != 0;

        if frag & 0x1fff != 0 {
            return out;
        }

        match proto {
            1 => {
                let status = if fragmented || !complete_ip || payload.len() < 4 {
                    ChecksumStatus::Truncated
                } else {
                    verify_standard_checksum(0, payload, 2)
                };
                out.transport = Some((ProtocolKind::Icmpv4, status));
            }
            6 => {
                let status = if fragmented || !complete_ip || payload.len() < 20 {
                    ChecksumStatus::Truncated
                } else {
                    let pseudo = ipv4_pseudo_header_sum(src, dst, 6, ip_payload_declared as u16);
                    verify_standard_checksum(pseudo, payload, 16)
                };
                out.transport = Some((ProtocolKind::Tcp, status));
            }
            17 => {
                let status = if payload.len() < 8 {
                    ChecksumStatus::Truncated
                } else {
                    let udp_len = usize::from(read_u16(payload, 4).unwrap_or(0));
                    let valid_udp = !fragmented
                        && (8..=ip_payload_declared).contains(&udp_len)
                        && payload.len() >= udp_len;
                    let slice = if valid_udp {
                        &payload[..udp_len]
                    } else {
                        payload
                    };
                    let pseudo = ipv4_pseudo_header_sum(src, dst, 17, udp_len as u16);
                    verify_udp_checksum(pseudo, slice, false, valid_udp)
                };
                out.transport = Some((ProtocolKind::Udp, status));
            }
            _ => {}
        }
    } else if ethertype == ETH_IPV6 {
        if ip.len() < 40 || ip[0] >> 4 != 6 {
            return out;
        }
        let payload_len = usize::from(read_u16(ip, 4).unwrap_or(0));
        let total_len = 40usize.saturating_add(payload_len);
        let complete_ip = ip.len() >= total_len;
        let ip_bounded = &ip[..ip.len().min(total_len)];
        let Some(walk) = walk_ipv6_extensions(ip_bounded) else {
            return out;
        };
        if walk.truncated || walk.is_non_initial_fragment {
            return out;
        }
        let src: [u8; 16] = ip[8..24].try_into().unwrap();
        let dst: [u8; 16] = ip[24..40].try_into().unwrap();
        let payload = &ip_bounded[walk.payload_offset..];
        let upper_declared = total_len.saturating_sub(walk.payload_offset);

        match walk.next_header {
            6 => {
                let status = if walk.is_fragmented || !complete_ip || payload.len() < 20 {
                    ChecksumStatus::Truncated
                } else {
                    let pseudo = ipv6_pseudo_header_sum(src, dst, 6, upper_declared as u32);
                    verify_standard_checksum(pseudo, payload, 16)
                };
                out.transport = Some((ProtocolKind::Tcp, status));
            }
            17 => {
                let status = if payload.len() < 8 {
                    ChecksumStatus::Truncated
                } else {
                    let udp_len = usize::from(read_u16(payload, 4).unwrap_or(0));
                    let valid_udp = !walk.is_fragmented
                        && (8..=upper_declared).contains(&udp_len)
                        && payload.len() >= udp_len;
                    let slice = if valid_udp {
                        &payload[..udp_len]
                    } else {
                        payload
                    };
                    let pseudo = ipv6_pseudo_header_sum(src, dst, 17, udp_len as u32);
                    verify_udp_checksum(pseudo, slice, true, valid_udp)
                };
                out.transport = Some((ProtocolKind::Udp, status));
            }
            58 => {
                let status = if walk.is_fragmented || !complete_ip || payload.len() < 4 {
                    ChecksumStatus::Truncated
                } else {
                    let pseudo = ipv6_pseudo_header_sum(src, dst, 58, upper_declared as u32);
                    verify_standard_checksum(pseudo, payload, 2)
                };
                out.transport = Some((ProtocolKind::Icmpv6, status));
            }
            _ => {}
        }
    }

    out
}

/// Fast, allocation-free TCP header & options parser for flow diagnostics.
pub fn inspect_tcp_header(linktype: u32, data: &[u8]) -> Option<TcpHeaderInfo> {
    let (ethertype, ip) = locate_ip_packet(linktype, data)?;
    let (tcp, declared_tcp_len) = if ethertype == ETH_IPV4 {
        if ip.len() < 20 || ip[0] >> 4 != 4 {
            return None;
        }
        let ihl = usize::from(ip[0] & 0x0f) * 4;
        let total_len = usize::from(read_u16(ip, 2)?);
        if ihl < 20 || total_len < ihl || ip.len() < ihl {
            return None;
        }
        if read_u16(ip, 6)? & 0x1fff != 0 || ip[9] != 6 {
            return None;
        }
        let end = ip.len().min(total_len);
        (&ip[ihl..end], total_len - ihl)
    } else {
        if ip.len() < 40 || ip[0] >> 4 != 6 {
            return None;
        }
        let payload_len = usize::from(read_u16(ip, 4)?);
        let total_len = 40 + payload_len;
        let ip_bounded = &ip[..ip.len().min(total_len)];
        let walk = walk_ipv6_extensions(ip_bounded)?;
        if walk.truncated || walk.is_non_initial_fragment || walk.next_header != 6 {
            return None;
        }
        (
            &ip_bounded[walk.payload_offset..],
            total_len.saturating_sub(walk.payload_offset),
        )
    };

    if tcp.len() < 20 {
        return None;
    }
    let data_offset = tcp[12] >> 4;
    let hdr_len = usize::from(data_offset) * 4;
    if hdr_len < 20 || hdr_len > declared_tcp_len {
        return None;
    }

    let mut info = TcpHeaderInfo {
        src_port: read_u16(tcp, 0)?,
        dst_port: read_u16(tcp, 2)?,
        seq: read_u32(tcp, 4)?,
        ack: read_u32(tcp, 8)?,
        header_len: hdr_len as u8,
        flags: tcp[13],
        window: read_u16(tcp, 14)?,
        checksum: read_u16(tcp, 16)?,
        urgent_ptr: read_u16(tcp, 18)?,
        payload_len: declared_tcp_len - hdr_len,
        mss: None,
        window_scale: None,
        sack_permitted: false,
        ts_val: None,
        ts_ecr: None,
    };

    let opts_end = tcp.len().min(hdr_len);
    if opts_end > 20 {
        let opts = &tcp[20..opts_end];
        let mut i = 0usize;
        while i < opts.len() {
            match opts[i] {
                0 => break,
                1 => i += 1,
                kind => {
                    if i + 2 > opts.len() {
                        break;
                    }
                    let len = usize::from(opts[i + 1]);
                    if len < 2 || i + len > opts.len() {
                        break;
                    }
                    match kind {
                        2 if len == 4 => {
                            info.mss = read_u16(opts, i + 2);
                        }
                        3 if len == 3 => {
                            info.window_scale = Some(opts[i + 2]);
                        }
                        4 if len == 2 => {
                            info.sack_permitted = true;
                        }
                        8 if len == 10 => {
                            info.ts_val = read_u32(opts, i + 2);
                            info.ts_ecr = read_u32(opts, i + 6);
                        }
                        _ => {}
                    }
                    i += len;
                }
            }
        }
    }

    Some(info)
}

// ---------------------------------------------------------------------------
// Semantic Naming Helpers
// ---------------------------------------------------------------------------

fn write_mac(out: &mut String, bytes: &[u8; 6]) {
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
}

fn format_mac(bytes: &[u8; 6]) -> String {
    let mut out = String::with_capacity(17);
    write_mac(&mut out, bytes);
    out
}

fn format_mac_annotated(bytes: &[u8; 6]) -> String {
    let suffix = if *bytes == [0xff; 6] {
        " (Broadcast)"
    } else if bytes[0] & 0x01 != 0 {
        " (Multicast)"
    } else {
        ""
    };
    let mut out = String::with_capacity(17 + suffix.len());
    write_mac(&mut out, bytes);
    out.push_str(suffix);
    out
}

fn ethertype_name(et: u16) -> Option<&'static str> {
    match et {
        0x0800 => Some("IPv4"),
        0x0806 => Some("ARP"),
        0x0842 => Some("Wake-on-LAN"),
        0x8035 => Some("RARP"),
        0x8100 => Some("802.1Q VLAN"),
        0x86dd => Some("IPv6"),
        0x8847 => Some("MPLS Unicast"),
        0x8848 => Some("MPLS Multicast"),
        0x8863 => Some("PPPoE Discovery"),
        0x8864 => Some("PPPoE Session"),
        0x888e => Some("EAPOL"),
        0x88a8 => Some("802.1ad QinQ"),
        0x88cc => Some("LLDP"),
        0x9100 => Some("802.1Q Legacy"),
        _ => None,
    }
}

fn format_ethertype(et: u16) -> String {
    if let Some(name) = ethertype_name(et) {
        format!("0x{et:04x} ({name})")
    } else if et <= 1500 {
        format!("0x{et:04x} (IEEE 802.3 Length {et})")
    } else {
        format!("0x{et:04x}")
    }
}

fn dlt_name(dlt: u32) -> &'static str {
    match dlt {
        0 => "NULL/Loopback",
        1 => "Ethernet",
        101 => "Raw IP",
        108 => "OpenBSD Loopback",
        113 => "Linux SLL",
        127 => "IEEE 802.11 Radiotap",
        258 => "Apple PKTAP",
        276 => "Linux SLL2",
        _ => "Unknown",
    }
}

fn vlan_pcp_name(pcp: u16) -> &'static str {
    match pcp {
        0 => "Best Effort",
        1 => "Background",
        2 => "Excellent Effort",
        3 => "Critical Apps",
        4 => "Video",
        5 => "Voice",
        6 => "Internetwork Control",
        7 => "Network Control",
        _ => "Unknown",
    }
}

fn sll_packet_type_name(pkt_type: u16) -> &'static str {
    match pkt_type {
        0 => "Unicast to us",
        1 => "Broadcast",
        2 => "Multicast",
        3 => "Unicast to another host",
        4 => "Outgoing",
        _ => "Unknown",
    }
}

fn arphrd_name(arphrd: u16) -> Option<&'static str> {
    match arphrd {
        1 => Some("Ethernet"),
        6 => Some("IEEE 802"),
        512 => Some("PPP"),
        772 => Some("Loopback"),
        801 => Some("IEEE 802.11"),
        803 => Some("IEEE 802.11 Radiotap"),
        65534 => Some("None/TUN"),
        _ => None,
    }
}

fn dscp_name(dscp: u8) -> &'static str {
    match dscp {
        0 => "CS0 (Default)",
        8 => "CS1",
        10 => "AF11",
        12 => "AF12",
        14 => "AF13",
        16 => "CS2",
        18 => "AF21",
        20 => "AF22",
        22 => "AF23",
        24 => "CS3",
        26 => "AF31",
        28 => "AF32",
        30 => "AF33",
        32 => "CS4",
        34 => "AF41",
        36 => "AF42",
        38 => "AF43",
        40 => "CS5",
        44 => "VA",
        46 => "EF",
        48 => "CS6",
        56 => "CS7",
        _ => "Custom",
    }
}

fn ecn_name(ecn: u8) -> &'static str {
    match ecn {
        0 => "Not-ECT",
        1 => "ECT(1)",
        2 => "ECT(0)",
        3 => "CE",
        _ => "Unknown",
    }
}

fn ip_protocol_name(proto: u8) -> &'static str {
    match proto {
        0 => "Hop-by-Hop Options",
        1 => "ICMP",
        2 => "IGMP",
        4 => "IP-in-IP",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6-in-IPv4",
        43 => "IPv6 Routing",
        44 => "IPv6 Fragment",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        59 => "No Next Header",
        60 => "IPv6 Destination Options",
        89 => "OSPF",
        103 => "PIM",
        112 => "VRRP",
        132 => "SCTP",
        _ => "Unknown",
    }
}

fn well_known_port(port: u16, is_tcp: bool) -> Option<&'static str> {
    if is_tcp {
        match port {
            20 => Some("FTP-Data"),
            21 => Some("FTP"),
            22 => Some("SSH"),
            23 => Some("Telnet"),
            25 => Some("SMTP"),
            53 => Some("DNS"),
            80 => Some("HTTP"),
            110 => Some("POP3"),
            143 => Some("IMAP"),
            443 => Some("HTTPS"),
            465 => Some("SMTPS"),
            587 => Some("Submission"),
            853 => Some("DoT"),
            993 => Some("IMAPS"),
            995 => Some("POP3S"),
            1433 => Some("MSSQL"),
            3306 => Some("MySQL"),
            3389 => Some("RDP"),
            5432 => Some("PostgreSQL"),
            6379 => Some("Redis"),
            8080 => Some("HTTP-Alt"),
            8443 => Some("HTTPS-Alt"),
            _ => None,
        }
    } else {
        match port {
            53 => Some("DNS"),
            67 => Some("DHCP Server"),
            68 => Some("DHCP Client"),
            69 => Some("TFTP"),
            123 => Some("NTP"),
            137 => Some("NetBIOS-NS"),
            138 => Some("NetBIOS-DGM"),
            161 => Some("SNMP"),
            162 => Some("SNMP-Trap"),
            443 => Some("QUIC"),
            500 => Some("IKE"),
            514 => Some("Syslog"),
            546 => Some("DHCPv6 Client"),
            547 => Some("DHCPv6 Server"),
            1900 => Some("SSDP"),
            4500 => Some("IPsec NAT-T"),
            5353 => Some("mDNS"),
            5355 => Some("LLMNR"),
            51820 => Some("WireGuard"),
            _ => None,
        }
    }
}

fn format_port(port: u16, is_tcp: bool) -> String {
    match well_known_port(port, is_tcp) {
        Some(svc) => format!("{port} ({svc})"),
        None => port.to_string(),
    }
}

fn write_tcp_flags_names(out: &mut String, flags: u8) -> bool {
    // Conventional Wireshark-friendly order: SYN/FIN/RST/PSH/ACK/URG/ECE/CWR.
    const BITS: [(u8, &str); 8] = [
        (0x02, "SYN"),
        (0x01, "FIN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x10, "ACK"),
        (0x20, "URG"),
        (0x40, "ECE"),
        (0x80, "CWR"),
    ];
    let mut wrote_any = false;
    for (mask, label) in BITS {
        if flags & mask != 0 {
            if wrote_any {
                out.push_str(", ");
            }
            out.push_str(label);
            wrote_any = true;
        }
    }
    wrote_any
}

#[cfg(test)]
fn format_tcp_flags_names(flags: u8) -> String {
    if flags == 0 {
        return "none".into();
    }
    let mut out = String::with_capacity(24);
    write_tcp_flags_names(&mut out, flags);
    out
}

fn format_ipv4_flags(frag: u16) -> String {
    let mut out = String::with_capacity(32);
    let mut has_flag = false;
    for (mask, label) in [(0x8000u16, "Reserved"), (0x4000, "DF"), (0x2000, "MF")] {
        if frag & mask != 0 {
            if has_flag {
                out.push_str(", ");
            }
            out.push_str(label);
            has_flag = true;
        }
    }
    let byte_offset = usize::from(frag & 0x1fff) * 8;
    if has_flag {
        let _ = write!(out, " · offset {byte_offset}");
    } else {
        let _ = write!(out, "offset {byte_offset}");
    }
    out
}

fn format_ipv4_options(opts: &[u8]) -> String {
    let mut items = Vec::new();
    let mut i = 0usize;
    let mut nop_run = 0usize;
    let flush_nops = |nop_run: &mut usize, items: &mut Vec<String>| {
        if *nop_run == 1 {
            items.push("NOP".into());
        } else if *nop_run > 1 {
            items.push(format!("NOP × {}", *nop_run));
        }
        *nop_run = 0;
    };
    while i < opts.len() {
        match opts[i] {
            0 => {
                flush_nops(&mut nop_run, &mut items);
                items.push("EOL".into());
                break;
            }
            1 => {
                nop_run += 1;
                i += 1;
            }
            kind => {
                flush_nops(&mut nop_run, &mut items);
                if i + 2 > opts.len() {
                    items.push(format!("Option {kind} (truncated)"));
                    break;
                }
                let len = usize::from(opts[i + 1]);
                if len < 2 || i + len > opts.len() {
                    items.push(format!("Option {kind} (invalid len {len})"));
                    break;
                }
                let label = match kind {
                    7 => format!("Record Route ({len} B)"),
                    68 => format!("Timestamp ({len} B)"),
                    131 => format!("LSRR ({len} B)"),
                    137 => format!("SSRR ({len} B)"),
                    148 => {
                        if len == 4 {
                            let val = u16::from_be_bytes([opts[i + 2], opts[i + 3]]);
                            if val == 0 {
                                "Router Alert (Router shall examine packet)".into()
                            } else {
                                format!("Router Alert ({val})")
                            }
                        } else {
                            format!("Router Alert ({len} B)")
                        }
                    }
                    _ => format!("Option {kind} ({len} B)"),
                };
                items.push(label);
                i += len;
            }
        }
    }
    flush_nops(&mut nop_run, &mut items);
    if items.is_empty() {
        format!("{} B", opts.len())
    } else {
        items.join(", ")
    }
}

/// Severity of the outer ICMP message, derived from its type and code.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum IcmpSeverity {
    Normal = 0,
    Warn = 1,
    Error = 2,
}

/// Display formats the concise Chinese message summary. The English fields
/// retain the standard type and code labels for packet details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IcmpDescription {
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub type_label: &'static str,
    pub code_label: Option<&'static str>,
    pub severity: IcmpSeverity,
    type_zh: &'static str,
    code_zh: Option<&'static str>,
}

impl std::fmt::Display for IcmpDescription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.type_zh)?;
        if let Some(reason) = self.code_zh {
            write!(f, " · {reason}")?;
        }
        write!(f, "（Type {} / Code {}）", self.icmp_type, self.icmp_code)
    }
}

/// Describe ICMPv4 or ICMPv6 using its numeric type and code.
pub fn describe_icmp(is_v6: bool, icmp_type: u8, icmp_code: u8) -> IcmpDescription {
    let ((type_zh, type_label), code) = if is_v6 {
        (
            icmpv6_type_labels(icmp_type),
            icmpv6_code_labels(icmp_type, icmp_code),
        )
    } else {
        (
            icmpv4_type_labels(icmp_type),
            icmpv4_code_labels(icmp_type, icmp_code),
        )
    };
    let severity = match (is_v6, icmp_type, icmp_code) {
        (false, 3, 4) | (false, 4 | 5 | 11, _) | (true, 2 | 3 | 137, _) => IcmpSeverity::Warn,
        (false, 3 | 12, _) | (true, 1 | 4, _) => IcmpSeverity::Error,
        _ => IcmpSeverity::Normal,
    };
    IcmpDescription {
        icmp_type,
        icmp_code,
        type_label,
        code_label: code.map(|(_, label)| label),
        severity,
        type_zh,
        code_zh: code.map(|(reason, _)| reason),
    }
}

fn icmpv4_type_labels(kind: u8) -> (&'static str, &'static str) {
    match kind {
        0 => ("回显应答", "Echo Reply"),
        3 => ("目的不可达", "Destination Unreachable"),
        4 => ("源抑制", "Source Quench"),
        5 => ("重定向", "Redirect"),
        8 => ("回显请求", "Echo Request"),
        9 => ("路由器通告", "Router Advertisement"),
        10 => ("路由器请求", "Router Solicitation"),
        11 => ("超时", "Time Exceeded"),
        12 => ("参数问题", "Parameter Problem"),
        13 => ("时间戳请求", "Timestamp Request"),
        14 => ("时间戳应答", "Timestamp Reply"),
        _ => ("未知 ICMP 类型", "Unknown"),
    }
}

fn icmpv4_code_labels(kind: u8, code: u8) -> Option<(&'static str, &'static str)> {
    match (kind, code) {
        (3, 0) => Some(("网络不可达", "Network Unreachable")),
        (3, 1) => Some(("主机不可达", "Host Unreachable")),
        (3, 2) => Some(("协议不可达", "Protocol Unreachable")),
        (3, 3) => Some(("端口不可达", "Port Unreachable")),
        (3, 4) => Some(("需要分片", "Fragmentation Needed (DF set)")),
        (3, 5) => Some(("源路由失败", "Source Route Failed")),
        (3, 6) => Some(("未知目的网络", "Destination Network Unknown")),
        (3, 7) => Some(("未知目的主机", "Destination Host Unknown")),
        (3, 8) => Some(("源主机隔离", "Source Host Isolated")),
        (3, 9) => Some(("网络访问被禁止", "Network Administratively Prohibited")),
        (3, 10) => Some(("主机访问被禁止", "Host Administratively Prohibited")),
        (3, 11) => Some(("此服务类型的网络不可达", "Network Unreachable for TOS")),
        (3, 12) => Some(("此服务类型的主机不可达", "Host Unreachable for TOS")),
        (3, 13) => Some(("通信被禁止", "Communication Administratively Prohibited")),
        (3, 14) => Some(("违反主机优先级", "Host Precedence Violation")),
        (3, 15) => Some(("优先级低于门限", "Precedence Cutoff in Effect")),
        (5, 0) => Some(("网络重定向", "Redirect for Network")),
        (5, 1) => Some(("主机重定向", "Redirect for Host")),
        (5, 2) => Some(("按服务类型和网络重定向", "Redirect for TOS & Network")),
        (5, 3) => Some(("按服务类型和主机重定向", "Redirect for TOS & Host")),
        (11, 0) => Some(("TTL 超时", "TTL Exceeded in Transit")),
        (11, 1) => Some(("分片重组超时", "Fragment Reassembly Time Exceeded")),
        (12, 0) => Some(("指针标明错误位置", "Pointer Indicates Error")),
        (12, 1) => Some(("缺少必需选项", "Missing Required Option")),
        (12, 2) => Some(("长度错误", "Bad Length")),
        _ => None,
    }
}

fn icmpv6_type_labels(kind: u8) -> (&'static str, &'static str) {
    match kind {
        1 => ("目的不可达", "Destination Unreachable"),
        2 => ("报文过大", "Packet Too Big"),
        3 => ("超时", "Time Exceeded"),
        4 => ("参数问题", "Parameter Problem"),
        128 => ("回显请求", "Echo Request"),
        129 => ("回显应答", "Echo Reply"),
        130 => ("组播侦听查询", "Multicast Listener Query"),
        131 => ("组播侦听报告", "Multicast Listener Report"),
        132 => ("组播侦听结束", "Multicast Listener Done"),
        133 => ("路由器请求", "Router Solicitation"),
        134 => ("路由器通告", "Router Advertisement"),
        135 => ("邻居请求", "Neighbor Solicitation"),
        136 => ("邻居通告", "Neighbor Advertisement"),
        137 => ("重定向", "Redirect"),
        143 => ("MLDv2 报告", "MLDv2 Report"),
        _ => ("未知 ICMPv6 类型", "Unknown"),
    }
}

fn icmpv6_code_labels(kind: u8, code: u8) -> Option<(&'static str, &'static str)> {
    match (kind, code) {
        (1, 0) => Some(("无到达目的地的路由", "No Route to Destination")),
        (1, 1) => Some(("通信被禁止", "Administratively Prohibited")),
        (1, 2) => Some(("超出源地址作用域", "Beyond Scope of Source Address")),
        (1, 3) => Some(("地址不可达", "Address Unreachable")),
        (1, 4) => Some(("端口不可达", "Port Unreachable")),
        (1, 5) => Some(("源地址未通过策略检查", "Source Address Failed Policy")),
        (1, 6) => Some(("目的路由被拒绝", "Reject Route to Destination")),
        (3, 0) => Some(("跳数超限", "Hop Limit Exceeded in Transit")),
        (3, 1) => Some(("分片重组超时", "Fragment Reassembly Time Exceeded")),
        (4, 0) => Some(("首部字段错误", "Erroneous Header Field")),
        (4, 1) => Some(("未知下一首部", "Unrecognized Next Header")),
        (4, 2) => Some(("未知 IPv6 选项", "Unrecognized IPv6 Option")),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// DecodeSink
// ---------------------------------------------------------------------------

struct DecodeSink<'a> {
    fields: Option<&'a mut Vec<Field>>,
    source_mac: Option<[u8; 6]>,
    destination_mac: Option<[u8; 6]>,
    source_ip: Option<IpAddr>,
    destination_ip: Option<IpAddr>,
    source_port: Option<u16>,
    destination_port: Option<u16>,
    tcp_flags: Option<u8>,
    icmpv4_kind: Option<Icmpv4Kind>,
}

impl<'a> DecodeSink<'a> {
    fn new(fields: Option<&'a mut Vec<Field>>) -> Self {
        Self {
            fields,
            source_mac: None,
            destination_mac: None,
            source_ip: None,
            destination_ip: None,
            source_port: None,
            destination_port: None,
            tcp_flags: None,
            icmpv4_kind: None,
        }
    }

    fn add_with(
        &mut self,
        name: &str,
        offset: usize,
        len: usize,
        data: &[u8],
        value: impl FnOnce() -> String,
    ) {
        if let Some(fields) = self.fields.as_deref_mut() {
            if offset.checked_add(len).is_some_and(|end| end <= data.len()) {
                fields.push(Field {
                    name: name.into(),
                    value: value(),
                    offset,
                    len,
                });
            }
        }
    }

    fn add(&mut self, name: &str, offset: usize, len: usize, data: &[u8]) {
        if let Some(fields) = self.fields.as_deref_mut() {
            add(fields, name, offset, len, data);
        }
    }
}

pub fn decode_frame_summary(linktype: u32, data: &[u8]) -> FrameHeaderSummary {
    let mut sink = DecodeSink::new(None);
    let (protocol, summary) = decode_inner(linktype, data, &mut sink);
    let protocol_kind = protocol_kind(&protocol);
    FrameHeaderSummary {
        protocol,
        protocol_kind,
        summary,
        source_mac: sink.source_mac.map(|bytes| format_mac(&bytes)),
        destination_mac: sink.destination_mac.map(|bytes| format_mac(&bytes)),
        source_ip: sink.source_ip.map(|addr| addr.to_string()),
        destination_ip: sink.destination_ip.map(|addr| addr.to_string()),
        icmpv4_kind: sink.icmpv4_kind,
    }
}

/// Summary-only frame decoder that skips all per-field allocations and RFC 1071
/// checksum calculations while returning the exact same protocol, summary, MAC/IP
/// endpoints, transport ports, TCP flags, and ICMPv4 kind as full decoding.
pub fn decode_summary_only(linktype: u32, data: &[u8]) -> DecodedFrameSummary {
    let mut sink = DecodeSink::new(None);
    let (protocol, summary) = decode_inner(linktype, data, &mut sink);
    let protocol_kind = protocol_kind(&protocol);
    DecodedFrameSummary {
        protocol,
        protocol_kind,
        summary,
        source_mac: sink.source_mac.map(|bytes| format_mac(&bytes)),
        destination_mac: sink.destination_mac.map(|bytes| format_mac(&bytes)),
        source_ip: sink.source_ip.map(|addr| addr.to_string()),
        destination_ip: sink.destination_ip.map(|addr| addr.to_string()),
        source_port: sink.source_port,
        destination_port: sink.destination_port,
        tcp_flags: sink.tcp_flags,
        icmpv4_kind: sink.icmpv4_kind,
    }
}

/// Fast internal summary-only path for `Capture` ingestion that avoids allocating
/// endpoint strings not stored on `Packet`.
pub(crate) fn decode_summary_only_packet(
    linktype: u32,
    data: &[u8],
) -> (String, ProtocolKind, Option<Icmpv4Kind>, String) {
    let mut sink = DecodeSink::new(None);
    let (protocol, summary) = decode_inner(linktype, data, &mut sink);
    let kind = protocol_kind(&protocol);
    let icmpv4_kind = if protocol == "ICMP" {
        sink.icmpv4_kind
    } else {
        None
    };
    (protocol, kind, icmpv4_kind, summary)
}

pub(crate) fn decode(linktype: u32, data: &[u8]) -> (String, String, Vec<Field>) {
    let mut fields = Vec::new();
    let mut sink = DecodeSink::new(Some(&mut fields));
    let (protocol, summary) = decode_inner(linktype, data, &mut sink);
    (protocol, summary, fields)
}

fn decode_inner(linktype: u32, data: &[u8], sink: &mut DecodeSink<'_>) -> (String, String) {
    if linktype == pktap::DLT_PKTAP {
        return decode_pktap(data, sink);
    }
    let (ethertype, offset, link_label) = match linktype {
        DLT_EN10MB => {
            let (et, off) = ethernet(data, 0, sink);
            (et, off, Some("Ethernet"))
        }
        DLT_LINUX_SLL => {
            let (et, off) = linux_sll(data, sink);
            (et, off, Some("Linux SLL"))
        }
        DLT_LINUX_SLL2 => {
            let (et, off) = linux_sll2(data, sink);
            (et, off, Some("Linux SLL2"))
        }
        DLT_RAW => {
            let (et, off) = raw_ip(data);
            (et, off, None)
        }
        DLT_NULL | DLT_LOOP => {
            let (et, off) = null_ip(data, linktype, sink);
            (et, off, None)
        }
        _ => {
            return (
                format!("LINKTYPE {linktype}"),
                "Unsupported link type".into(),
            )
        }
    };
    if let Some(label) = link_label {
        match ethertype {
            Some(ETH_IPV4) | Some(ETH_IPV6) => {}
            Some(ETH_ARP) => {
                return arp(data, offset, sink);
            }
            Some(other) => {
                let summary = if linktype == DLT_EN10MB {
                    ethertype_name(other)
                        .map(|n| format!("0x{other:04x} ({n})"))
                        .unwrap_or_default()
                } else {
                    format_ethertype(other)
                };
                return (label.into(), summary);
            }
            None => {
                let msg = match linktype {
                    DLT_EN10MB => "Truncated Ethernet header",
                    DLT_LINUX_SLL => "Truncated Linux SLL header",
                    DLT_LINUX_SLL2 => "Truncated Linux SLL2 header",
                    _ => "Truncated link-layer header",
                };
                return ("Malformed/partial".into(), msg.into());
            }
        }
    } else if ethertype.is_none() {
        return (
            "Malformed/partial".into(),
            "Invalid or truncated link-layer header".into(),
        );
    }
    let ip_offset = offset;
    let Some(version) = data.get(ip_offset).map(|v| v >> 4) else {
        return ("Malformed/partial".into(), "Truncated IP header".into());
    };
    let expected = if version == 4 {
        ETH_IPV4
    } else if version == 6 {
        ETH_IPV6
    } else {
        0
    };
    if expected == 0 || (ethertype.is_some() && ethertype != Some(expected)) {
        return (
            "Malformed/partial".into(),
            "Invalid IP version or EtherType".into(),
        );
    }
    if version == 4 {
        ipv4(data, ip_offset, sink)
    } else {
        ipv6(data, ip_offset, sink)
    }
}

/// Map the compatibility display label to a stable wire-protocol enum. The
/// labels are one-to-one for these variants (`ICMP` and `ICMPv6` stay distinct).
pub(crate) fn protocol_kind(label: &str) -> ProtocolKind {
    match label {
        "Ethernet" => ProtocolKind::Ethernet,
        "ARP" => ProtocolKind::Arp,
        "IPv4" => ProtocolKind::Ipv4,
        "IPv6" => ProtocolKind::Ipv6,
        "ICMP" => ProtocolKind::Icmpv4,
        "ICMPv6" => ProtocolKind::Icmpv6,
        "TCP" => ProtocolKind::Tcp,
        "UDP" => ProtocolKind::Udp,
        "Malformed/partial" => ProtocolKind::Malformed,
        "Linux SLL" | "Linux SLL2" => ProtocolKind::LinkType,
        _ if label.starts_with("LINKTYPE ") => ProtocolKind::LinkType,
        _ => ProtocolKind::Other,
    }
}

/// Extract the outer ICMPv4 type byte only when the actual link/IP headers are
/// complete enough to locate it. This cheap tag path is used during ingestion;
/// it does not build or retain protocol layers.
pub(crate) fn icmpv4_kind(linktype: u32, data: &[u8]) -> Option<Icmpv4Kind> {
    let (ethertype, ip) = locate_ip_packet(linktype, data)?;
    if ethertype != ETH_IPV4 {
        return None;
    }
    let first = *ip.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(first & 0x0f).checked_mul(4)?;
    if ihl < 20 || ip.len() < ihl {
        return None;
    }
    let total = usize::from(read_u16(ip, 2)?);
    if total < ihl + 1 || ip[9] != 1 {
        return None;
    }
    if read_u16(ip, 6)? & 0x1fff != 0 {
        return None;
    }
    (total > ihl && ip.len() > ihl).then(|| Icmpv4Kind::from_type_number(ip[ihl]))
}

/// Build explicit protocol and field ownership metadata for the compatibility
/// decoder's flat field list. Ownership is assigned by absolute byte ranges,
/// never by field-name matching, so repeated names in quoted packets remain
/// unambiguous.
pub(crate) fn protocol_metadata(
    linktype: u32,
    data: &[u8],
    fields: &[Field],
) -> (ProtocolKind, Option<Icmpv4Kind>, Vec<ProtocolLayer>) {
    let mut layers = Vec::new();
    let mut headers = Vec::<(usize, usize, usize)>::new(); // layer, start, end
    let mut icmpv4_kind = None;
    let (protocol_kind, _) = if linktype == pktap::DLT_PKTAP {
        let Some(inner) = pktap::inner_frame_view(data) else {
            let layer = push_layer(
                &mut layers,
                ProtocolKind::Pktap,
                None,
                0,
                data.len(),
                None,
                Some(data.len()),
            );
            headers.push((layer, 0, data.len()));
            assign_fields(fields, &mut layers, &headers);
            return (ProtocolKind::Malformed, None, layers);
        };
        let layer = push_layer(
            &mut layers,
            ProtocolKind::Pktap,
            None,
            0,
            data.len(),
            None,
            Some(inner.payload_offset),
        );
        headers.push((layer, 0, inner.payload_offset.min(data.len())));
        if inner.linktype == pktap::DLT_PKTAP {
            assign_fields(fields, &mut layers, &headers);
            return (ProtocolKind::Malformed, None, layers);
        }
        let inner_data = data.get(inner.payload_offset..).unwrap_or_default();
        let kind = walk_link(
            inner.linktype,
            inner_data,
            Some(layer),
            inner.payload_offset,
            &mut layers,
            &mut headers,
            &mut icmpv4_kind,
        );
        (kind, ())
    } else {
        let kind = walk_link(
            linktype,
            data,
            None,
            0,
            &mut layers,
            &mut headers,
            &mut icmpv4_kind,
        );
        (kind, ())
    };
    assign_fields(fields, &mut layers, &headers);
    for layer_index in 0..layers.len() {
        let offset = layers[layer_index].offset;
        match layers[layer_index].protocol {
            ProtocolKind::Vlan => {
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset,
                    4,
                    "VLAN PCP",
                    0,
                    3,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset,
                    4,
                    "VLAN DEI",
                    3,
                    1,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset,
                    4,
                    "VLAN ID",
                    4,
                    12,
                );
            }
            ProtocolKind::Ipv4 => {
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset,
                    1,
                    "IPv4 version",
                    0,
                    4,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset,
                    1,
                    "IPv4 header length",
                    4,
                    4,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset + 1,
                    1,
                    "IPv4 DSCP",
                    0,
                    6,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset + 1,
                    1,
                    "IPv4 ECN",
                    6,
                    2,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset + 6,
                    2,
                    "IPv4 flags",
                    0,
                    3,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset + 6,
                    2,
                    "IPv4 Reserved",
                    0,
                    1,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset + 6,
                    2,
                    "IPv4 DF",
                    1,
                    1,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset + 6,
                    2,
                    "IPv4 MF",
                    2,
                    1,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset + 6,
                    2,
                    "IPv4 fragment offset",
                    3,
                    13,
                );
            }
            ProtocolKind::Ipv6 => {
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset,
                    4,
                    "IPv6 version",
                    0,
                    4,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset,
                    4,
                    "IPv6 traffic class",
                    4,
                    8,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset,
                    4,
                    "IPv6 flow label",
                    12,
                    20,
                );
            }
            ProtocolKind::Tcp => {
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset + 12,
                    1,
                    "TCP data offset",
                    0,
                    4,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset + 12,
                    1,
                    "TCP reserved",
                    4,
                    4,
                );
                for (bit, label) in [
                    (0u8, "CWR"),
                    (1, "ECE"),
                    (2, "URG"),
                    (3, "ACK"),
                    (4, "PSH"),
                    (5, "RST"),
                    (6, "SYN"),
                    (7, "FIN"),
                ] {
                    add_bit(
                        fields,
                        &mut layers,
                        layer_index,
                        offset + 13,
                        1,
                        label,
                        bit,
                        1,
                    );
                }
            }
            _ => {}
        }
    }
    (protocol_kind, icmpv4_kind, layers)
}

fn push_layer(
    layers: &mut Vec<ProtocolLayer>,
    protocol: ProtocolKind,
    parent: Option<usize>,
    offset: usize,
    available: usize,
    declared_len: Option<usize>,
    header_len: Option<usize>,
) -> usize {
    let captured_len = declared_len.map_or(available, |n| available.min(n));
    let index = layers.len();
    layers.push(ProtocolLayer {
        protocol,
        parent,
        offset,
        captured_len,
        declared_len,
        header_len,
        field_indices: Vec::new(),
        bit_fields: Vec::new(),
    });
    index
}

fn add_header_range(
    ranges: &mut Vec<(usize, usize, usize)>,
    layer: usize,
    offset: usize,
    header_len: usize,
    capture_end: usize,
) {
    let end = offset.saturating_add(header_len).min(capture_end);
    ranges.push((layer, offset.min(end), end));
}

fn assign_fields(fields: &[Field], layers: &mut [ProtocolLayer], ranges: &[(usize, usize, usize)]) {
    for (field_index, field) in fields.iter().enumerate() {
        let Some(end) = field.offset.checked_add(field.len) else {
            continue;
        };
        let owner = ranges
            .iter()
            .filter(|(_, start, stop)| field.offset >= *start && end <= *stop)
            .min_by_key(|(layer, start, stop)| {
                (stop.saturating_sub(*start), std::cmp::Reverse(*layer))
            })
            .map(|(layer, _, _)| *layer);
        if let Some(layer) = owner.and_then(|index| layers.get_mut(index)) {
            layer.field_indices.push(field_index);
        }
    }
}

fn match_loopback_family(linktype: u32, data: &[u8]) -> Option<u16> {
    if data.len() < 4 {
        return None;
    }
    let raw: [u8; 4] = data[0..4].try_into().unwrap();
    let ip_version = data.get(4).map(|b| b >> 4);
    let match_family = |family: u32| -> Option<u16> {
        match (family, ip_version) {
            (2, Some(4)) => Some(ETH_IPV4),
            (10 | 24 | 28 | 30, Some(6)) => Some(ETH_IPV6),
            _ => None,
        }
    };
    match linktype {
        DLT_LOOP => {
            // LINKTYPE_LOOP (108) is strictly network (big-endian) byte order.
            match_family(u32::from_be_bytes(raw))
        }
        DLT_NULL => {
            // LINKTYPE_NULL (0) uses the capturing host's byte order (LE or BE).
            match_family(u32::from_le_bytes(raw)).or_else(|| match_family(u32::from_be_bytes(raw)))
        }
        _ => None,
    }
}

fn walk_link(
    linktype: u32,
    data: &[u8],
    parent: Option<usize>,
    absolute_base: usize,
    layers: &mut Vec<ProtocolLayer>,
    headers: &mut Vec<(usize, usize, usize)>,
    icmpv4_kind: &mut Option<Icmpv4Kind>,
) -> ProtocolKind {
    let (mut parent, mut offset, mut ethertype) = match linktype {
        DLT_EN10MB => {
            let layer = push_layer(
                layers,
                ProtocolKind::Ethernet,
                parent,
                absolute_base,
                data.len(),
                None,
                Some(14),
            );
            add_header_range(
                headers,
                layer,
                absolute_base,
                14,
                absolute_base + data.len(),
            );
            if data.len() < 14 {
                return ProtocolKind::Malformed;
            }
            (Some(layer), 14usize, read_u16(data, 12))
        }
        DLT_LINUX_SLL => {
            let layer = push_layer(
                layers,
                ProtocolKind::LinkType,
                parent,
                absolute_base,
                data.len(),
                None,
                Some(16),
            );
            add_header_range(
                headers,
                layer,
                absolute_base,
                16,
                absolute_base + data.len(),
            );
            if data.len() < 16 {
                return ProtocolKind::Malformed;
            }
            (Some(layer), 16usize, read_u16(data, 14))
        }
        DLT_LINUX_SLL2 => {
            let layer = push_layer(
                layers,
                ProtocolKind::LinkType,
                parent,
                absolute_base,
                data.len(),
                None,
                Some(20),
            );
            add_header_range(
                headers,
                layer,
                absolute_base,
                20,
                absolute_base + data.len(),
            );
            if data.len() < 20 {
                return ProtocolKind::Malformed;
            }
            (Some(layer), 20usize, read_u16(data, 0))
        }
        DLT_RAW => (
            parent,
            0usize,
            data.first().and_then(|b| match b >> 4 {
                4 => Some(ETH_IPV4),
                6 => Some(ETH_IPV6),
                _ => None,
            }),
        ),
        DLT_NULL | DLT_LOOP => {
            let layer = push_layer(
                layers,
                ProtocolKind::Loopback,
                parent,
                absolute_base,
                data.len(),
                Some(4),
                Some(4),
            );
            add_header_range(headers, layer, absolute_base, 4, absolute_base + data.len());
            if data.len() < 4 {
                return ProtocolKind::Malformed;
            }
            let kind = match_loopback_family(linktype, data);
            (Some(layer), 4usize, kind)
        }
        _ => {
            let layer = push_layer(
                layers,
                ProtocolKind::LinkType,
                parent,
                absolute_base,
                data.len(),
                None,
                None,
            );
            add_header_range(
                headers,
                layer,
                absolute_base,
                data.len(),
                absolute_base + data.len(),
            );
            return ProtocolKind::LinkType;
        }
    };

    let link_layer = parent;
    let mut vlans = 0usize;
    while ethertype.is_some_and(|kind| VLAN_TYPES.contains(&kind)) && vlans < MAX_VLAN_TAGS {
        let available = data.len().saturating_sub(offset);
        let layer = push_layer(
            layers,
            ProtocolKind::Vlan,
            parent,
            absolute_base.saturating_add(offset),
            available,
            Some(4),
            Some(4),
        );
        add_header_range(
            headers,
            layer,
            absolute_base.saturating_add(offset),
            4,
            absolute_base.saturating_add(data.len()),
        );
        vlans += 1;
        let Some(next) = read_u16(data, offset.saturating_add(2)) else {
            return ProtocolKind::Malformed;
        };
        if available < 4 {
            return ProtocolKind::Malformed;
        }
        parent = Some(layer);
        offset += 4;
        ethertype = Some(next);
    }
    let Some(kind) = ethertype else {
        return ProtocolKind::Malformed;
    };
    let network_offset = absolute_base.saturating_add(offset);
    let packet = data.get(offset..).unwrap_or_default();
    match kind {
        ETH_ARP => {
            let hlen = packet.get(4).copied().unwrap_or(0) as usize;
            let plen = packet.get(5).copied().unwrap_or(0) as usize;
            let arplen = 8usize
                .checked_add(hlen.saturating_mul(2))
                .and_then(|n| n.checked_add(plen.saturating_mul(2)))
                .unwrap_or(packet.len());
            let layer = push_layer(
                layers,
                ProtocolKind::Arp,
                parent,
                network_offset,
                packet.len(),
                Some(arplen),
                Some(arplen),
            );
            add_header_range(
                headers,
                layer,
                network_offset,
                arplen,
                absolute_base.saturating_add(data.len()),
            );
            ProtocolKind::Arp
        }
        ETH_IPV4 => walk_ipv4(packet, network_offset, parent, layers, headers, icmpv4_kind),
        ETH_IPV6 => walk_ipv6(packet, network_offset, parent, layers, headers),
        _ => link_layer
            .map(|i| layers[i].protocol)
            .unwrap_or(ProtocolKind::Ethernet),
    }
}

fn walk_ipv4(
    data: &[u8],
    offset: usize,
    parent: Option<usize>,
    layers: &mut Vec<ProtocolLayer>,
    headers: &mut Vec<(usize, usize, usize)>,
    icmpv4_kind: &mut Option<Icmpv4Kind>,
) -> ProtocolKind {
    let first = data.first().copied().unwrap_or(0);
    let ihl = usize::from(first & 0x0f).saturating_mul(4);
    let header_len = if first >> 4 == 4 {
        Some(ihl.max(20))
    } else {
        Some(20)
    };
    let declared = read_u16(data, 2).map(usize::from);
    let layer = push_layer(
        layers,
        ProtocolKind::Ipv4,
        parent,
        offset,
        data.len(),
        declared,
        header_len,
    );
    add_header_range(
        headers,
        layer,
        offset,
        header_len.unwrap_or(20),
        offset.saturating_add(data.len()),
    );
    if first >> 4 != 4
        || ihl < 20
        || declared.is_some_and(|length| length < ihl)
        || data.len() < ihl
    {
        return ProtocolKind::Malformed;
    }
    let packet_len = declared.map_or(data.len(), |length| data.len().min(length));
    let packet_data = data.get(..packet_len).unwrap_or(data);
    let Some(proto) = packet_data.get(9).copied() else {
        return ProtocolKind::Malformed;
    };
    let fragment = read_u16(packet_data, 6).unwrap_or(0) & 0x1fff;
    if fragment != 0 {
        return protocol_for_ipv4_number(proto);
    }
    let payload_offset = offset.saturating_add(ihl);
    let available = packet_data.len().saturating_sub(ihl);
    let network_payload_len = declared.map(|n| n.saturating_sub(ihl)).unwrap_or(available);
    let payload = packet_data.get(ihl..).unwrap_or_default();
    let payload_abs = payload_offset;
    match proto {
        1 => {
            let captured_type = payload.first().copied();
            *icmpv4_kind = captured_type.map(Icmpv4Kind::from_type_number);
            let header_len = captured_type.map(|kind| {
                if matches!(kind, 0 | 3 | 5 | 8 | 11 | 12) {
                    8
                } else {
                    4
                }
            });
            let child = push_layer(
                layers,
                ProtocolKind::Icmpv4,
                Some(layer),
                payload_abs,
                available,
                Some(network_payload_len),
                header_len,
            );
            add_header_range(
                headers,
                child,
                payload_abs,
                header_len.unwrap_or(4),
                payload_abs.saturating_add(available),
            );
            walk_icmp_quote(1, payload, payload_abs, child, layers, headers);
            ProtocolKind::Icmpv4
        }
        58 => {
            let child = push_layer(
                layers,
                ProtocolKind::Icmpv6,
                Some(layer),
                payload_abs,
                available,
                Some(network_payload_len),
                Some(4),
            );
            add_header_range(
                headers,
                child,
                payload_abs,
                available,
                payload_abs.saturating_add(available),
            );
            ProtocolKind::Icmpv6
        }
        6 | 17 => {
            let protocol = if proto == 6 {
                ProtocolKind::Tcp
            } else {
                ProtocolKind::Udp
            };
            let header_len = if proto == 17 {
                Some(8)
            } else {
                payload.get(12).map(|b| {
                    let h = usize::from(b >> 4) * 4;
                    if (20..=network_payload_len).contains(&h) {
                        h
                    } else {
                        20.min(network_payload_len)
                    }
                })
            };
            let declared_len = if proto == 17 {
                read_u16(payload, 4).map(usize::from)
            } else {
                Some(network_payload_len)
            };
            let child = push_layer(
                layers,
                protocol,
                Some(layer),
                payload_abs,
                available,
                declared_len.or(Some(network_payload_len)),
                header_len,
            );
            // Cover full captured transport span so options and payload fields belong to this layer.
            let owned_len = layers[child]
                .captured_len
                .max(header_len.unwrap_or(4).min(available));
            add_header_range(
                headers,
                child,
                payload_abs,
                owned_len,
                payload_abs.saturating_add(available),
            );
            protocol
        }
        _ => {
            push_layer(
                layers,
                ProtocolKind::Other,
                Some(layer),
                payload_abs,
                available,
                Some(network_payload_len),
                None,
            );
            ProtocolKind::Ipv4
        }
    }
}

fn protocol_for_ipv4_number(number: u8) -> ProtocolKind {
    match number {
        1 => ProtocolKind::Icmpv4,
        6 => ProtocolKind::Tcp,
        17 => ProtocolKind::Udp,
        58 => ProtocolKind::Icmpv6,
        _ => ProtocolKind::Ipv4,
    }
}

fn protocol_for_ipv6_number(number: u8) -> ProtocolKind {
    match number {
        6 => ProtocolKind::Tcp,
        17 => ProtocolKind::Udp,
        58 => ProtocolKind::Icmpv6,
        _ => ProtocolKind::Ipv6,
    }
}

fn walk_icmp_quote(
    proto: u8,
    payload: &[u8],
    offset: usize,
    parent: usize,
    layers: &mut Vec<ProtocolLayer>,
    headers: &mut Vec<(usize, usize, usize)>,
) {
    let Some((_, quote)) = icmp_quote(proto, payload) else {
        return;
    };
    let offset = offset + 8;
    let layer = push_layer(
        layers,
        if quote.src_ip.is_ipv4() {
            ProtocolKind::Ipv4
        } else {
            ProtocolKind::Ipv6
        },
        Some(parent),
        offset,
        quote.captured_len,
        Some(quote.declared_len),
        Some(quote.header_len),
    );
    headers.push((layer, offset, offset + quote.header_len));
    if quote.trigger_fields().is_none() {
        return;
    }
    let transport = quote.transport.unwrap_or_default();
    let (kind, header_len, declared_len) = match quote.proto {
        6 => (ProtocolKind::Tcp, None, None),
        17 => (
            ProtocolKind::Udp,
            Some(8),
            read_u16(transport, 4)
                .filter(|&len| len >= 8)
                .map(usize::from),
        ),
        1 => (ProtocolKind::Icmpv4, Some(8), None),
        _ => (ProtocolKind::Icmpv6, Some(8), None),
    };
    let transport_offset = offset + quote.header_len;
    let available = transport.len().min(8);
    let child = push_layer(
        layers,
        kind,
        Some(layer),
        transport_offset,
        available,
        declared_len.or(Some(quote.transport_len())),
        header_len,
    );
    headers.push((child, transport_offset, transport_offset + available));
}

fn icmpv6_fixed_header_len(kind: Option<u8>) -> usize {
    match kind {
        Some(1..=4 | 128 | 129 | 133) => 8,
        Some(134) => 16,
        Some(135 | 136) => 24,
        Some(137) => 40,
        _ => 4,
    }
}

fn walk_ipv6(
    data: &[u8],
    offset: usize,
    parent: Option<usize>,
    layers: &mut Vec<ProtocolLayer>,
    headers: &mut Vec<(usize, usize, usize)>,
) -> ProtocolKind {
    let first = data.first().copied().unwrap_or(0);
    let payload_len = read_u16(data, 4).map(usize::from);
    let declared = payload_len.and_then(|n| n.checked_add(40));
    if first >> 4 != 6 || data.len() < 40 {
        let layer = push_layer(
            layers,
            ProtocolKind::Ipv6,
            parent,
            offset,
            data.len(),
            declared,
            Some(40),
        );
        add_header_range(
            headers,
            layer,
            offset,
            40,
            offset.saturating_add(data.len()),
        );
        return ProtocolKind::Malformed;
    }
    let packet_len = declared.map_or(data.len(), |length| data.len().min(length));
    let packet_data = data.get(..packet_len).unwrap_or(data);
    let walk = walk_ipv6_extensions(packet_data).unwrap();
    let ip_header_total = walk.payload_offset;

    let layer = push_layer(
        layers,
        ProtocolKind::Ipv6,
        parent,
        offset,
        data.len(),
        declared,
        Some(ip_header_total),
    );
    add_header_range(
        headers,
        layer,
        offset,
        ip_header_total,
        offset.saturating_add(data.len()),
    );

    if walk.truncated {
        return ProtocolKind::Ipv6;
    }
    let number = walk.next_header;
    if walk.is_non_initial_fragment {
        return protocol_for_ipv6_number(number);
    }

    let payload = &packet_data[ip_header_total..];
    let available = payload.len();
    let payload_abs = offset.saturating_add(ip_header_total);
    let network_payload_len = declared
        .map(|n| n.saturating_sub(ip_header_total))
        .unwrap_or(available);
    let (layer_protocol, top_protocol) = match number {
        6 => (ProtocolKind::Tcp, ProtocolKind::Tcp),
        17 => (ProtocolKind::Udp, ProtocolKind::Udp),
        58 => (ProtocolKind::Icmpv6, ProtocolKind::Icmpv6),
        _ => (ProtocolKind::Other, ProtocolKind::Ipv6),
    };
    let header_len = match number {
        17 => Some(8),
        6 => payload.get(12).map(|b| {
            let h = usize::from(b >> 4) * 4;
            if (20..=network_payload_len).contains(&h) {
                h
            } else {
                20.min(network_payload_len)
            }
        }),
        58 => Some(icmpv6_fixed_header_len(payload.first().copied())),
        _ => None,
    };
    let declared_len = if number == 17 {
        read_u16(payload, 4).map(usize::from)
    } else {
        Some(network_payload_len)
    };
    let child = push_layer(
        layers,
        layer_protocol,
        Some(layer),
        payload_abs,
        available,
        declared_len,
        header_len,
    );
    if header_len.is_some() {
        let owned_len = layers[child]
            .captured_len
            .max(header_len.unwrap_or(4).min(available));
        add_header_range(
            headers,
            child,
            payload_abs,
            owned_len,
            payload_abs.saturating_add(available),
        );
    }
    if number == 58 {
        walk_icmp_quote(number, payload, payload_abs, child, layers, headers);
    }
    top_protocol
}

fn add_bit(
    fields: &[Field],
    layers: &mut [ProtocolLayer],
    layer_index: usize,
    raw_offset: usize,
    raw_len: usize,
    name: &str,
    bit_offset: u8,
    bit_len: u8,
) {
    if bit_len == 0 || usize::from(bit_offset) + usize::from(bit_len) > raw_len.saturating_mul(8) {
        return;
    }
    let Some(field_index) = fields
        .iter()
        .position(|field| field.offset == raw_offset && field.len == raw_len)
    else {
        return;
    };
    if let Some(layer) = layers.get_mut(layer_index) {
        layer.bit_fields.push(BitField {
            name: name.into(),
            field_index,
            bit_offset,
            bit_len,
        });
    }
}

fn cstr_slice(bytes: &[u8]) -> Option<(&str, usize)> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if end == 0 {
        return None;
    }
    let text = std::str::from_utf8(&bytes[..end]).ok()?;
    if text.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        Some((text, end))
    } else {
        None
    }
}

fn build_pktap_fields(data: &[u8], inner: pktap::InnerFrameView) -> Vec<Field> {
    let mut out = Vec::new();
    let is_v2 =
        data.len() >= 40 && u32::from_le_bytes(data[36..40].try_into().unwrap()) & 0x0008_0000 != 0;
    let ver = if is_v2 { "v2" } else { "v1" };
    out.push(Field {
        name: "PKTAP header".into(),
        value: format!(
            "PKTAP {ver} · {} B · inner DLT {} ({})",
            inner.payload_offset,
            inner.linktype,
            dlt_name(inner.linktype)
        ),
        offset: 0,
        len: inner.payload_offset.min(data.len()),
    });

    if is_v2 {
        out.push(Field {
            name: "PKTAP version".into(),
            value: "v2 (flags 0x00080000)".into(),
            offset: 36,
            len: 4,
        });
        out.push(Field {
            name: "PKTAP header length".into(),
            value: format!("{} B", data[0]),
            offset: 0,
            len: 1,
        });
        out.push(Field {
            name: "PKTAP inner linktype".into(),
            value: format!("{} ({})", inner.linktype, dlt_name(inner.linktype)),
            offset: 6,
            len: 2,
        });
        let if_off = data[3] as usize;
        if if_off >= 40 && if_off < inner.payload_offset {
            if let Some((iface, len)) = cstr_slice(&data[if_off..inner.payload_offset]) {
                out.push(Field {
                    name: "PKTAP interface".into(),
                    value: iface.into(),
                    offset: if_off,
                    len,
                });
            }
        }
        let pid = i32::from_le_bytes(data[28..32].try_into().unwrap());
        if pid > 0 {
            out.push(Field {
                name: "PKTAP PID".into(),
                value: pid.to_string(),
                offset: 28,
                len: 4,
            });
        }
        let proc_off = data[4] as usize;
        if proc_off >= 40 && proc_off < inner.payload_offset {
            if let Some((pname, len)) = cstr_slice(&data[proc_off..inner.payload_offset]) {
                out.push(Field {
                    name: "PKTAP process".into(),
                    value: pname.into(),
                    offset: proc_off,
                    len,
                });
            }
        }
        let epid = i32::from_le_bytes(data[32..36].try_into().unwrap());
        if epid > 0 {
            out.push(Field {
                name: "PKTAP effective PID".into(),
                value: epid.to_string(),
                offset: 32,
                len: 4,
            });
        }
        let eproc_off = data[5] as usize;
        if eproc_off >= 40 && eproc_off < inner.payload_offset {
            if let Some((ename, len)) = cstr_slice(&data[eproc_off..inner.payload_offset]) {
                out.push(Field {
                    name: "PKTAP effective process".into(),
                    value: ename.into(),
                    offset: eproc_off,
                    len,
                });
            }
        }
    } else if data.len() >= 108 {
        out.push(Field {
            name: "PKTAP header length".into(),
            value: format!("{} B", inner.payload_offset),
            offset: 0,
            len: 4,
        });
        out.push(Field {
            name: "PKTAP version".into(),
            value: "v1 (1)".into(),
            offset: 4,
            len: 4,
        });
        out.push(Field {
            name: "PKTAP inner linktype".into(),
            value: format!("{} ({})", inner.linktype, dlt_name(inner.linktype)),
            offset: 8,
            len: 4,
        });
        if let Some((iface, len)) = cstr_slice(&data[12..36]) {
            out.push(Field {
                name: "PKTAP interface".into(),
                value: iface.into(),
                offset: 12,
                len,
            });
        }
        let pid = i32::from_le_bytes(data[52..56].try_into().unwrap());
        if pid > 0 {
            out.push(Field {
                name: "PKTAP PID".into(),
                value: pid.to_string(),
                offset: 52,
                len: 4,
            });
        }
        if let Some((pname, len)) = cstr_slice(&data[56..76]) {
            out.push(Field {
                name: "PKTAP process".into(),
                value: pname.into(),
                offset: 56,
                len,
            });
        }
        let epid = i32::from_le_bytes(data[84..88].try_into().unwrap());
        if epid > 0 {
            out.push(Field {
                name: "PKTAP effective PID".into(),
                value: epid.to_string(),
                offset: 84,
                len: 4,
            });
        }
        if let Some((ename, len)) = cstr_slice(&data[88..108]) {
            out.push(Field {
                name: "PKTAP effective process".into(),
                value: ename.into(),
                offset: 88,
                len,
            });
        }
    }
    out
}

fn decode_pktap(data: &[u8], sink: &mut DecodeSink<'_>) -> (String, String) {
    let Some(inner) = pktap::inner_frame_view(data) else {
        return (
            "Malformed/partial".into(),
            "Unsupported or truncated PKTAP header".into(),
        );
    };
    let Some(bytes) = data.get(inner.payload_offset..) else {
        return ("Malformed/partial".into(), "Truncated PKTAP payload".into());
    };
    if inner.linktype == pktap::DLT_PKTAP {
        return (
            "LINKTYPE 258".into(),
            "Nested PKTAP records are unsupported".into(),
        );
    }
    let (protocol, summary) = decode_inner(inner.linktype, bytes, sink);
    if let Some(fields) = sink.fields.as_deref_mut() {
        for field in fields.iter_mut() {
            field.offset = field.offset.saturating_add(inner.payload_offset);
        }
        let mut pktap_fields = build_pktap_fields(data, inner);
        pktap_fields.append(fields);
        *fields = pktap_fields;
    }
    (protocol, summary)
}

fn field(name: &str, offset: usize, len: usize, data: &[u8]) -> Field {
    let end = offset.saturating_add(len).min(data.len());
    Field {
        name: name.into(),
        value: byte_values(&data[offset.min(end)..end], " "),
        offset,
        len: end.saturating_sub(offset),
    }
}

fn add(fields: &mut Vec<Field>, name: &str, offset: usize, len: usize, data: &[u8]) {
    if offset.checked_add(len).is_some_and(|end| end <= data.len()) {
        fields.push(field(name, offset, len, data));
    }
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        data.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

pub(crate) fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        data.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

pub(crate) fn inspect_udp_fields(
    raw: &[u8],
    layers: &[ProtocolLayer],
) -> Option<(usize, Vec<Field>)> {
    let (index, udp) = layers
        .iter()
        .enumerate()
        .find(|(_, layer)| layer.protocol == ProtocolKind::Udp)?;
    // If decode() already emitted UDP length/checksum/payload (>2 fields), do not duplicate them.
    if udp.field_indices.len() > 2 {
        return None;
    }
    let ip = udp.parent.and_then(|parent| layers.get(parent))?;
    if ip
        .parent
        .and_then(|parent| layers.get(parent))
        .is_some_and(|parent| {
            matches!(parent.protocol, ProtocolKind::Icmpv4 | ProtocolKind::Icmpv6)
        })
    {
        // A quoted datagram can end mid-header or be followed by ICMP extensions.
        return None;
    }
    let ip_header_len = ip.header_len?;
    let ip_declared = ip.declared_len?;
    let ip_payload_len = ip_declared.checked_sub(ip_header_len)?;
    if udp.offset != ip.offset.checked_add(ip_header_len)? {
        return None;
    }
    let (fragmented, is_ipv6) = match ip.protocol {
        ProtocolKind::Ipv4 => {
            let fragment = read_u16(raw, ip.offset.checked_add(6)?)?;
            if fragment & 0x1fff != 0 {
                return None;
            }
            (fragment & 0x2000 != 0, false)
        }
        ProtocolKind::Ipv6 => {
            let ip_bytes = raw.get(ip.offset..)?;
            let ip_bounded = &ip_bytes[..ip_bytes.len().min(ip_declared)];
            let walk = walk_ipv6_extensions(ip_bounded)?;
            if walk.truncated || walk.is_non_initial_fragment {
                return None;
            }
            (walk.is_fragmented, true)
        }
        _ => return None,
    };
    let udp_bytes = raw.get(udp.offset..)?;
    let udp_bytes = &udp_bytes[..udp_bytes.len().min(ip_payload_len)];
    let udp_len = usize::from(read_u16(udp_bytes, 4)?);
    let mut fields = vec![Field {
        name: "UDP length".into(),
        value: format!("{udp_len} B"),
        offset: udp.offset + 4,
        len: 2,
    }];
    if let Some(checksum) = read_u16(udp_bytes, 6) {
        let valid_udp =
            !fragmented && (8..=ip_payload_len).contains(&udp_len) && udp_bytes.len() >= udp_len;
        let status = if is_ipv6 {
            let src: [u8; 16] = raw.get(ip.offset + 8..ip.offset + 24)?.try_into().ok()?;
            let dst: [u8; 16] = raw.get(ip.offset + 24..ip.offset + 40)?.try_into().ok()?;
            let pseudo = ipv6_pseudo_header_sum(src, dst, 17, udp_len as u32);
            let slice = if valid_udp {
                &udp_bytes[..udp_len]
            } else {
                udp_bytes
            };
            verify_udp_checksum(pseudo, slice, true, valid_udp)
        } else {
            let src: [u8; 4] = raw.get(ip.offset + 12..ip.offset + 16)?.try_into().ok()?;
            let dst: [u8; 4] = raw.get(ip.offset + 16..ip.offset + 20)?.try_into().ok()?;
            let pseudo = ipv4_pseudo_header_sum(src, dst, 17, udp_len as u16);
            let slice = if valid_udp {
                &udp_bytes[..udp_len]
            } else {
                udp_bytes
            };
            verify_udp_checksum(pseudo, slice, false, valid_udp)
        };
        fields.push(Field {
            name: "UDP checksum".into(),
            value: format_checksum_status(checksum, status),
            offset: udp.offset + 6,
            len: 2,
        });
    }
    if !fragmented && (8..=ip_payload_len).contains(&udp_len) {
        let captured_end = udp_len.min(udp_bytes.len());
        if let Some(payload) = udp_bytes
            .get(8..captured_end)
            .filter(|data| !data.is_empty())
        {
            fields.push(Field {
                name: "UDP payload".into(),
                value: format!("{} B", payload.len()),
                offset: udp.offset + 8,
                len: payload.len(),
            });
        }
    }
    Some((index, fields))
}

fn decode_vlan_tags(
    data: &[u8],
    mut kind: Option<u16>,
    mut offset: usize,
    sink: &mut DecodeSink<'_>,
) -> (Option<u16>, usize) {
    let mut tags = 0usize;
    while kind.is_some_and(|k| VLAN_TYPES.contains(&k)) && tags < MAX_VLAN_TAGS {
        let Some(end) = offset.checked_add(4) else {
            return (None, data.len());
        };
        if end > data.len() {
            return (None, data.len());
        }
        tags += 1;
        let tci = read_u16(data, offset).unwrap_or(0);
        let pcp = (tci >> 13) & 0x07;
        let dei = (tci >> 12) & 0x01;
        let vid = tci & 0x0fff;
        let inner_et = read_u16(data, offset + 2).unwrap_or(0);
        if sink.fields.is_some() {
            sink.add_with(&format!("VLAN tag {tags}"), offset, 4, data, || {
                format!("VID {vid} · PCP {pcp} · DEI {dei}")
            });
            sink.add_with("VLAN PCP", offset, 2, data, || {
                format!("{pcp} ({})", vlan_pcp_name(pcp))
            });
            sink.add_with("VLAN DEI", offset, 2, data, || dei.to_string());
            sink.add_with("VLAN ID", offset, 2, data, || vid.to_string());
            sink.add_with("VLAN inner EtherType", offset + 2, 2, data, || {
                format_ethertype(inner_et)
            });
        }
        kind = Some(inner_et);
        offset = end;
    }
    (kind, offset)
}

fn ethernet(data: &[u8], base: usize, sink: &mut DecodeSink<'_>) -> (Option<u16>, usize) {
    if data.len() < base.saturating_add(14) {
        if let Some(dst) = data
            .get(base..base.saturating_add(6))
            .and_then(|b| <[u8; 6]>::try_from(b).ok())
        {
            sink.destination_mac = Some(dst);
            sink.add_with("Ethernet destination", base, 6, data, || {
                format_mac_annotated(&dst)
            });
        }
        if let Some(src) = data
            .get(base.saturating_add(6)..base.saturating_add(12))
            .and_then(|b| <[u8; 6]>::try_from(b).ok())
        {
            sink.source_mac = Some(src);
            sink.add_with("Ethernet source", base + 6, 6, data, || {
                format_mac_annotated(&src)
            });
        }
        if let Some(et) = read_u16(data, base.saturating_add(12)) {
            sink.add_with("EtherType", base + 12, 2, data, || format_ethertype(et));
        }
        return (None, data.len());
    }
    let dst: [u8; 6] = data[base..base + 6].try_into().unwrap();
    let src: [u8; 6] = data[base + 6..base + 12].try_into().unwrap();
    let et = read_u16(data, base + 12).unwrap();
    sink.destination_mac = Some(dst);
    sink.source_mac = Some(src);
    sink.add_with("Ethernet destination", base, 6, data, || {
        format_mac_annotated(&dst)
    });
    sink.add_with("Ethernet source", base + 6, 6, data, || {
        format_mac_annotated(&src)
    });
    sink.add_with("EtherType", base + 12, 2, data, || format_ethertype(et));
    decode_vlan_tags(data, Some(et), base + 14, sink)
}

fn linux_sll(data: &[u8], sink: &mut DecodeSink<'_>) -> (Option<u16>, usize) {
    if data.len() < 16 {
        return (None, data.len());
    }
    let pkt_type = read_u16(data, 0).unwrap();
    let arphrd = read_u16(data, 2).unwrap();
    let addr_len = usize::from(read_u16(data, 4).unwrap()).min(8);
    let proto = read_u16(data, 14).unwrap();
    if addr_len == 6 {
        sink.source_mac = data[6..12].try_into().ok();
    }
    sink.add_with("Linux SLL packet type", 0, 2, data, || {
        format!("{pkt_type} ({})", sll_packet_type_name(pkt_type))
    });
    sink.add_with("Linux SLL ARPHRD type", 2, 2, data, || {
        match arphrd_name(arphrd) {
            Some(n) => format!("{arphrd} ({n})"),
            None => arphrd.to_string(),
        }
    });
    sink.add_with("Linux SLL address length", 4, 2, data, || {
        format!("{addr_len} B")
    });
    if addr_len == 6 {
        let m: [u8; 6] = data[6..12].try_into().unwrap();
        sink.add_with("Linux SLL source address", 6, 6, data, || {
            format_mac_annotated(&m)
        });
    } else if addr_len > 0 {
        sink.add_with("Linux SLL source address", 6, addr_len, data, || {
            byte_values(&data[6..6 + addr_len], ":")
        });
    }
    sink.add_with("Linux SLL protocol", 14, 2, data, || {
        format_ethertype(proto)
    });
    decode_vlan_tags(data, Some(proto), 16, sink)
}

fn linux_sll2(data: &[u8], sink: &mut DecodeSink<'_>) -> (Option<u16>, usize) {
    if data.len() < 20 {
        return (None, data.len());
    }
    let proto = read_u16(data, 0).unwrap();
    let if_index = read_u32(data, 4).unwrap();
    let arphrd = read_u16(data, 8).unwrap();
    let pkt_type = u16::from(data[10]);
    let addr_len = usize::from(data[11]).min(8);
    if addr_len == 6 {
        sink.source_mac = data[12..18].try_into().ok();
    }
    sink.add_with("Linux SLL2 protocol", 0, 2, data, || {
        format_ethertype(proto)
    });
    sink.add_with("Linux SLL2 interface index", 4, 4, data, || {
        format!("ifindex {if_index}")
    });
    sink.add_with("Linux SLL2 ARPHRD type", 8, 2, data, || {
        match arphrd_name(arphrd) {
            Some(n) => format!("{arphrd} ({n})"),
            None => arphrd.to_string(),
        }
    });
    sink.add_with("Linux SLL2 packet type", 10, 1, data, || {
        format!("{pkt_type} ({})", sll_packet_type_name(pkt_type))
    });
    sink.add_with("Linux SLL2 address length", 11, 1, data, || {
        format!("{addr_len} B")
    });
    if addr_len == 6 {
        let m: [u8; 6] = data[12..18].try_into().unwrap();
        sink.add_with("Linux SLL2 source address", 12, 6, data, || {
            format_mac_annotated(&m)
        });
    } else if addr_len > 0 {
        sink.add_with("Linux SLL2 source address", 12, addr_len, data, || {
            byte_values(&data[12..12 + addr_len], ":")
        });
    }
    decode_vlan_tags(data, Some(proto), 20, sink)
}

fn raw_ip(data: &[u8]) -> (Option<u16>, usize) {
    match data.first().map(|b| b >> 4) {
        Some(4) => (Some(ETH_IPV4), 0),
        Some(6) => (Some(ETH_IPV6), 0),
        _ => (None, 0),
    }
}

fn null_ip(data: &[u8], linktype: u32, sink: &mut DecodeSink<'_>) -> (Option<u16>, usize) {
    if data.len() < 4 {
        return (None, data.len());
    }
    let matched = match_loopback_family(linktype, data);
    let raw: [u8; 4] = data[0..4].try_into().unwrap();
    let family_unknown = if linktype == DLT_LOOP {
        u32::from_be_bytes(raw)
    } else {
        u32::from_ne_bytes(raw)
    };
    sink.add_with("Loopback address family", 0, 4, data, || match matched {
        Some(ETH_IPV4) => "AF_INET (IPv4)".into(),
        Some(ETH_IPV6) => "AF_INET6 (IPv6)".into(),
        _ => format!("Unknown ({family_unknown})"),
    });
    (matched, 4)
}

fn arp(data: &[u8], offset: usize, sink: &mut DecodeSink<'_>) -> (String, String) {
    let Some(header) = data.get(offset..) else {
        return ("Malformed/partial".into(), "Truncated ARP".into());
    };
    if header.len() < 8 {
        sink.add("ARP header", offset, header.len(), data);
        return ("Malformed/partial".into(), "Truncated ARP header".into());
    }
    let htype = read_u16(data, offset).unwrap_or(0);
    let ptype = read_u16(data, offset + 2).unwrap_or(0);
    let hlen = data[offset + 4] as usize;
    let plen = data[offset + 5] as usize;
    let operation = read_u16(data, offset + 6).unwrap_or(0);

    let Some(addr_bytes) = hlen
        .checked_mul(2)
        .and_then(|n| n.checked_add(plen.checked_mul(2)?))
    else {
        return (
            "Malformed/partial".into(),
            "Invalid ARP address lengths".into(),
        );
    };
    let Some(end) = offset
        .checked_add(8)
        .and_then(|n| n.checked_add(addr_bytes))
    else {
        return (
            "Malformed/partial".into(),
            "Invalid ARP address lengths".into(),
        );
    };

    let complete = end <= data.len();
    let mut arp_annotation: Option<&'static str> = None;
    let mut ipv4_pair: Option<(Ipv4Addr, Ipv4Addr)> = None;
    if complete && ptype == ETH_IPV4 && plen == 4 {
        let spa = offset + 8 + hlen;
        let tpa = spa + plen + hlen;
        let src_ip = Ipv4Addr::new(data[spa], data[spa + 1], data[spa + 2], data[spa + 3]);
        let dst_ip = Ipv4Addr::new(data[tpa], data[tpa + 1], data[tpa + 2], data[tpa + 3]);
        sink.source_ip = Some(IpAddr::V4(src_ip));
        sink.destination_ip = Some(IpAddr::V4(dst_ip));
        ipv4_pair = Some((src_ip, dst_ip));
        if htype == 1 && hlen == 6 {
            if src_ip == Ipv4Addr::UNSPECIFIED && operation == 1 {
                arp_annotation = Some("ARP Probe");
            } else if src_ip == dst_ip {
                arp_annotation = Some("Gratuitous ARP");
            }
        }
    }

    let op_title = match operation {
        1 => "Request",
        2 => "Reply",
        3 => "RARP Request",
        4 => "RARP Reply",
        _ => "Unknown",
    };

    sink.add_with("ARP hardware type", offset, 2, data, || {
        match arphrd_name(htype) {
            Some(n) => format!("{htype} ({n})"),
            None => htype.to_string(),
        }
    });
    sink.add_with("ARP protocol type", offset + 2, 2, data, || {
        format_ethertype(ptype)
    });
    sink.add_with("ARP hardware length", offset + 4, 1, data, || {
        hlen.to_string()
    });
    sink.add_with("ARP protocol length", offset + 5, 1, data, || {
        plen.to_string()
    });
    sink.add_with(
        "ARP operation",
        offset + 6,
        2,
        data,
        || match arp_annotation {
            Some(tag) => format!("{operation} ({op_title} · {tag})"),
            None => format!("{operation} ({op_title})"),
        },
    );

    if !complete {
        return ("Malformed/partial".into(), "Truncated ARP addresses".into());
    }
    let sha = offset + 8;
    let spa = sha + hlen;
    let tha = spa + plen;
    let tpa = tha + hlen;
    sink.add_with("ARP sender hardware address", sha, hlen, data, || {
        if hlen == 6 {
            format_mac(&data[sha..sha + 6].try_into().unwrap())
        } else {
            byte_values(&data[sha..sha + hlen], ":")
        }
    });
    sink.add_with("ARP sender protocol address", spa, plen, data, || {
        if let Some((src_ip, _)) = ipv4_pair {
            src_ip.to_string()
        } else {
            byte_values(&data[spa..spa + plen], " ")
        }
    });
    sink.add_with("ARP target hardware address", tha, hlen, data, || {
        if hlen == 6 {
            format_mac(&data[tha..tha + 6].try_into().unwrap())
        } else {
            byte_values(&data[tha..tha + hlen], ":")
        }
    });
    sink.add_with("ARP target protocol address", tpa, plen, data, || {
        if let Some((_, dst_ip)) = ipv4_pair {
            dst_ip.to_string()
        } else {
            byte_values(&data[tpa..tpa + plen], " ")
        }
    });

    let operation_name = match operation {
        1 => "request",
        2 => "reply",
        _ => "operation",
    };
    let mut summary = String::with_capacity(96);
    let _ = write!(summary, "ARP {operation_name} ({operation})");
    if htype == 1 && hlen == 6 && ptype == ETH_IPV4 && plen == 4 {
        let src_mac: [u8; 6] = data[sha..sha + 6].try_into().unwrap();
        let dst_mac: [u8; 6] = data[tha..tha + 6].try_into().unwrap();
        let (src_ip, dst_ip) = ipv4_pair.unwrap();
        let _ = write!(summary, " · {src_ip} (");
        write_mac(&mut summary, &src_mac);
        let _ = write!(summary, ") → {dst_ip} (");
        write_mac(&mut summary, &dst_mac);
        summary.push(')');
        if let Some(tag) = arp_annotation {
            let _ = write!(summary, " [{tag}]");
        }
    }
    ("ARP".into(), summary)
}

fn byte_values(bytes: &[u8], separator: &str) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(bytes.len() * (2 + separator.len()));
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push_str(separator);
        }
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

fn ipv4(data: &[u8], offset: usize, sink: &mut DecodeSink<'_>) -> (String, String) {
    let Some(first) = data.get(offset).copied() else {
        return ("Malformed/partial".into(), "Truncated IPv4 header".into());
    };
    if first >> 4 != 4 {
        return ("Malformed/partial".into(), "Invalid IPv4 version".into());
    }
    let ihl = usize::from(first & 0x0f) * 4;
    let total_len = read_u16(data, offset + 2).map(usize::from);

    sink.add_with("IPv4 version and header length", offset, 1, data, || {
        format!("IPv4 · IHL {ihl} B")
    });
    if let Some(&tos) = data.get(offset + 1) {
        let dscp = tos >> 2;
        let ecn = tos & 0x03;
        sink.add_with("IPv4 DSCP and ECN", offset + 1, 1, data, || {
            format!(
                "DSCP {dscp} ({}) · ECN {ecn} ({})",
                dscp_name(dscp),
                ecn_name(ecn)
            )
        });
    }
    if let Some(total) = total_len {
        sink.add_with("IPv4 total length", offset + 2, 2, data, || {
            format!("{total} B")
        });
    }
    if let Some(id) = read_u16(data, offset + 4) {
        sink.add_with("IPv4 identification", offset + 4, 2, data, || {
            format!("0x{id:04x} ({id})")
        });
    }
    if let Some(frag_val) = read_u16(data, offset + 6) {
        sink.add_with(
            "IPv4 flags and fragment offset",
            offset + 6,
            2,
            data,
            || format_ipv4_flags(frag_val),
        );
    }
    if let Some(&ttl) = data.get(offset + 8) {
        sink.add_with("IPv4 TTL", offset + 8, 1, data, || ttl.to_string());
    }
    if let Some(&proto_num) = data.get(offset + 9) {
        sink.add_with("IPv4 protocol", offset + 9, 1, data, || {
            format!("{proto_num} ({})", ip_protocol_name(proto_num))
        });
    }
    if let Some(csum) = read_u16(data, offset + 10) {
        sink.add_with("IPv4 header checksum", offset + 10, 2, data, || {
            let status = if ihl >= 20 && offset.checked_add(ihl).is_some_and(|e| e <= data.len()) {
                verify_standard_checksum(0, &data[offset..offset + ihl], 10)
            } else {
                ChecksumStatus::Truncated
            };
            format_checksum_status(csum, status)
        });
    }
    if let Some(bytes) = data.get(offset + 12..offset + 16) {
        let addr = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
        sink.source_ip = Some(IpAddr::V4(addr));
        sink.add_with("IPv4 source", offset + 12, 4, data, || addr.to_string());
    }
    if let Some(bytes) = data.get(offset + 16..offset + 20) {
        let addr = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
        sink.destination_ip = Some(IpAddr::V4(addr));
        sink.add_with("IPv4 destination", offset + 16, 4, data, || {
            addr.to_string()
        });
    }

    let Some(header_end) = offset.checked_add(ihl) else {
        return (
            "Malformed/partial".into(),
            "Invalid IPv4 header length".into(),
        );
    };
    if ihl < 20 {
        return (
            "Malformed/partial".into(),
            "Invalid IPv4 header length".into(),
        );
    }
    if total_len.is_some_and(|length| length < ihl) {
        return (
            "Malformed/partial".into(),
            "IPv4 total length is shorter than its header".into(),
        );
    }
    if header_end > data.len() {
        return (
            "Malformed/partial".into(),
            "Truncated IPv4 options/header".into(),
        );
    }
    if ihl > 20 {
        sink.add_with("IPv4 options", offset + 20, ihl - 20, data, || {
            format_ipv4_options(&data[offset + 20..header_end])
        });
    }

    let src_bytes: [u8; 4] = data[offset + 12..offset + 16].try_into().unwrap();
    let dst_bytes: [u8; 4] = data[offset + 16..offset + 20].try_into().unwrap();
    let src = Ipv4Addr::from(src_bytes);
    let dst = Ipv4Addr::from(dst_bytes);
    let proto = data[offset + 9];
    let frag = read_u16(data, offset + 6).unwrap_or(0);
    let declared_end = total_len.and_then(|len| offset.checked_add(len));
    let complete_ip = declared_end.is_some_and(|end| data.len() >= end);
    let bounded_end = declared_end
        .map(|end| end.min(data.len()))
        .unwrap_or(data.len());
    let packet_data = &data[..bounded_end];
    let ip_payload_declared = total_len.map_or(packet_data.len().saturating_sub(header_end), |t| {
        t.saturating_sub(ihl)
    });
    let fragmented = (frag & 0x3fff) != 0;

    let mut protocol = match proto {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        58 => "ICMPv6",
        _ => "IPv4",
    }
    .to_string();
    let mut summary = String::with_capacity(64);
    let _ = write!(summary, "{src} → {dst}");
    if frag & 0x1fff != 0 {
        summary.push_str(" · fragment");
        return (protocol, summary);
    }

    let transport = header_end;
    match proto {
        6 => decode_tcp(
            packet_data,
            transport,
            ip_payload_declared,
            complete_ip && !fragmented,
            |upper_len| ipv4_pseudo_header_sum(src_bytes, dst_bytes, 6, upper_len as u16),
            &mut summary,
            sink,
        ),
        17 => decode_udp(
            packet_data,
            transport,
            ip_payload_declared,
            fragmented,
            false,
            |udp_len| ipv4_pseudo_header_sum(src_bytes, dst_bytes, 17, udp_len as u16),
            &mut summary,
            sink,
        ),
        1 => icmpv4(
            packet_data,
            transport,
            complete_ip && !fragmented,
            &mut protocol,
            &mut summary,
            sink,
        ),
        _ => {}
    }
    (protocol, summary)
}

fn ipv6(data: &[u8], offset: usize, sink: &mut DecodeSink<'_>) -> (String, String) {
    let Some(first) = data.get(offset).copied() else {
        return ("Malformed/partial".into(), "Truncated IPv6 header".into());
    };
    if first >> 4 != 6 {
        return ("Malformed/partial".into(), "Invalid IPv6 version".into());
    }
    if data.len() < offset.saturating_add(40) {
        return ("Malformed/partial".into(), "Truncated IPv6 header".into());
    }
    let vtf = read_u32(data, offset).unwrap();
    let tc = ((vtf >> 20) & 0xff) as u8;
    let fl = vtf & 0x000f_ffff;
    let payload_len = read_u16(data, offset + 4).unwrap();
    let next = data[offset + 6];
    let hop_limit = data[offset + 7];
    let src_bytes: [u8; 16] = data[offset + 8..offset + 24].try_into().unwrap();
    let dst_bytes: [u8; 16] = data[offset + 24..offset + 40].try_into().unwrap();
    let src = Ipv6Addr::from(src_bytes);
    let dst = Ipv6Addr::from(dst_bytes);
    sink.source_ip = Some(IpAddr::V6(src));
    sink.destination_ip = Some(IpAddr::V6(dst));

    sink.add_with(
        "IPv6 version, traffic class and flow label",
        offset,
        4,
        data,
        || format!("IPv6 · TC 0x{tc:02x} · Flow 0x{fl:05x}"),
    );
    sink.add_with("IPv6 payload length", offset + 4, 2, data, || {
        format!("{payload_len} B")
    });
    sink.add_with("IPv6 next header", offset + 6, 1, data, || {
        format!("{next} ({})", ip_protocol_name(next))
    });
    sink.add_with("IPv6 hop limit", offset + 7, 1, data, || {
        hop_limit.to_string()
    });
    sink.add_with("IPv6 source", offset + 8, 16, data, || src.to_string());
    sink.add_with("IPv6 destination", offset + 24, 16, data, || {
        dst.to_string()
    });

    let declared_end = offset
        .checked_add(40)
        .and_then(|n| n.checked_add(usize::from(payload_len)));
    let complete_ip = declared_end.is_some_and(|end| data.len() >= end);
    let bounded_end = declared_end
        .map(|end| end.min(data.len()))
        .unwrap_or(data.len());
    let packet_data = &data[..bounded_end];
    let ip_slice = &packet_data[offset..];

    let walk = walk_ipv6_extensions(ip_slice).unwrap();
    if sink.fields.is_some() {
        for step in &walk.steps[..walk.step_count] {
            let abs_off = offset + step.offset;
            match step.kind {
                0 => sink.add_with(
                    "IPv6 Hop-by-Hop Options",
                    abs_off,
                    step.len,
                    packet_data,
                    || {
                        format!(
                            "{} B · next {} ({})",
                            step.len,
                            step.next_header,
                            ip_protocol_name(step.next_header)
                        )
                    },
                ),
                43 => {
                    let rtype = packet_data[abs_off + 2];
                    let seg_left = packet_data[abs_off + 3];
                    sink.add_with(
                        "IPv6 Routing Header",
                        abs_off,
                        step.len,
                        packet_data,
                        || {
                            format!(
                                "type {rtype} · segments left {seg_left} · {} B · next {} ({})",
                                step.len,
                                step.next_header,
                                ip_protocol_name(step.next_header)
                            )
                        },
                    );
                }
                44 => {
                    let frag_field = read_u16(packet_data, abs_off + 2).unwrap_or(0);
                    let frag_off_bytes = usize::from(frag_field >> 3) * 8;
                    let mf = (frag_field & 1) != 0;
                    let id = read_u32(packet_data, abs_off + 4).unwrap_or(0);
                    sink.add_with(
                        "IPv6 Fragment Header",
                        abs_off,
                        step.len,
                        packet_data,
                        || {
                            format!(
                                "offset {frag_off_bytes} B{} · id 0x{id:08x} · next {} ({})",
                                if mf { " · MF" } else { "" },
                                step.next_header,
                                ip_protocol_name(step.next_header)
                            )
                        },
                    );
                }
                51 => {
                    let spi = read_u32(packet_data, abs_off + 4).unwrap_or(0);
                    let seq = read_u32(packet_data, abs_off + 8).unwrap_or(0);
                    sink.add_with("IPv6 AH Header", abs_off, step.len, packet_data, || {
                        format!(
                            "SPI 0x{spi:08x} · seq {seq} · {} B · next {} ({})",
                            step.len,
                            step.next_header,
                            ip_protocol_name(step.next_header)
                        )
                    });
                }
                60 => sink.add_with(
                    "IPv6 Destination Options",
                    abs_off,
                    step.len,
                    packet_data,
                    || {
                        format!(
                            "{} B · next {} ({})",
                            step.len,
                            step.next_header,
                            ip_protocol_name(step.next_header)
                        )
                    },
                ),
                _ => {}
            }
        }
    }

    let mut summary = String::with_capacity(96);
    let _ = write!(summary, "{src} → {dst}");
    if walk.truncated {
        summary.push_str(" · truncated extension header");
        return ("IPv6".into(), summary);
    }

    let final_next = walk.next_header;
    let mut proto = match final_next {
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        _ => "IPv6",
    }
    .to_string();

    if walk.is_non_initial_fragment {
        summary.push_str(" · fragment");
        return (proto, summary);
    }

    let transport = offset + walk.payload_offset;
    let upper_declared = declared_end
        .map(|end| end.saturating_sub(transport))
        .unwrap_or_else(|| packet_data.len().saturating_sub(transport));

    match final_next {
        6 => decode_tcp(
            packet_data,
            transport,
            upper_declared,
            complete_ip && !walk.is_fragmented,
            |upper_len| ipv6_pseudo_header_sum(src_bytes, dst_bytes, 6, upper_len as u32),
            &mut summary,
            sink,
        ),
        17 => decode_udp(
            packet_data,
            transport,
            upper_declared,
            walk.is_fragmented,
            true,
            |udp_len| ipv6_pseudo_header_sum(src_bytes, dst_bytes, 17, udp_len as u32),
            &mut summary,
            sink,
        ),
        58 => icmpv6(
            packet_data,
            transport,
            upper_declared,
            complete_ip && !walk.is_fragmented,
            src_bytes,
            dst_bytes,
            &mut proto,
            &mut summary,
            sink,
        ),
        _ => {}
    }
    (proto, summary)
}

fn decode_tcp(
    packet_data: &[u8],
    transport: usize,
    declared_tcp_len: usize,
    can_verify_checksum: bool,
    pseudo_sum_fn: impl FnOnce(usize) -> u64,
    summary: &mut String,
    sink: &mut DecodeSink<'_>,
) {
    let available = packet_data.len().saturating_sub(transport);
    if available < 4 {
        return;
    }
    let sp = read_u16(packet_data, transport).unwrap();
    let dp = read_u16(packet_data, transport + 2).unwrap();
    sink.source_port = Some(sp);
    sink.destination_port = Some(dp);
    let _ = write!(summary, " · TCP {sp} → {dp}");

    if available >= 14 {
        let flags = packet_data[transport + 13];
        sink.tcp_flags = Some(flags);
        if flags != 0 {
            summary.push_str(" [");
            write_tcp_flags_names(summary, flags);
            summary.push(']');
        }
    }

    if sink.fields.is_none() {
        return;
    }

    sink.add_with("TCP source port", transport, 2, packet_data, || {
        format_port(sp, true)
    });
    sink.add_with(
        "TCP destination port",
        transport + 2,
        2,
        packet_data,
        || format_port(dp, true),
    );

    if let Some(seq) = read_u32(packet_data, transport + 4) {
        sink.add_with("TCP sequence number", transport + 4, 4, packet_data, || {
            format!("{seq} (0x{seq:08x})")
        });
    }
    let flags_opt = packet_data.get(transport + 13).copied();
    if let Some(ack) = read_u32(packet_data, transport + 8) {
        sink.add_with(
            "TCP acknowledgment number",
            transport + 8,
            4,
            packet_data,
            || {
                if flags_opt.is_some_and(|f| f & 0x10 != 0) {
                    format!("{ack} (0x{ack:08x})")
                } else {
                    format!("{ack} (ACK 未置位)")
                }
            },
        );
    }
    let mut hdr_len_opt = None;
    if let Some(&off_byte) = packet_data.get(transport + 12) {
        let data_offset = usize::from(off_byte >> 4);
        let hdr_len = data_offset * 4;
        hdr_len_opt = Some(hdr_len);
        sink.add_with("TCP header length", transport + 12, 1, packet_data, || {
            if data_offset < 5 {
                format!("{hdr_len} B ({data_offset} × 4，无效 < 20 B)")
            } else if hdr_len > declared_tcp_len {
                format!("{hdr_len} B ({data_offset} × 4，无效 > IP 载荷 {declared_tcp_len} B)")
            } else if transport
                .checked_add(hdr_len)
                .is_none_or(|end| end > packet_data.len())
            {
                format!("{hdr_len} B ({data_offset} × 4，选项未完整捕获)")
            } else {
                format!("{hdr_len} B ({data_offset} × 4)")
            }
        });
    }
    if let Some(flags) = flags_opt {
        sink.add_with("TCP flags", transport + 13, 1, packet_data, || {
            let mut s = String::with_capacity(32);
            if !write_tcp_flags_names(&mut s, flags) {
                s.push_str("none");
            }
            let _ = write!(s, " (0x{flags:03x})");
            s
        });
    }
    if let Some(win) = read_u16(packet_data, transport + 14) {
        sink.add_with("TCP window size", transport + 14, 2, packet_data, || {
            win.to_string()
        });
    }
    if let Some(csum) = read_u16(packet_data, transport + 16) {
        let tcp_slice = &packet_data[transport..];
        let status = if can_verify_checksum
            && tcp_slice.len() >= 20
            && tcp_slice.len() == declared_tcp_len
        {
            verify_standard_checksum(pseudo_sum_fn(declared_tcp_len), tcp_slice, 16)
        } else {
            ChecksumStatus::Truncated
        };
        sink.add_with("TCP checksum", transport + 16, 2, packet_data, || {
            format_checksum_status(csum, status)
        });
    }
    if let Some(urg) = read_u16(packet_data, transport + 18) {
        sink.add_with("TCP urgent pointer", transport + 18, 2, packet_data, || {
            urg.to_string()
        });
    }

    let Some(hdr_len) = hdr_len_opt.filter(|&h| h >= 20 && h <= declared_tcp_len) else {
        return;
    };
    let Some(tcp_end) = transport.checked_add(hdr_len) else {
        return;
    };
    if tcp_end > packet_data.len() {
        return;
    }

    // Parse TCP options (bytes 20..hdr_len).
    if hdr_len > 20 {
        let mut pos = transport + 20;
        while pos < tcp_end {
            match packet_data[pos] {
                0 => {
                    sink.add_with("TCP option: EOL", pos, 1, packet_data, || {
                        "End of Option List".into()
                    });
                    break;
                }
                1 => {
                    sink.add_with("TCP option: NOP", pos, 1, packet_data, || {
                        "No-Operation".into()
                    });
                    pos += 1;
                }
                kind => {
                    if pos + 2 > tcp_end {
                        sink.add_with(
                            "TCP option: malformed",
                            pos,
                            tcp_end - pos,
                            packet_data,
                            || format!("kind {kind} (truncated)"),
                        );
                        break;
                    }
                    let opt_len = usize::from(packet_data[pos + 1]);
                    if opt_len < 2 || pos + opt_len > tcp_end {
                        sink.add_with(
                            "TCP option: malformed",
                            pos,
                            tcp_end - pos,
                            packet_data,
                            || format!("kind {kind} (invalid len {opt_len})"),
                        );
                        break;
                    }
                    match kind {
                        2 if opt_len == 4 => {
                            let mss = read_u16(packet_data, pos + 2).unwrap();
                            sink.add_with("TCP option: MSS", pos, 4, packet_data, || {
                                format!("{mss} B")
                            });
                        }
                        3 if opt_len == 3 => {
                            let shift = packet_data[pos + 2];
                            let mult = 1u32 << shift.min(14);
                            sink.add_with("TCP option: Window Scale", pos, 3, packet_data, || {
                                format!("shift {shift} (×{mult})")
                            });
                        }
                        4 if opt_len == 2 => {
                            sink.add_with(
                                "TCP option: SACK Permitted",
                                pos,
                                2,
                                packet_data,
                                || "Permitted".into(),
                            );
                        }
                        5 if opt_len >= 10 && (opt_len - 2) % 8 == 0 => {
                            let mut blocks = Vec::new();
                            let mut cur = pos + 2;
                            while cur + 8 <= pos + opt_len {
                                let left = read_u32(packet_data, cur).unwrap();
                                let right = read_u32(packet_data, cur + 4).unwrap();
                                blocks.push(format!("{left}..{right}"));
                                cur += 8;
                            }
                            sink.add_with("TCP option: SACK", pos, opt_len, packet_data, || {
                                blocks.join(", ")
                            });
                        }
                        8 if opt_len == 10 => {
                            let tsval = read_u32(packet_data, pos + 2).unwrap();
                            let tsecr = read_u32(packet_data, pos + 6).unwrap();
                            sink.add_with("TCP option: Timestamps", pos, 10, packet_data, || {
                                format!("TSval={tsval}, TSecr={tsecr}")
                            });
                        }
                        _ => {
                            sink.add_with(
                                &format!("TCP option: kind {kind}"),
                                pos,
                                opt_len,
                                packet_data,
                                || format!("{opt_len} B"),
                            );
                        }
                    }
                    pos += opt_len;
                }
            }
        }
    }

    // Emit TCP payload span when non-empty.
    if tcp_end < packet_data.len() {
        let payload_len = packet_data.len() - tcp_end;
        sink.add_with("TCP payload", tcp_end, payload_len, packet_data, || {
            format!("{payload_len} B")
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_udp(
    packet_data: &[u8],
    transport: usize,
    ip_payload_declared: usize,
    fragmented: bool,
    is_ipv6: bool,
    pseudo_sum_fn: impl FnOnce(usize) -> u64,
    summary: &mut String,
    sink: &mut DecodeSink<'_>,
) {
    let available = packet_data.len().saturating_sub(transport);
    if available < 4 {
        return;
    }
    let sp = read_u16(packet_data, transport).unwrap();
    let dp = read_u16(packet_data, transport + 2).unwrap();
    sink.source_port = Some(sp);
    sink.destination_port = Some(dp);
    let _ = write!(summary, " · UDP {sp} → {dp}");

    if sink.fields.is_none() {
        return;
    }

    sink.add_with("UDP source port", transport, 2, packet_data, || {
        format_port(sp, false)
    });
    sink.add_with(
        "UDP destination port",
        transport + 2,
        2,
        packet_data,
        || format_port(dp, false),
    );

    let Some(udp_len) = read_u16(packet_data, transport + 4).map(usize::from) else {
        return;
    };
    sink.add_with("UDP length", transport + 4, 2, packet_data, || {
        format!("{udp_len} B")
    });

    let Some(csum) = read_u16(packet_data, transport + 6) else {
        return;
    };
    let udp_slice = &packet_data[transport..];
    let valid_udp =
        !fragmented && (8..=ip_payload_declared).contains(&udp_len) && udp_slice.len() >= udp_len;
    let check_slice = if valid_udp {
        &udp_slice[..udp_len]
    } else {
        udp_slice
    };
    let status = verify_udp_checksum(pseudo_sum_fn(udp_len), check_slice, is_ipv6, valid_udp);
    sink.add_with("UDP checksum", transport + 6, 2, packet_data, || {
        format_checksum_status(csum, status)
    });

    if !fragmented && (8..=ip_payload_declared).contains(&udp_len) {
        let captured_end = udp_len.min(udp_slice.len());
        if captured_end > 8 {
            let payload_len = captured_end - 8;
            sink.add_with(
                "UDP payload",
                transport + 8,
                payload_len,
                packet_data,
                || format!("{payload_len} B"),
            );
        }
    }
}

fn icmpv4(
    data: &[u8],
    offset: usize,
    can_verify_checksum: bool,
    protocol: &mut String,
    summary: &mut String,
    sink: &mut DecodeSink<'_>,
) {
    *protocol = "ICMP".into();
    let Some(&kind) = data.get(offset) else {
        return;
    };
    let icmp_kind = Icmpv4Kind::from_type_number(kind);
    sink.icmpv4_kind = Some(icmp_kind);
    let Some(&code) = data.get(offset + 1) else {
        let (type_zh, type_human) = icmpv4_type_labels(kind);
        sink.add_with("ICMP type", offset, 1, data, || {
            format!("{kind} ({type_human})")
        });
        let _ = write!(summary, " · {type_zh}（Type {kind}）");
        return;
    };
    let description = describe_icmp(false, kind, code);
    let _ = write!(summary, " · {description}");
    if sink.fields.is_none() {
        return;
    }
    let type_human = description.type_label;
    let code_human = description.code_label;

    sink.add_with("ICMP type and code", offset, 2, data, || match code_human {
        Some(cn) => format!("{kind} ({type_human}) · code {code} ({cn})"),
        None => format!("{kind} ({type_human}) · code {code}"),
    });
    sink.add_with("ICMP type", offset, 1, data, || {
        format!("{kind} ({type_human})")
    });
    sink.add_with("ICMP code", offset + 1, 1, data, || match code_human {
        Some(cn) => format!("{code} ({cn})"),
        None => code.to_string(),
    });
    if let Some(csum) = read_u16(data, offset + 2) {
        sink.add_with("ICMP checksum", offset + 2, 2, data, || {
            let icmp_slice = &data[offset..];
            let status = if can_verify_checksum && icmp_slice.len() >= 4 {
                verify_standard_checksum(0, icmp_slice, 2)
            } else {
                ChecksumStatus::Truncated
            };
            format_checksum_status(csum, status)
        });
    }

    if matches!(kind, 0 | 8) && data.len() >= offset + 8 {
        let id = read_u16(data, offset + 4).unwrap();
        let seq = read_u16(data, offset + 6).unwrap();
        sink.add_with("ICMP identifier", offset + 4, 2, data, || {
            format!("{id} (0x{id:04x})")
        });
        sink.add_with("ICMP sequence", offset + 6, 2, data, || seq.to_string());
    } else if kind == 3 && code == 4 && data.len() >= offset + 8 {
        let mtu = read_u16(data, offset + 6).unwrap();
        sink.add_with("ICMP next-hop MTU", offset + 6, 2, data, || {
            format!("{mtu} B")
        });
    } else if kind == 5 && data.len() >= offset + 8 {
        let gw = Ipv4Addr::new(
            data[offset + 4],
            data[offset + 5],
            data[offset + 6],
            data[offset + 7],
        );
        sink.add_with("ICMP gateway", offset + 4, 4, data, || gw.to_string());
    }

    add_icmp_quote_fields(1, data, offset, sink);
}

fn add_icmp_quote_fields(proto: u8, data: &[u8], offset: usize, sink: &mut DecodeSink<'_>) {
    let Some((reason, quote)) = icmp_quote(proto, &data[offset..]) else {
        return;
    };
    let offset = offset + 8;
    let (src_name, dst_name, protocol_name, src_offset, dst_offset, addr_len) =
        if quote.src_ip.is_ipv4() {
            (
                "ICMP quoted IPv4 source",
                "ICMP quoted IPv4 destination",
                "ICMP quoted IPv4 protocol",
                12,
                16,
                4,
            )
        } else {
            ("引用源 IP", "引用目的 IP", "引用上层协议", 8, 24, 16)
        };
    sink.add_with("ICMP 内嵌触发报文", offset, 1, data, || {
        let version = if quote.src_ip.is_ipv4() {
            "IPv4"
        } else {
            "IPv6"
        };
        format!("{version} · {reason}")
    });
    sink.add_with(src_name, offset + src_offset, addr_len, data, || {
        quote.src_ip.to_string()
    });
    sink.add_with(dst_name, offset + dst_offset, addr_len, data, || {
        quote.dst_ip.to_string()
    });
    sink.add_with(
        protocol_name,
        offset + quote.protocol_offset,
        1,
        data,
        || format!("{} ({})", quote.proto, ip_protocol_name(quote.proto)),
    );

    let transport = offset + quote.header_len;
    match quote.trigger_fields() {
        Some(TriggerFields::Ports(src, dst)) => {
            let is_tcp = quote.proto == 6;
            let (src_name, dst_name) = if is_tcp {
                (
                    "ICMP quoted TCP source port",
                    "ICMP quoted TCP destination port",
                )
            } else {
                (
                    "ICMP quoted UDP source port",
                    "ICMP quoted UDP destination port",
                )
            };
            sink.add_with(src_name, transport, 2, data, || format_port(src, is_tcp));
            sink.add_with(dst_name, transport + 2, 2, data, || {
                format_port(dst, is_tcp)
            });
        }
        Some(TriggerFields::Echo(id, seq)) => {
            sink.add_with("引用标识符", transport + 4, 2, data, || {
                format!("{id} (0x{id:04x})")
            });
            sink.add_with("引用序列号", transport + 6, 2, data, || {
                seq.to_string()
            });
        }
        None => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn icmpv6(
    data: &[u8],
    offset: usize,
    declared_len: usize,
    can_verify_checksum: bool,
    src_bytes: [u8; 16],
    dst_bytes: [u8; 16],
    proto: &mut String,
    summary: &mut String,
    sink: &mut DecodeSink<'_>,
) {
    *proto = "ICMPv6".into();
    let Some(&kind) = data.get(offset) else {
        return;
    };
    let Some(&code) = data.get(offset + 1) else {
        let (type_zh, type_human) = icmpv6_type_labels(kind);
        sink.add_with("ICMPv6 type", offset, 1, data, || {
            format!("{kind} ({type_human})")
        });
        let _ = write!(summary, " · {type_zh}（Type {kind}）");
        return;
    };
    let description = describe_icmp(true, kind, code);
    let _ = write!(summary, " · {description}");
    if sink.fields.is_none() {
        if matches!(kind, 135 | 136) && data.len() >= offset + 24 {
            let target =
                Ipv6Addr::from(<[u8; 16]>::try_from(&data[offset + 8..offset + 24]).unwrap());
            let _ = write!(summary, " · target {target}");
        }
        return;
    }
    let type_human = description.type_label;
    let code_human = description.code_label;

    sink.add_with(
        "ICMPv6 type and code",
        offset,
        2,
        data,
        || match code_human {
            Some(cn) => format!("{kind} ({type_human}) · code {code} ({cn})"),
            None => format!("{kind} ({type_human}) · code {code}"),
        },
    );
    sink.add_with("ICMPv6 type", offset, 1, data, || {
        format!("{kind} ({type_human})")
    });
    sink.add_with("ICMPv6 code", offset + 1, 1, data, || match code_human {
        Some(cn) => format!("{code} ({cn})"),
        None => code.to_string(),
    });

    if let Some(csum) = read_u16(data, offset + 2) {
        sink.add_with("ICMPv6 checksum", offset + 2, 2, data, || {
            let icmp_slice = &data[offset..];
            let status = if can_verify_checksum
                && icmp_slice.len() >= 4
                && icmp_slice.len() == declared_len
            {
                let pseudo = ipv6_pseudo_header_sum(src_bytes, dst_bytes, 58, declared_len as u32);
                verify_standard_checksum(pseudo, icmp_slice, 2)
            } else {
                ChecksumStatus::Truncated
            };
            format_checksum_status(csum, status)
        });
    }

    let mut nd_opt_offset: Option<usize> = None;
    match kind {
        128 | 129 if data.len() >= offset + 8 => {
            let id = read_u16(data, offset + 4).unwrap();
            let seq = read_u16(data, offset + 6).unwrap();
            sink.add_with("ICMPv6 identifier", offset + 4, 2, data, || {
                format!("{id} (0x{id:04x})")
            });
            sink.add_with("ICMPv6 sequence", offset + 6, 2, data, || seq.to_string());
        }
        2 if data.len() >= offset + 8 => {
            let mtu = read_u32(data, offset + 4).unwrap();
            sink.add_with("ICMPv6 MTU", offset + 4, 4, data, || format!("{mtu} B"));
        }
        133 if data.len() >= offset + 8 => {
            nd_opt_offset = Some(offset + 8);
        }
        134 if data.len() >= offset + 16 => {
            let cur_hop = data[offset + 4];
            let ra_flags = data[offset + 5];
            let lifetime = read_u16(data, offset + 6).unwrap();
            sink.add_with("ICMPv6 cur hop limit", offset + 4, 1, data, || {
                cur_hop.to_string()
            });
            sink.add_with("ICMPv6 RA flags", offset + 5, 1, data, || {
                let mut f = Vec::new();
                if ra_flags & 0x80 != 0 {
                    f.push("M (Managed)");
                }
                if ra_flags & 0x40 != 0 {
                    f.push("O (Other)");
                }
                if f.is_empty() {
                    format!("none (0x{ra_flags:02x})")
                } else {
                    format!("{} (0x{ra_flags:02x})", f.join(", "))
                }
            });
            sink.add_with("ICMPv6 router lifetime", offset + 6, 2, data, || {
                format!("{lifetime} s")
            });
            nd_opt_offset = Some(offset + 16);
        }
        135 if data.len() >= offset + 24 => {
            let target =
                Ipv6Addr::from(<[u8; 16]>::try_from(&data[offset + 8..offset + 24]).unwrap());
            let _ = write!(summary, " · target {target}");
            sink.add_with("ICMPv6 target address", offset + 8, 16, data, || {
                target.to_string()
            });
            nd_opt_offset = Some(offset + 24);
        }
        136 if data.len() >= offset + 24 => {
            let flags_byte = data[offset + 4];
            let target =
                Ipv6Addr::from(<[u8; 16]>::try_from(&data[offset + 8..offset + 24]).unwrap());
            let _ = write!(summary, " · target {target}");
            sink.add_with("ICMPv6 ND flags", offset + 4, 4, data, || {
                let mut f = Vec::new();
                if flags_byte & 0x80 != 0 {
                    f.push("R");
                }
                if flags_byte & 0x40 != 0 {
                    f.push("S");
                }
                if flags_byte & 0x20 != 0 {
                    f.push("O");
                }
                if f.is_empty() {
                    "none".into()
                } else {
                    f.join(", ")
                }
            });
            sink.add_with("ICMPv6 target address", offset + 8, 16, data, || {
                target.to_string()
            });
            nd_opt_offset = Some(offset + 24);
        }
        137 if data.len() >= offset + 40 => {
            let target =
                Ipv6Addr::from(<[u8; 16]>::try_from(&data[offset + 8..offset + 24]).unwrap());
            let dest =
                Ipv6Addr::from(<[u8; 16]>::try_from(&data[offset + 24..offset + 40]).unwrap());
            sink.add_with("ICMPv6 target address", offset + 8, 16, data, || {
                target.to_string()
            });
            sink.add_with("ICMPv6 destination address", offset + 24, 16, data, || {
                dest.to_string()
            });
            nd_opt_offset = Some(offset + 40);
        }
        _ => {}
    }

    add_icmp_quote_fields(58, data, offset, sink);

    if let (Some(mut opt_pos), true) = (nd_opt_offset, sink.fields.is_some()) {
        let mut count = 0usize;
        while opt_pos + 2 <= data.len() && count < 16 {
            let opt_type = data[opt_pos];
            let opt_len_units = usize::from(data[opt_pos + 1]);
            if opt_len_units == 0 {
                break;
            }
            let opt_len = opt_len_units * 8;
            if opt_pos.checked_add(opt_len).is_none_or(|e| e > data.len()) {
                break;
            }
            match opt_type {
                1 | 2 => {
                    let field_name = if opt_type == 1 {
                        "ICMPv6 Source Link-Layer Address"
                    } else {
                        "ICMPv6 Target Link-Layer Address"
                    };
                    let addr_len = opt_len - 2;
                    if addr_len == 6 {
                        let m: [u8; 6] = data[opt_pos + 2..opt_pos + 8].try_into().unwrap();
                        sink.add_with(field_name, opt_pos + 2, 6, data, || format_mac(&m));
                    } else {
                        sink.add_with(field_name, opt_pos + 2, addr_len, data, || {
                            byte_values(&data[opt_pos + 2..opt_pos + opt_len], ":")
                        });
                    }
                }
                3 if opt_len == 32 => {
                    let prefix_len = data[opt_pos + 2];
                    let prefix = Ipv6Addr::from(
                        <[u8; 16]>::try_from(&data[opt_pos + 16..opt_pos + 32]).unwrap(),
                    );
                    sink.add_with("ICMPv6 Prefix Information", opt_pos, 32, data, || {
                        format!("{prefix}/{prefix_len}")
                    });
                    if kind == 134 {
                        let flags = data[opt_pos + 3];
                        let valid = read_u32(data, opt_pos + 4).unwrap();
                        let preferred = read_u32(data, opt_pos + 8).unwrap();
                        let lifetime = |seconds| {
                            if seconds == u32::MAX {
                                "无限期".to_string()
                            } else {
                                format!("{seconds} s")
                            }
                        };
                        sink.add_with("前缀长度", opt_pos + 2, 1, data, || {
                            if prefix_len > 128 {
                                format!("{prefix_len} · 异常：超过 128 位")
                            } else {
                                prefix_len.to_string()
                            }
                        });
                        sink.add_with("标志位", opt_pos + 3, 1, data, || {
                            format!("L={} · A={} (0x{flags:02x})", flags >> 7, (flags >> 6) & 1)
                        });
                        sink.add_with("有效生存期", opt_pos + 4, 4, data, || lifetime(valid));
                        sink.add_with("首选生存期", opt_pos + 8, 4, data, || {
                            let mut value = lifetime(preferred);
                            if preferred > valid {
                                value.push_str(" · 异常：超过有效生存期");
                            }
                            value
                        });
                        sink.add_with("前缀", opt_pos + 16, 16, data, || prefix.to_string());
                    }
                }
                5 if opt_len >= 8 => {
                    let mtu = read_u32(data, opt_pos + 4).unwrap();
                    sink.add_with("ICMPv6 MTU Option", opt_pos + 4, 4, data, || {
                        format!("{mtu} B")
                    });
                }
                _ => {}
            }
            opt_pos += opt_len;
            count += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eth(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1];
        b.extend(kind.to_be_bytes());
        b.extend(payload);
        b
    }

    fn ip4(proto: u8, payload: &[u8], options: &[u8]) -> Vec<u8> {
        let ihl = 20 + options.len();
        let mut b = vec![
            0x40 | (ihl / 4) as u8,
            0,
            0,
            0,
            0x12,
            0x34,
            0x40,
            0,
            64,
            proto,
            0,
            0,
            192,
            0,
            2,
            10,
            198,
            51,
            100,
            20,
        ];
        b.extend(options);
        b.extend(payload);
        let total = b.len() as u16;
        b[2..4].copy_from_slice(&total.to_be_bytes());
        // Compute valid RFC 1071 IPv4 header checksum.
        let csum = compute_checksum_with_zeroed_field(0, &b[..ihl], 10);
        b[10..12].copy_from_slice(&csum.to_be_bytes());
        b
    }

    fn names(fields: &[Field]) -> Vec<&str> {
        fields.iter().map(|f| f.name.as_str()).collect()
    }

    fn get<'a>(fields: &'a [Field], name: &str) -> &'a Field {
        fields.iter().find(|f| f.name == name).unwrap()
    }

    #[test]
    fn ethernet_vlan_ipv4_options_and_tcp_offsets() {
        let mut tcp = vec![
            0x12, 0x34, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xfa, 0xf0, 0, 0, 0, 0,
        ];
        let pseudo = ipv4_pseudo_header_sum([192, 0, 2, 10], [198, 51, 100, 20], 6, 20);
        let tcp_csum = compute_checksum_with_zeroed_field(pseudo, &tcp, 16);
        tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

        let ip = ip4(6, &tcp, &[1, 1, 1, 1]);
        let mut frame = eth(0x8100, &[0x60, 7, 0x08, 0x00]); // PCP 3, DEI 0, VID 7
        frame.extend(ip);
        let (p, summary, f) = decode(1, &frame);
        assert_eq!(p, "TCP");
        assert!(summary.contains("192.0.2.10"));
        assert!(summary.contains("[SYN]"));
        assert_eq!(get(&f, "Ethernet source").offset, 6);
        assert_eq!(get(&f, "Ethernet source").value, "02:00:00:00:00:01");
        assert_eq!(get(&f, "EtherType").value, "0x8100 (802.1Q VLAN)");
        assert_eq!(get(&f, "VLAN tag 1").offset, 14);
        assert_eq!(get(&f, "VLAN tag 1").value, "VID 7 · PCP 3 · DEI 0");
        assert_eq!(get(&f, "VLAN ID").value, "7");
        assert_eq!(get(&f, "VLAN inner EtherType").value, "0x0800 (IPv4)");
        assert_eq!(get(&f, "IPv4 source").offset, 30);
        assert_eq!(get(&f, "IPv4 source").value, "192.0.2.10");
        assert!(get(&f, "IPv4 header checksum").value.contains("(校验通过)"));
        assert_eq!(get(&f, "IPv4 options").len, 4);
        assert_eq!(get(&f, "IPv4 options").value, "NOP × 4");
        assert_eq!(get(&f, "TCP destination port").offset, 44);
        assert_eq!(get(&f, "TCP destination port").value, "80 (HTTP)");
        assert_eq!(get(&f, "TCP flags").value, "SYN (0x002)");
        assert!(get(&f, "TCP checksum").value.contains("(校验通过)"));
    }

    #[test]
    fn ipv6_basic_headers_and_udp() {
        let mut ip = vec![0x60, 0, 0, 1, 0, 8, 17, 64];
        ip.extend([0u8; 15]);
        ip.push(1);
        ip.extend([0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut udp = vec![0x12, 0x34, 0, 53, 0, 8, 0, 0];
        let src: [u8; 16] = ip[8..24].try_into().unwrap();
        let dst: [u8; 16] = ip[24..40].try_into().unwrap();
        let pseudo = ipv6_pseudo_header_sum(src, dst, 17, 8);
        let csum = compute_checksum_with_zeroed_field(pseudo, &udp, 6);
        udp[6..8].copy_from_slice(&csum.to_be_bytes());
        ip.extend(udp);

        let (p, s, f) = decode(101, &ip);
        assert_eq!(p, "UDP");
        assert!(s.contains("2001:db08::2"));
        assert!(names(&f).contains(&"IPv6 hop limit"));
        assert_eq!(get(&f, "IPv6 source").value, "::1");
        assert_eq!(get(&f, "IPv6 destination").value, "2001:db08::2");
        assert_eq!(get(&f, "UDP destination port").offset, 42);
        assert_eq!(get(&f, "UDP destination port").value, "53 (DNS)");
        assert!(get(&f, "UDP checksum").value.contains("(校验通过)"));
    }

    #[test]
    fn ip_declared_length_excludes_ethernet_padding_from_transport_fields() {
        let ip = ip4(17, &[], &[]);
        let mut frame = eth(ETH_IPV4, &ip);
        frame.extend([0x12, 0x34, 0, 53, 0, 8, 0, 0]);
        let (protocol, _, fields) = decode(DLT_EN10MB, &frame);
        assert_eq!(protocol, "UDP");
        assert!(!fields.iter().any(|field| field.name == "UDP source port"));
        let (kind, _, layers) = protocol_metadata(DLT_EN10MB, &frame, &fields);
        assert_eq!(kind, ProtocolKind::Udp);
        let udp = layers
            .iter()
            .find(|layer| layer.protocol == ProtocolKind::Udp)
            .unwrap();
        assert_eq!(
            (udp.offset, udp.captured_len, udp.declared_len),
            (34, 0, Some(0))
        );
        assert!(udp.field_indices.is_empty());
        assert!(inspect_udp_fields(&frame, &layers).is_none());
    }

    fn udp_supplemental_for_legacy_ports(linktype: u32, raw: &[u8]) -> Vec<Field> {
        let (_, _, decoded) = decode(linktype, raw);
        // Simulate legacy 2-port-field caller (like desktop inspector's unit test).
        let legacy: Vec<Field> = decoded
            .into_iter()
            .filter(|f| {
                !matches!(
                    f.name.as_str(),
                    "UDP length" | "UDP checksum" | "UDP payload"
                )
            })
            .collect();
        let (_, _, layers) = protocol_metadata(linktype, raw, &legacy);
        inspect_udp_fields(raw, &layers).map_or_else(Vec::new, |(index, fields)| {
            assert_eq!(layers[index].protocol, ProtocolKind::Udp);
            fields
        })
    }

    #[test]
    fn selected_udp_fields_use_frame_offsets_and_bound_payload_to_udp_ip_and_capture() {
        let mut udp = vec![0x12, 0x34, 0, 53, 0, 30, 0xBA, 0xAD];
        udp.extend([0x42; 22]);
        udp.extend([0xCC; 2]); // Inside IP, past the end declared by UDP.
        let mut frame = eth(ETH_IPV4, &ip4(17, &udp, &[1; 4]));
        frame.extend([0xDD; 2]); // Outside the declared IP range.

        // Full decode emits UDP length/checksum/payload directly; inspect_udp_fields avoids duplicates.
        let (_, _, full_decoded) = decode(DLT_EN10MB, &frame);
        let (_, _, full_layers) = protocol_metadata(DLT_EN10MB, &frame, &full_decoded);
        assert!(inspect_udp_fields(&frame, &full_layers).is_none());
        assert_eq!(get(&full_decoded, "UDP length").value, "30 B");
        assert!(get(&full_decoded, "UDP checksum")
            .value
            .starts_with("0xbaad (校验异常 · 期望 "));
        assert_eq!(get(&full_decoded, "UDP payload").value, "22 B");
        assert_eq!(
            (
                get(&full_decoded, "UDP payload").offset,
                get(&full_decoded, "UDP payload").len
            ),
            (46, 22)
        );

        // Legacy 2-port-field caller still gets supplemental fields with exact offsets.
        let fields = udp_supplemental_for_legacy_ports(DLT_EN10MB, &frame);
        assert_eq!(
            names(&fields),
            ["UDP length", "UDP checksum", "UDP payload"]
        );
        assert_eq!(
            fields
                .iter()
                .map(|field| (field.offset, field.len))
                .collect::<Vec<_>>(),
            [(42, 2), (44, 2), (46, 22)]
        );
        assert_eq!(fields[0].value, "30 B");
        assert!(fields[1].value.starts_with("0xbaad (校验异常 · 期望 "));
        assert_eq!(fields[2].value, "22 B");

        let short_capture = udp_supplemental_for_legacy_ports(DLT_EN10MB, &frame[..51]);
        assert_eq!((short_capture[2].offset, short_capture[2].len), (46, 5));
        assert_eq!(
            names(&udp_supplemental_for_legacy_ports(DLT_EN10MB, &frame[..45])),
            ["UDP length"]
        );
        assert!(udp_supplemental_for_legacy_ports(DLT_EN10MB, &frame[..43]).is_empty());

        for invalid in [0u16, 7, 33] {
            frame[42..44].copy_from_slice(&invalid.to_be_bytes());
            assert_eq!(
                names(&udp_supplemental_for_legacy_ports(DLT_EN10MB, &frame)),
                ["UDP length", "UDP checksum"]
            );
        }
    }

    #[test]
    fn selected_udp_fields_treat_fragments_quotes_and_unparsed_ipv6_extensions_conservatively() {
        let udp = [0x12, 0x34, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4];
        let mut ipv4 = ip4(17, &udp, &[]);
        ipv4[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert_eq!(
            names(&udp_supplemental_for_legacy_ports(DLT_RAW, &ipv4)),
            ["UDP length", "UDP checksum"]
        );
        ipv4[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert!(udp_supplemental_for_legacy_ports(DLT_RAW, &ipv4).is_empty());
        let mut icmp = vec![3, 0, 0, 0, 0, 0, 0, 0];
        icmp.extend(ip4(17, &udp, &[]));
        assert!(udp_supplemental_for_legacy_ports(DLT_RAW, &ip4(1, &icmp, &[])).is_empty());

        let mut ipv6 = vec![0; 40];
        ipv6[0] = 0x60;
        ipv6[4..6].copy_from_slice(&12u16.to_be_bytes());
        ipv6[6] = 17;
        ipv6.extend(udp);
        let fields = udp_supplemental_for_legacy_ports(DLT_RAW, &ipv6);
        assert_eq!((fields[2].offset, fields[2].len), (48, 4));
        ipv6[6] = 44;
        assert!(udp_supplemental_for_legacy_ports(DLT_RAW, &ipv6).is_empty());
        ipv6[4..6].fill(0);
        ipv6[6] = 0;
        assert!(udp_supplemental_for_legacy_ports(DLT_RAW, &ipv6).is_empty());
    }

    #[test]
    fn icmpv4_error_quotes_keep_ip_options_and_port_spans() {
        for (kind, code, proto, reason, transport_name) in [
            (3, 3, 6, "端口不可达", "TCP"),
            (5, 0, 17, "网络重定向", "UDP"),
            (11, 0, 17, "TTL 超时", "UDP"),
            (12, 0, 6, "指针标明错误位置", "TCP"),
        ] {
            let l4 = [
                0x12, 0x34, 0, 53, 0, 20, 0, 0, 0, 0, 0, 0, 0x50, 0, 0, 0, 0, 0, 0, 0,
            ];
            let original = ip4(proto, &l4, &[1, 1, 0, 0]);
            let mut error = vec![kind, code, 0, 0, 0, 0, 0, 0];
            error.extend_from_slice(&original[..32]);
            let frame = eth(ETH_IPV4, &ip4(1, &error, &[1, 1, 0, 0]));

            assert_eq!(
                extract_icmp_embedded(&frame, DLT_EN10MB),
                Some(IcmpEmbeddedPacket {
                    proto,
                    src_ip: "192.0.2.10".parse().unwrap(),
                    dst_ip: "198.51.100.20".parse().unwrap(),
                    src_port: Some(0x1234),
                    dst_port: Some(53),
                    icmp_id: None,
                    icmp_seq: None,
                    reason: reason.into(),
                })
            );
            let (_, _, fields) = decode(DLT_EN10MB, &frame);
            for (name, offset, len) in [
                ("ICMP 内嵌触发报文", 46, 1),
                ("ICMP quoted IPv4 source", 58, 4),
                ("ICMP quoted IPv4 destination", 62, 4),
                ("ICMP quoted IPv4 protocol", 55, 1),
                (&format!("ICMP quoted {transport_name} source port"), 70, 2),
                (
                    &format!("ICMP quoted {transport_name} destination port"),
                    72,
                    2,
                ),
            ] {
                let field = get(&fields, name);
                assert_eq!((field.offset, field.len), (offset, len));
            }
            let truncated = extract_icmp_embedded(&frame[..72], DLT_EN10MB).unwrap();
            assert_eq!((truncated.src_port, truncated.dst_port), (None, None));
            assert!(extract_icmp_embedded(&frame[..65], DLT_EN10MB).is_none());
        }
    }

    #[test]
    fn icmpv6_error_quotes_walk_extensions_and_show_echo_fields() {
        let mut original = vec![0; 40];
        original[0] = 0x60;
        original[4..6].copy_from_slice(&16u16.to_be_bytes());
        original[6] = 60; // Destination Options -> ICMPv6
        original[23] = 1;
        original[39] = 2;
        original.extend([58, 0, 0, 0, 0, 0, 0, 0, 128, 0, 0, 0, 0x12, 0x34, 0, 7]);
        for (kind, reason) in [
            (1, "无到达目的地的路由"),
            (2, "报文过大"),
            (3, "跳数超限"),
            (4, "首部字段错误"),
        ] {
            let mut frame = vec![0; 40];
            frame[0] = 0x60;
            frame[4..6].copy_from_slice(&64u16.to_be_bytes());
            frame[6] = 58;
            frame.extend([kind, 0, 0, 0, 0, 0, 0, 0]);
            frame.extend_from_slice(&original);
            let quote = extract_icmp_embedded(&frame, DLT_RAW).unwrap();
            assert_eq!(quote.proto, 58);
            assert_eq!(quote.src_ip, "::1".parse::<IpAddr>().unwrap());
            assert_eq!(quote.dst_ip, "::2".parse::<IpAddr>().unwrap());
            assert_eq!((quote.icmp_id, quote.icmp_seq), (Some(0x1234), Some(7)));
            assert_eq!(quote.reason, reason);

            let (_, _, fields) = decode(DLT_RAW, &frame);
            let layers = protocol_metadata(DLT_RAW, &frame, &fields).2;
            assert_eq!(layers[2].parent, Some(1));
            assert_eq!(layers[2].protocol, ProtocolKind::Ipv6);
            assert_eq!(layers[3].parent, Some(2));
            assert_eq!(layers[3].protocol, ProtocolKind::Icmpv6);
            for (name, offset, len, layer) in [
                ("引用源 IP", 56, 16, 2),
                ("引用目的 IP", 72, 16, 2),
                ("引用上层协议", 88, 1, 2),
                ("引用标识符", 100, 2, 3),
                ("引用序列号", 102, 2, 3),
            ] {
                let index = fields.iter().position(|field| field.name == name).unwrap();
                assert_eq!((fields[index].offset, fields[index].len), (offset, len));
                assert!(layers[layer].field_indices.contains(&index));
            }
        }
    }

    #[test]
    fn icmp_description_reports_code_reason_and_numeric_severity() {
        for (v6, kind, code, severity, summary) in [
            (
                false,
                3,
                3,
                IcmpSeverity::Error,
                "目的不可达 · 端口不可达（Type 3 / Code 3）",
            ),
            (
                true,
                1,
                4,
                IcmpSeverity::Error,
                "目的不可达 · 端口不可达（Type 1 / Code 4）",
            ),
            (
                false,
                3,
                4,
                IcmpSeverity::Warn,
                "目的不可达 · 需要分片（Type 3 / Code 4）",
            ),
            (
                true,
                128,
                0,
                IcmpSeverity::Normal,
                "回显请求（Type 128 / Code 0）",
            ),
        ] {
            let description = describe_icmp(v6, kind, code);
            assert_eq!(description.to_string(), summary);
            assert_eq!(description.severity, severity);
            if severity == IcmpSeverity::Error {
                assert_eq!(description.type_label, "Destination Unreachable");
                assert_eq!(description.code_label, Some("Port Unreachable"));
            }
        }
    }

    #[test]
    fn arp_detail_and_icmpv4_kinds_with_quoted_ipv4() {
        let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
        arp.extend([
            2, 0, 0, 0, 0, 1, 192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 198, 51, 100, 20,
        ]);
        let (_, s, f) = decode(1, &eth(ETH_ARP, &arp));
        assert!(s.contains("ARP request"));
        assert_eq!(get(&f, "ARP hardware type").value, "1 (Ethernet)");
        assert_eq!(get(&f, "ARP protocol type").value, "0x0800 (IPv4)");
        assert_eq!(get(&f, "ARP operation").value, "1 (Request)");
        assert_eq!(get(&f, "ARP sender protocol address").value, "192.0.2.10");
        assert_eq!(
            get(&f, "ARP target protocol address").value,
            "198.51.100.20"
        );
        for (kind, expected) in [
            (8, "回显请求"),
            (0, "回显应答"),
            (11, "超时 · TTL 超时"),
            (3, "目的不可达 · 端口不可达"),
            (42, "未知 ICMP 类型"),
        ] {
            let mut msg = vec![kind, if kind == 3 { 3 } else { 0 }, 0, 0, 0x12, 0x34, 0, 1];
            if matches!(kind, 3 | 11) {
                msg.extend(ip4(17, &[0x12, 0x34, 0, 53], &[]));
            }
            let csum = compute_checksum_with_zeroed_field(0, &msg, 2);
            msg[2..4].copy_from_slice(&csum.to_be_bytes());

            let (p, s, f) = decode(1, &eth(ETH_IPV4, &ip4(1, &msg, &[])));
            assert_eq!(p, "ICMP");
            assert!(s.contains(expected));
            assert!(names(&f).contains(&"ICMP type"));
            assert!(get(&f, "ICMP checksum").value.contains("(校验通过)"));
            if kind == 3 {
                assert_eq!(get(&f, "ICMP code").value, "3 (Port Unreachable)");
            }
            if matches!(kind, 3 | 11) {
                assert!(names(&f).contains(&"ICMP quoted IPv4 source"));
                assert_eq!(get(&f, "ICMP quoted IPv4 source").value, "192.0.2.10");
                assert_eq!(names(&f).iter().filter(|n| **n == "IPv4 source").count(), 1);
                assert_eq!(
                    get(&f, "ICMP quoted UDP destination port").value,
                    "53 (DNS)"
                );
            }
            if kind == 42 {
                assert_eq!(
                    icmpv4_kind(DLT_EN10MB, &eth(ETH_IPV4, &ip4(1, &msg, &[]))),
                    Some(Icmpv4Kind::Other(42))
                );
            }
        }

        let request = eth(ETH_IPV4, &ip4(1, &[8, 0, 0, 0, 0x12, 0x34, 0, 1], &[]));
        assert_eq!(icmpv4_kind(DLT_EN10MB, &request[..34]), None);
        assert_eq!(
            icmpv4_kind(DLT_EN10MB, &request),
            Some(Icmpv4Kind::EchoRequest)
        );
    }

    #[test]
    fn all_prefixes_of_headers_are_bounded_and_keep_only_complete_fields() {
        let tcp = [
            0x12, 0x34, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0,
        ];
        let frame = eth(ETH_IPV4, &ip4(6, &tcp, &[1, 1, 1, 1]));
        for end in 0..frame.len() {
            let (_, _, fields) = decode(1, &frame[..end]);
            for f in fields {
                assert!(f.offset.checked_add(f.len).unwrap() <= end);
            }
        }
        let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
        arp.extend([
            2, 0, 0, 0, 0, 1, 192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 198, 51, 100, 20,
        ]);
        let arp = eth(ETH_ARP, &arp);
        for end in 0..arp.len() {
            let (_, _, fields) = decode(1, &arp[..end]);
            for f in fields {
                assert!(f.offset.checked_add(f.len).unwrap() <= end);
            }
        }
        let mut ipv6 = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        ipv6.extend([0; 32]);
        ipv6.extend([0, 1, 0, 53, 0, 8, 0, 0]);
        for end in 0..ipv6.len() {
            let (_, _, fields) = decode(DLT_RAW, &ipv6[..end]);
            for f in fields {
                assert!(f.offset.checked_add(f.len).unwrap() <= end);
            }
        }
    }

    #[test]
    fn dlt_null_and_pktap_inner_view_keep_raw_offsets() {
        let inner = eth(ETH_IPV4, &ip4(1, &[8, 0, 0, 0, 0, 1, 0, 1], &[]));
        let mut null = 2u32.to_ne_bytes().to_vec();
        null.extend(ip4(1, &[8, 0, 0, 0, 0, 1, 0, 1], &[]));
        let (p, _, f) = decode(DLT_NULL, &null);
        assert_eq!(p, "ICMP");
        assert_eq!(get(&f, "Loopback address family").value, "AF_INET (IPv4)");
        assert_eq!(get(&f, "IPv4 source").offset, 16);

        let mut v1 = vec![0u8; 112];
        v1[..4].copy_from_slice(&112u32.to_le_bytes());
        v1[4..8].copy_from_slice(&1u32.to_le_bytes());
        v1[8..12].copy_from_slice(&1u32.to_le_bytes());
        v1[12..15].copy_from_slice(b"en0");
        v1[52..56].copy_from_slice(&4242i32.to_le_bytes());
        v1[56..60].copy_from_slice(b"curl");
        v1.extend(&inner);
        let view = pktap::inner_frame_view(&v1).unwrap();
        assert_eq!(view.linktype, 1);
        let (p, _, f) = decode(pktap::DLT_PKTAP, &v1);
        assert_eq!(p, "ICMP");
        assert_eq!(get(&f, "PKTAP version").value, "v1 (1)");
        assert_eq!(get(&f, "PKTAP interface").value, "en0");
        assert_eq!(get(&f, "PKTAP PID").value, "4242");
        assert_eq!(get(&f, "PKTAP process").value, "curl");
        assert_eq!(get(&f, "IPv4 source").offset, view.payload_offset + 26);
        let (_, _, layers) = protocol_metadata(pktap::DLT_PKTAP, &v1, &f);
        assert_eq!(layers[0].protocol, ProtocolKind::Pktap);
        assert!(layers[0].field_indices.len() >= 6);
        for n in 0..v1.len() {
            assert!(
                pktap::inner_frame_view(&v1[..n]).is_none() || n >= view.payload_offset,
                "unexpected accepted short prefix {n}"
            );
        }
    }

    #[test]
    fn walk_ipv4_and_ipv6_align_with_decode_for_malformed_and_unknown_proto() {
        let mut bad_ihl = ip4(6, &[0; 20], &[]);
        bad_ihl[0] = 0x44;
        let (p, _, f) = decode(DLT_RAW, &bad_ihl);
        let (kind, _, _) = protocol_metadata(DLT_RAW, &bad_ihl, &f);
        assert_eq!(protocol_kind(&p), ProtocolKind::Malformed);
        assert_eq!(kind, ProtocolKind::Malformed);

        let mut bad_total = ip4(6, &[0; 20], &[]);
        bad_total[2..4].copy_from_slice(&16u16.to_be_bytes());
        let (p, _, f) = decode(DLT_RAW, &bad_total);
        let (kind, _, _) = protocol_metadata(DLT_RAW, &bad_total, &f);
        assert_eq!(protocol_kind(&p), ProtocolKind::Malformed);
        assert_eq!(kind, ProtocolKind::Malformed);

        let trunc = ip4(6, &[0; 20], &[1, 1, 1, 1]);
        let short = &trunc[..22];
        let (p, _, f) = decode(DLT_RAW, short);
        let (kind, _, _) = protocol_metadata(DLT_RAW, short, &f);
        assert_eq!(protocol_kind(&p), ProtocolKind::Malformed);
        assert_eq!(kind, ProtocolKind::Malformed);

        let gre = ip4(47, &[0, 0, 0, 0], &[]);
        let (p, _, f) = decode(DLT_RAW, &gre);
        let (kind, _, _) = protocol_metadata(DLT_RAW, &gre, &f);
        assert_eq!(protocol_kind(&p), ProtocolKind::Ipv4);
        assert_eq!(kind, ProtocolKind::Ipv4);

        let mut ipv6 = vec![0x60, 0, 0, 0, 0, 4, 47, 64];
        ipv6.extend([0u8; 32]);
        ipv6.extend([1, 2, 3, 4]);
        let (p, _, f) = decode(DLT_RAW, &ipv6);
        let (kind, _, _) = protocol_metadata(DLT_RAW, &ipv6, &f);
        assert_eq!(protocol_kind(&p), ProtocolKind::Ipv6);
        assert_eq!(kind, ProtocolKind::Ipv6);
    }

    #[test]
    fn truncated_one_byte_icmpv4_and_nonzero_echo_code_stay_consistent() {
        let one_byte = eth(ETH_IPV4, &ip4(1, &[8], &[]));
        let (p, summary, f) = decode(DLT_EN10MB, &one_byte);
        assert_eq!(p, "ICMP");
        assert!(names(&f).contains(&"ICMP type"));
        assert!(!names(&f).contains(&"ICMP code"));
        assert!(summary.contains("回显请求（Type 8）"));
        let fast = decode_frame_summary(DLT_EN10MB, &one_byte);
        assert_eq!(fast.protocol, "ICMP");
        assert_eq!(fast.icmpv4_kind, Some(Icmpv4Kind::EchoRequest));
        assert_eq!(fast.summary, summary);
        let (_, meta_icmp, _) = protocol_metadata(DLT_EN10MB, &one_byte, &f);
        assert_eq!(meta_icmp, Some(Icmpv4Kind::EchoRequest));

        for (kind, expected_label, expected_enum) in [
            (8u8, "回显请求（Type 8 / Code 7）", Icmpv4Kind::EchoRequest),
            (0u8, "回显应答（Type 0 / Code 3）", Icmpv4Kind::EchoReply),
        ] {
            let frame = eth(
                ETH_IPV4,
                &ip4(
                    1,
                    &[kind, if kind == 8 { 7 } else { 3 }, 0, 0, 0, 1, 0, 1],
                    &[],
                ),
            );
            let (p, summary, _) = decode(DLT_EN10MB, &frame);
            assert_eq!(p, "ICMP");
            assert!(summary.contains(expected_label), "{summary}");
            let fast = decode_frame_summary(DLT_EN10MB, &frame);
            assert_eq!(fast.icmpv4_kind, Some(expected_enum));
            assert_eq!(fast.summary, summary);
        }
    }

    #[test]
    fn decode_frame_summary_and_packet_address_filter() {
        let tcp = [
            0x12, 0x34, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0,
        ];
        let frame = eth(ETH_IPV4, &ip4(6, &tcp, &[]));
        let summary = decode_frame_summary(DLT_EN10MB, &frame);
        assert_eq!(summary.protocol, "TCP");
        assert_eq!(summary.protocol_kind, ProtocolKind::Tcp);
        assert_eq!(summary.source_mac.as_deref(), Some("02:00:00:00:00:01"));
        assert_eq!(
            summary.destination_mac.as_deref(),
            Some("02:00:00:00:00:02")
        );
        assert_eq!(summary.source_ip.as_deref(), Some("192.0.2.10"));
        assert_eq!(summary.destination_ip.as_deref(), Some("198.51.100.20"));
        assert_eq!(summary.icmpv4_kind, None);

        let filter = PacketAddressFilter {
            src_mac: Some(PacketAddressFilter::normalize_mac("02-00-00-00-00-01").unwrap()),
            dst_ip: Some(PacketAddressFilter::normalize_ip("198.51.100.20").unwrap()),
            protocol: Some(PacketAddressFilter::normalize_protocol("tcp").unwrap()),
            ..Default::default()
        };
        assert!(filter.matches(&summary));

        let either_filter = PacketAddressFilter {
            mac: Some("02:00:00:00:00:02".into()),
            ip: Some("192.0.2.10".into()),
            ..Default::default()
        };
        assert!(either_filter.matches(&summary));

        let mismatch = PacketAddressFilter {
            protocol: Some(PacketAddressFilter::normalize_protocol("icmpv4").unwrap()),
            ..Default::default()
        };
        assert!(!mismatch.matches(&summary));
    }

    #[test]
    fn rfc1071_checksum_vectors_and_verify_frame_checksums() {
        // RFC 1071 Section 3 canonical example.
        let rfc_vec = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(
            fold_ones_complement(ones_complement_sum(0, &rfc_vec)),
            0x220d
        );

        // Standard IPv4 header example: expected checksum 0xb861.
        let ip_hdr: [u8; 20] = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(
            verify_standard_checksum(0, &ip_hdr, 10),
            ChecksumStatus::Valid
        );
        let mut bad_ip = ip_hdr;
        bad_ip[10] ^= 0xff;
        assert_eq!(
            verify_standard_checksum(0, &bad_ip, 10),
            ChecksumStatus::Invalid { expected: 0xb861 }
        );

        // UDP over IPv4 with checksum 0x0000 -> ZeroOptional; valid IPv4 header -> Valid.
        let udp_zero = [0x12, 0x34, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4];
        let frame = eth(ETH_IPV4, &ip4(17, &udp_zero, &[]));
        let checks = verify_frame_checksums(DLT_EN10MB, &frame);
        assert_eq!(checks.ipv4, Some(ChecksumStatus::Valid));
        assert_eq!(
            checks.transport,
            Some((ProtocolKind::Udp, ChecksumStatus::ZeroOptional))
        );
        assert!(!checks.has_invalid());

        // UDP over IPv6 with checksum 0x0000 -> Invalid (RFC 8200 mandatory).
        let mut ip6 = vec![0x60, 0, 0, 0, 0, 12, 17, 64];
        ip6.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ip6.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        ip6.extend(udp_zero);
        let checks6 = verify_frame_checksums(DLT_RAW, &ip6);
        assert!(matches!(
            checks6.transport,
            Some((ProtocolKind::Udp, ChecksumStatus::Invalid { .. }))
        ));
        assert!(checks6.has_invalid());
    }

    #[test]
    fn tcp_complete_header_options_payload_and_bitfields() {
        // TCP SYN+ACK with MSS=1460, SACK Permitted, Timestamps, NOP, Window Scale=7, plus 4-byte payload.
        let mut tcp = vec![
            0x01, 0xbb, // src 443
            0xc0, 0x01, // dst 49153
            0x00, 0x00, 0x03, 0xe8, // seq 1000
            0x00, 0x00, 0x07, 0xd0, // ack 2000
            0xa0, // data offset = 10 -> 40 bytes (20 bytes options)
            0x12, // SYN, ACK
            0xff, 0xff, // window 65535
            0x00, 0x00, // checksum placeholder
            0x00, 0x00, // urgent 0
            // Options (20 bytes):
            2, 4, 0x05, 0xb4, // MSS 1460 (4B)
            4, 2, // SACK Permitted (2B)
            8, 10, 0, 0, 0, 100, 0, 0, 0, 50, // Timestamps TSval=100, TSecr=50 (10B)
            1,  // NOP (1B)
            3, 3, 7, // Window Scale shift 7 (3B)
            // Payload (4 bytes):
            b't', b'e', b's', b't',
        ];
        let pseudo =
            ipv4_pseudo_header_sum([192, 0, 2, 10], [198, 51, 100, 20], 6, tcp.len() as u16);
        let csum = compute_checksum_with_zeroed_field(pseudo, &tcp, 16);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());

        let frame = eth(ETH_IPV4, &ip4(6, &tcp, &[]));
        let (proto, summary, fields) = decode(DLT_EN10MB, &frame);
        assert_eq!(proto, "TCP");
        assert!(summary.contains("[SYN, ACK]"));
        assert_eq!(get(&fields, "TCP source port").value, "443 (HTTPS)");
        assert_eq!(
            get(&fields, "TCP sequence number").value,
            "1000 (0x000003e8)"
        );
        assert_eq!(
            get(&fields, "TCP acknowledgment number").value,
            "2000 (0x000007d0)"
        );
        assert_eq!(get(&fields, "TCP header length").value, "40 B (10 × 4)");
        assert_eq!(get(&fields, "TCP flags").value, "SYN, ACK (0x012)");
        assert_eq!(get(&fields, "TCP window size").value, "65535");
        assert!(get(&fields, "TCP checksum").value.contains("(校验通过)"));
        assert_eq!(get(&fields, "TCP option: MSS").value, "1460 B");
        assert_eq!(
            get(&fields, "TCP option: SACK Permitted").value,
            "Permitted"
        );
        assert_eq!(
            get(&fields, "TCP option: Timestamps").value,
            "TSval=100, TSecr=50"
        );
        assert_eq!(
            get(&fields, "TCP option: Window Scale").value,
            "shift 7 (×128)"
        );
        assert_eq!(get(&fields, "TCP payload").value, "4 B");

        // Verify layer ownership and bitfields.
        let (kind, _, layers) = protocol_metadata(DLT_EN10MB, &frame, &fields);
        assert_eq!(kind, ProtocolKind::Tcp);
        let tcp_layer = layers
            .iter()
            .find(|l| l.protocol == ProtocolKind::Tcp)
            .unwrap();
        assert!(tcp_layer.bit_fields.iter().any(|b| b.name == "SYN"));
        assert!(tcp_layer.bit_fields.iter().any(|b| b.name == "ACK"));
        let total_owned: usize = layers.iter().map(|l| l.field_indices.len()).sum();
        assert_eq!(total_owned, fields.len());

        // Verify zero-allocation inspect_tcp_header.
        let info = inspect_tcp_header(DLT_EN10MB, &frame).unwrap();
        assert_eq!(info.src_port, 443);
        assert_eq!(info.dst_port, 49153);
        assert_eq!(info.seq, 1000);
        assert_eq!(info.ack, 2000);
        assert_eq!(info.header_len, 40);
        assert_eq!(info.flags, 0x12);
        assert_eq!(info.payload_len, 4);
        assert_eq!(info.mss, Some(1460));
        assert_eq!(info.window_scale, Some(7));
        assert!(info.sack_permitted);
        assert_eq!(info.ts_val, Some(100));
        assert_eq!(info.ts_ecr, Some(50));
    }

    #[test]
    fn ipv6_extension_headers_and_icmpv6_nd() {
        // IPv6 + Hop-by-Hop (8B) + Dest Options (8B) + ICMPv6 Neighbor Advertisement (24B) + Target LLA option (8B)
        let src: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut icmp6 = vec![
            136, 0, 0, 0, // NA, code 0, checksum placeholder
            0xe0, 0, 0, 0, // R, S, O flags
        ];
        icmp6.extend(src); // target address = fe80::1
        icmp6.extend([2, 1, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]); // Target LLA option
        let pseudo = ipv6_pseudo_header_sum(src, dst, 58, icmp6.len() as u32);
        let csum = compute_checksum_with_zeroed_field(pseudo, &icmp6, 2);
        icmp6[2..4].copy_from_slice(&csum.to_be_bytes());

        let hbh = [60u8, 0, 1, 4, 0, 0, 0, 0]; // next=60 (Dest Opts), len=8B
        let dst_opt = [58u8, 0, 1, 4, 0, 0, 0, 0]; // next=58 (ICMPv6), len=8B
        let payload_len = (hbh.len() + dst_opt.len() + icmp6.len()) as u16;

        let mut ip6 = vec![0x60, 0, 0, 0];
        ip6.extend(payload_len.to_be_bytes());
        ip6.push(0); // next = Hop-by-Hop
        ip6.push(255); // hop limit
        ip6.extend(src);
        ip6.extend(dst);
        ip6.extend(hbh);
        ip6.extend(dst_opt);
        ip6.extend(icmp6);

        let (proto, summary, fields) = decode(DLT_RAW, &ip6);
        assert_eq!(proto, "ICMPv6");
        assert!(summary.contains("邻居通告"));
        assert!(summary.contains("fe80::1"));
        assert!(names(&fields).contains(&"IPv6 Hop-by-Hop Options"));
        assert!(names(&fields).contains(&"IPv6 Destination Options"));
        assert_eq!(
            get(&fields, "ICMPv6 type").value,
            "136 (Neighbor Advertisement)"
        );
        assert!(get(&fields, "ICMPv6 checksum").value.contains("(校验通过)"));
        assert_eq!(get(&fields, "ICMPv6 ND flags").value, "R, S, O");
        assert_eq!(get(&fields, "ICMPv6 target address").value, "fe80::1");
        assert_eq!(
            get(&fields, "ICMPv6 Target Link-Layer Address").value,
            "aa:bb:cc:dd:ee:ff"
        );

        let checks = verify_frame_checksums(DLT_RAW, &ip6);
        assert_eq!(
            checks.transport,
            Some((ProtocolKind::Icmpv6, ChecksumStatus::Valid))
        );
        let (kind, _, layers) = protocol_metadata(DLT_RAW, &ip6, &fields);
        assert_eq!(kind, ProtocolKind::Icmpv6);
        let owned: usize = layers.iter().map(|l| l.field_indices.len()).sum();
        assert_eq!(owned, fields.len());
    }

    #[test]
    fn linux_sll_and_sll2_and_arp_probe_gratuitous() {
        // SLL (DLT 113) carrying IPv4 + ICMP Echo Request
        let mut sll = vec![
            0, 0, // packet_type = Unicast to us
            0, 1, // ARPHRD = Ethernet
            0, 6, // addr_len = 6
            0x02, 0x00, 0x00, 0x00, 0x00, 0xaa, 0, 0, // src MAC + pad
            0x08, 0x00, // EtherType IPv4
        ];
        sll.extend(ip4(1, &[8, 0, 0, 0, 0, 1, 0, 1], &[]));
        let (proto, _, fields) = decode(DLT_LINUX_SLL, &sll);
        assert_eq!(proto, "ICMP");
        assert_eq!(
            get(&fields, "Linux SLL packet type").value,
            "0 (Unicast to us)"
        );
        assert_eq!(
            get(&fields, "Linux SLL source address").value,
            "02:00:00:00:00:aa"
        );
        assert_eq!(
            icmpv4_kind(DLT_LINUX_SLL, &sll),
            Some(Icmpv4Kind::EchoRequest)
        );
        let (kind, _, layers) = protocol_metadata(DLT_LINUX_SLL, &sll, &fields);
        assert_eq!(kind, ProtocolKind::Icmpv4);
        assert_eq!(
            layers.iter().map(|l| l.field_indices.len()).sum::<usize>(),
            fields.len()
        );

        // SLL2 (DLT 276) carrying Gratuitous ARP (spa == tpa)
        let mut garp = vec![0, 1, 8, 0, 6, 4, 0, 1];
        garp.extend([
            0x02, 0, 0, 0, 0, 1, 10, 0, 0, 5, // SHA + SPA 10.0.0.5
            0, 0, 0, 0, 0, 0, 10, 0, 0, 5, // THA + TPA 10.0.0.5
        ]);
        let mut sll2 = vec![
            0x08, 0x06, // protocol ARP
            0, 0, // reserved
            0, 0, 0, 3, // ifindex 3
            0, 1, // ARPHRD Ethernet
            1, // Broadcast
            6, // addr_len
            0x02, 0, 0, 0, 0, 1, 0, 0, // src MAC
        ];
        sll2.extend(&garp);
        let (proto, summary, fields) = decode(DLT_LINUX_SLL2, &sll2);
        assert_eq!(proto, "ARP");
        assert!(summary.contains("[Gratuitous ARP]"));
        assert_eq!(
            get(&fields, "ARP operation").value,
            "1 (Request · Gratuitous ARP)"
        );
        assert_eq!(
            get(&fields, "Linux SLL2 interface index").value,
            "ifindex 3"
        );

        // ARP Probe (spa == 0.0.0.0)
        let mut probe = vec![0, 1, 8, 0, 6, 4, 0, 1];
        probe.extend([
            0x02, 0, 0, 0, 0, 1, 0, 0, 0, 0, // SPA 0.0.0.0
            0, 0, 0, 0, 0, 0, 10, 0, 0, 99, // TPA 10.0.0.99
        ]);
        let frame = eth(ETH_ARP, &probe);
        let (_, summary, fields) = decode(DLT_EN10MB, &frame);
        assert!(summary.contains("[ARP Probe]"));
        assert_eq!(
            get(&fields, "ARP operation").value,
            "1 (Request · ARP Probe)"
        );
    }

    #[test]
    fn ipv4_dscp_ecn_icmp_redirect_and_mtu_and_broadcast_mac() {
        // Broadcast Ethernet destination + IPv4 DSCP EF (46) + ECN CE (3) + ICMP Type 3 Code 4 (MTU 1400)
        let mut icmp = vec![3, 4, 0, 0, 0, 0, 0x05, 0x78]; // MTU = 1400
        let csum = compute_checksum_with_zeroed_field(0, &icmp, 2);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        let mut ip = ip4(1, &icmp, &[148, 4, 0, 0]); // Router Alert option
        ip[1] = (46 << 2) | 3; // EF + CE
        let ip_csum = compute_checksum_with_zeroed_field(0, &ip[..24], 10);
        ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        let mut frame = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00,
        ];
        frame.extend(ip);

        let (_, _, fields) = decode(DLT_EN10MB, &frame);
        assert_eq!(
            get(&fields, "Ethernet destination").value,
            "ff:ff:ff:ff:ff:ff (Broadcast)"
        );
        assert_eq!(
            get(&fields, "IPv4 DSCP and ECN").value,
            "DSCP 46 (EF) · ECN 3 (CE)"
        );
        assert_eq!(
            get(&fields, "IPv4 options").value,
            "Router Alert (Router shall examine packet)"
        );
        assert_eq!(
            get(&fields, "ICMP code").value,
            "4 (Fragmentation Needed (DF set))"
        );
        assert_eq!(get(&fields, "ICMP next-hop MTU").value, "1400 B");

        // ICMP Type 5 Redirect with gateway 192.0.2.1
        let mut redir = vec![5, 1, 0, 0, 192, 0, 2, 1];
        let rcsum = compute_checksum_with_zeroed_field(0, &redir, 2);
        redir[2..4].copy_from_slice(&rcsum.to_be_bytes());
        let (_, _, fields) = decode(DLT_RAW, &ip4(1, &redir, &[]));
        assert_eq!(get(&fields, "ICMP type").value, "5 (Redirect)");
        assert_eq!(get(&fields, "ICMP code").value, "1 (Redirect for Host)");
        assert_eq!(get(&fields, "ICMP gateway").value, "192.0.2.1");

        // All ICMPv4 Type 3 codes 0..=15 and Type 11 codes 0..=1 have human descriptions.
        for code in 0..=15u8 {
            assert!(
                icmpv4_code_labels(3, code).is_some(),
                "missing type 3 code {code}"
            );
        }
        for code in 0..=1u8 {
            assert!(
                icmpv4_code_labels(11, code).is_some(),
                "missing type 11 code {code}"
            );
        }
        for code in 0..=3u8 {
            assert!(
                icmpv4_code_labels(5, code).is_some(),
                "missing type 5 code {code}"
            );
        }
    }

    #[test]
    fn ipv6_router_advertisement_prefix_option_fields_are_bounded_and_flag_anomalies() {
        let prefix: Ipv6Addr = "2001:db8:abcd::".parse().unwrap();
        let build = |prefix_len, valid: u32, preferred: u32| {
            let mut ra = vec![134, 0, 0, 0];
            ra.extend([0; 12]);
            ra.extend([3, 4, prefix_len, 0xc0]);
            ra.extend(valid.to_be_bytes());
            ra.extend(preferred.to_be_bytes());
            ra.extend([0; 4]);
            ra.extend(prefix.octets());
            let mut ip6 = vec![0x60, 0, 0, 0];
            ip6.extend((ra.len() as u16).to_be_bytes());
            ip6.extend([58, 255]);
            ip6.extend([0; 32]);
            ip6.extend(ra);
            ip6
        };
        let pkt = build(64, u32::MAX, u32::MAX);
        let (_, _, fields) = decode(DLT_RAW, &pkt);
        let option_start = 40 + 16;
        for (name, value, pos, len) in [
            ("前缀长度", "64", 2, 1),
            ("标志位", "L=1 · A=1 (0xc0)", 3, 1),
            ("有效生存期", "无限期", 4, 4),
            ("首选生存期", "无限期", 8, 4),
            ("前缀", "2001:db8:abcd::", 16, 16),
        ] {
            let field = get(&fields, name);
            assert_eq!(
                (&*field.value, field.offset, field.len),
                (value, option_start + pos, len)
            );
        }
        let (_, _, malformed) = decode(DLT_RAW, &build(129, 40, u32::MAX));
        assert!(get(&malformed, "前缀长度").value.contains("超过 128 位"));
        assert_eq!(get(&malformed, "有效生存期").value, "40 s");
        assert!(get(&malformed, "首选生存期")
            .value
            .contains("超过有效生存期"));
        let (_, _, truncated) = decode(DLT_RAW, &pkt[..pkt.len() - 1]);
        assert!(!names(&truncated).contains(&"前缀"));
    }

    #[test]
    fn ipv6_routing_ah_fragment_loop_bound_and_icmpv6_variants() {
        let src: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

        // Routing (43, 8B) -> AH (51, payload_len=2 -> 16B, 8-byte aligned per RFC 4302 §2.2) -> Fragment (44, offset=8B non-initial -> TCP)
        let routing = [51u8, 0, 0, 0, 0, 0, 0, 0]; // next=51 (AH), len=8B
        let ah = [
            44u8, 2, 0, 0, // next=44 (Frag), len=(2+2)*4=16B
            0xde, 0xad, 0xbe, 0xef, // SPI
            0, 0, 0, 7, // seq 7
            0x11, 0x22, 0x33, 0x44, // 4-byte ICV padding to 8-byte alignment
        ];
        let frag = [6u8, 0, 0x00, 0x08, 0x11, 0x22, 0x33, 0x44]; // next=TCP, offset=1*8=8B, M=0
        let payload = [0u8; 8];
        let plen = (routing.len() + ah.len() + frag.len() + payload.len()) as u16;
        let mut ip6 = vec![0x60, 0, 0, 0];
        ip6.extend(plen.to_be_bytes());
        ip6.push(43); // Routing
        ip6.push(64);
        ip6.extend(src);
        ip6.extend(dst);
        ip6.extend(routing);
        ip6.extend(ah);
        ip6.extend(frag);
        ip6.extend(payload);

        let (proto, summary, fields) = decode(DLT_RAW, &ip6);
        assert_eq!(proto, "TCP");
        assert!(summary.contains("fragment"));
        assert!(get(&fields, "IPv6 Routing Header")
            .value
            .contains("segments left 0"));
        assert!(get(&fields, "IPv6 AH Header")
            .value
            .contains("SPI 0xdeadbeef"));
        assert!(get(&fields, "IPv6 Fragment Header")
            .value
            .contains("offset 8 B"));
        // Non-initial fragment must not emit bogus TCP ports.
        assert!(!names(&fields).contains(&"TCP source port"));

        // Crafted 10-header Hop-by-Hop chain must stop cleanly at MAX_IPV6_EXT_HEADERS (8).
        let mut crafted = vec![0x60, 0, 0, 0];
        crafted.extend((80u16).to_be_bytes());
        crafted.push(0);
        crafted.push(64);
        crafted.extend(src);
        crafted.extend(dst);
        for _ in 0..10 {
            crafted.extend([0u8, 0, 1, 4, 0, 0, 0, 0]);
        }
        let walk = walk_ipv6_extensions(&crafted).unwrap();
        assert_eq!(walk.step_count, MAX_IPV6_EXT_HEADERS);

        // ICMPv6 Router Advertisement with Prefix Information & MTU options + Packet Too Big.
        let mut ra = vec![
            134, 0, 0, 0, // RA
            64, 0xc0, 0x07, 0x08, // cur_hop=64, M|O, lifetime=1800s
            0, 0, 0, 0, // reachable
            0, 0, 0, 0, // retrans
        ];
        // Prefix option (type 3, len 4*8=32B): 2001:db8::/64
        let mut pfx = vec![3, 4, 64, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        pfx.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        ra.extend(pfx);
        // MTU option (type 5, len 1*8=8B): 1500
        ra.extend([5, 1, 0, 0, 0, 0, 0x05, 0xdc]);
        let ra_pseudo = ipv6_pseudo_header_sum(src, dst, 58, ra.len() as u32);
        let ra_csum = compute_checksum_with_zeroed_field(ra_pseudo, &ra, 2);
        ra[2..4].copy_from_slice(&ra_csum.to_be_bytes());

        let mut ra_pkt = vec![0x60, 0, 0, 0];
        ra_pkt.extend((ra.len() as u16).to_be_bytes());
        ra_pkt.push(58);
        ra_pkt.push(255);
        ra_pkt.extend(src);
        ra_pkt.extend(dst);
        ra_pkt.extend(ra);
        let (p, _, f) = decode(DLT_RAW, &ra_pkt);
        assert_eq!(p, "ICMPv6");
        assert!(get(&f, "ICMPv6 checksum").value.contains("(校验通过)"));
        assert!(get(&f, "ICMPv6 RA flags").value.contains("M (Managed)"));
        assert_eq!(get(&f, "ICMPv6 router lifetime").value, "1800 s");
        assert_eq!(get(&f, "ICMPv6 Prefix Information").value, "2001:db8::/64");
        assert_eq!(get(&f, "ICMPv6 MTU Option").value, "1500 B");

        // Packet Too Big (type 2, MTU 1280)
        let mut ptb = vec![2, 0, 0, 0, 0, 0, 0x05, 0x00];
        let ptb_pseudo = ipv6_pseudo_header_sum(src, dst, 58, ptb.len() as u32);
        let ptb_csum = compute_checksum_with_zeroed_field(ptb_pseudo, &ptb, 2);
        ptb[2..4].copy_from_slice(&ptb_csum.to_be_bytes());
        let mut ptb_pkt = vec![0x60, 0, 0, 0];
        ptb_pkt.extend((ptb.len() as u16).to_be_bytes());
        ptb_pkt.push(58);
        ptb_pkt.push(64);
        ptb_pkt.extend(src);
        ptb_pkt.extend(dst);
        ptb_pkt.extend(ptb);
        let (_, _, f) = decode(DLT_RAW, &ptb_pkt);
        assert_eq!(get(&f, "ICMPv6 type").value, "2 (Packet Too Big)");
        assert_eq!(get(&f, "ICMPv6 MTU").value, "1280 B");
        assert!(get(&f, "ICMPv6 checksum").value.contains("(校验通过)"));
    }

    #[test]
    fn tcp_sack_bad_checksum_pktap_v2_and_ethernet_multicast_lldp() {
        // TCP with SACK blocks option + intentionally bad checksum
        let tcp = vec![
            0, 22, // SSH
            0xc0, 0x02, // dst
            0, 0, 0, 10, // seq
            0, 0, 0, 20,   // ack
            0x80, // data offset = 8 -> 32 B (12 B options)
            0x10, // ACK
            0x01, 0x00, // win 256
            0xde, 0xad, // bad checksum
            0, 0, // urg
            // SACK option (kind 5, len 10): 100..200, then NOP, EOL
            5, 10, 0, 0, 0, 100, 0, 0, 0, 200, 1, 0,
        ];
        let frame = eth(ETH_IPV4, &ip4(6, &tcp, &[]));
        let (_, _, f) = decode(DLT_EN10MB, &frame);
        assert_eq!(get(&f, "TCP source port").value, "22 (SSH)");
        assert_eq!(get(&f, "TCP option: SACK").value, "100..200");
        assert!(get(&f, "TCP checksum").value.contains("校验异常 · 期望 0x"));
        let checks = verify_frame_checksums(DLT_EN10MB, &frame);
        assert!(checks.has_invalid());
        assert!(matches!(
            checks.transport,
            Some((ProtocolKind::Tcp, ChecksumStatus::Invalid { .. }))
        ));

        // Ethernet Multicast + LLDP (0x88cc)
        let lldp = vec![
            0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e, // LLDP multicast dst
            0x02, 0, 0, 0, 0, 1, // src
            0x88, 0xcc, // LLDP
            0, 0,
        ];
        let (p, s, f) = decode(DLT_EN10MB, &lldp);
        assert_eq!(p, "Ethernet");
        assert_eq!(s, "0x88cc (LLDP)");
        assert_eq!(
            get(&f, "Ethernet destination").value,
            "01:80:c2:00:00:0e (Multicast)"
        );
        assert_eq!(get(&f, "EtherType").value, "0x88cc (LLDP)");

        // PKTAP v2 with interface, PID, process, effective PID/process
        let mut v2 = vec![0u8; 56];
        v2[0] = 56; // header len
        v2[3] = 50; // ifname offset
        v2[4] = 40; // proc name offset
        v2[5] = 45; // effective proc offset
        v2[6..8].copy_from_slice(&101u16.to_le_bytes()); // inner DLT_RAW
        v2[28..32].copy_from_slice(&777i32.to_le_bytes());
        v2[32..36].copy_from_slice(&888i32.to_le_bytes());
        v2[36..40].copy_from_slice(&0x0008_0000u32.to_le_bytes());
        v2[40..45].copy_from_slice(b"curl\0");
        v2[45..49].copy_from_slice(b"ssh\0");
        v2[50..54].copy_from_slice(b"en0\0");
        v2.extend(ip4(1, &[8, 0, 0, 0, 0, 1, 0, 1], &[]));
        let (p, _, f) = decode(pktap::DLT_PKTAP, &v2);
        assert_eq!(p, "ICMP");
        assert!(get(&f, "PKTAP version").value.starts_with("v2"));
        assert_eq!(get(&f, "PKTAP interface").value, "en0");
        assert_eq!(get(&f, "PKTAP PID").value, "777");
        assert_eq!(get(&f, "PKTAP process").value, "curl");
        assert_eq!(get(&f, "PKTAP effective PID").value, "888");
        assert_eq!(get(&f, "PKTAP effective process").value, "ssh");
    }

    #[test]
    fn tcp_inspector_rejects_header_exceeding_ip_segment_and_handles_truncated_options() {
        // Case 1: IPv4 declares 20B TCP segment, but TCP data_offset = 10 (40B > 20B) -> invalid.
        let bad_tcp = vec![
            0x12, 0x34, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0xa0, // data_offset=10 -> 40B
            0x02, 0xff, 0xff, 0, 0, 0, 0,
        ];
        let bad_v4 = eth(ETH_IPV4, &ip4(6, &bad_tcp, &[]));
        assert!(inspect_tcp_header(DLT_EN10MB, &bad_v4).is_none());
        let (_, _, bad_fields) = decode(DLT_EN10MB, &bad_v4);
        assert!(get(&bad_fields, "TCP header length")
            .value
            .contains("无效 > IP 载荷 20 B"));
        assert!(!bad_fields.iter().any(|f| f.name == "TCP payload"));

        // Case 2: IPv6 declares 20B TCP segment, but TCP data_offset = 8 (32B > 20B) -> invalid.
        let mut bad_v6 = vec![0x60, 0, 0, 0, 0, 20, 6, 64];
        bad_v6.extend([0u8; 32]);
        let mut bad_tcp_v6 = bad_tcp.clone();
        bad_tcp_v6[12] = 0x80; // 32B
        bad_v6.extend(&bad_tcp_v6);
        assert!(inspect_tcp_header(DLT_RAW, &bad_v6).is_none());

        // Case 3: Capture-truncated TCP options: IP declares 44B (40B header + 4B payload),
        // snaplen truncated capture after 24B of TCP (base 20B + 4B MSS=1460 option).
        let mut full_tcp = vec![
            0x01, 0xbb, 0xc0, 0x01, 0, 0, 0, 10, 0, 0, 0, 20, 0xa0, // 40B header
            0x12, 0x10, 0x00, 0, 0, 0, 0, // base header
            2, 4, 0x05, 0xb4, // MSS = 1460
        ];
        full_tcp.extend([1u8; 16]); // remaining 16B options
        full_tcp.extend(b"data"); // 4B payload -> declared TCP len = 44B
        let full_v4 = eth(ETH_IPV4, &ip4(6, &full_tcp, &[]));
        // Truncate capture after Ethernet(14) + IPv4(20) + TCP base(20) + MSS(4) = 58 bytes.
        let trunc_v4 = &full_v4[..58];
        let info = inspect_tcp_header(DLT_EN10MB, trunc_v4)
            .expect("capture-truncated options with valid declared length must still parse");
        assert_eq!(info.header_len, 40);
        assert_eq!(info.payload_len, 4);
        assert_eq!(info.mss, Some(1460));
        let (_, _, trunc_fields) = decode(DLT_EN10MB, trunc_v4);
        assert!(get(&trunc_fields, "TCP header length")
            .value
            .contains("选项未完整捕获"));
        assert!(!trunc_fields.iter().any(|f| f.name == "TCP payload"));
    }

    #[test]
    fn ipv6_walker_rejects_misaligned_ah_headers_and_accepts_8byte_aligned_ah() {
        let tcp = [
            0x12, 0x34, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xfa, 0xf0, 0, 0, 0, 0,
        ];
        let build_ipv6_ah = |words: u8| -> Vec<u8> {
            let ah_len = (usize::from(words) + 2) * 4;
            let mut ah = vec![0u8; ah_len];
            ah[0] = 6; // next = TCP
            ah[1] = words;
            let mut ip6 = vec![0x60, 0, 0, 0];
            ip6.extend(((ah.len() + tcp.len()) as u16).to_be_bytes());
            ip6.push(51); // AH
            ip6.push(64);
            ip6.extend([0u8; 32]);
            ip6.extend(ah);
            ip6.extend(tcp);
            ip6
        };

        // 12-byte AH (words=1) and 20-byte AH (words=3) violate RFC 4302 §2.2 8-byte alignment.
        for bad_words in [0u8, 1, 3] {
            let pkt = build_ipv6_ah(bad_words);
            let walk = walk_ipv6_extensions(&pkt).unwrap();
            assert!(
                walk.truncated,
                "AH words={bad_words} must be rejected as misaligned/invalid"
            );
            assert_eq!(walk.step_count, 0);
            assert!(inspect_tcp_header(DLT_RAW, &pkt).is_none());
            let (proto, summary, fields) = decode(DLT_RAW, &pkt);
            assert_eq!(proto, "IPv6");
            assert!(summary.contains("truncated extension header"));
            assert!(!names(&fields).contains(&"TCP source port"));
        }

        // 16-byte AH (words=2) and 24-byte AH (words=4) are 8-byte aligned and valid.
        for good_words in [2u8, 4] {
            let pkt = build_ipv6_ah(good_words);
            let walk = walk_ipv6_extensions(&pkt).unwrap();
            assert!(!walk.truncated);
            assert_eq!(walk.step_count, 1);
            assert_eq!(walk.next_header, 6);
            let info = inspect_tcp_header(DLT_RAW, &pkt).expect("valid aligned AH reaches TCP");
            assert_eq!(info.src_port, 0x1234);
            assert_eq!(info.dst_port, 80);
        }
    }

    #[test]
    fn loopback_null_accepts_family_28_and_opposite_endian_while_loop_requires_big_endian() {
        let v4_pkt = ip4(
            6,
            &[
                0x12, 0x34, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xfa, 0xf0, 0, 0, 0, 0,
            ],
            &[],
        );
        let mut v6_pkt = vec![0x60, 0, 0, 0, 0, 20, 6, 64];
        v6_pkt.extend([0u8; 15]);
        v6_pkt.push(1);
        v6_pkt.extend([0u8; 15]);
        v6_pkt.push(1);
        v6_pkt.extend([
            0x12, 0x34, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xfa, 0xf0, 0, 0, 0, 0,
        ]);

        // DLT_NULL accepts both little-endian and big-endian family values for IPv4 (2)
        // and IPv6 (24, 28, 30).
        for raw_hdr in [2u32.to_le_bytes(), 2u32.to_be_bytes()] {
            let mut frame = raw_hdr.to_vec();
            frame.extend(&v4_pkt);
            let (proto, _, fields) = decode(DLT_NULL, &frame);
            assert_eq!(proto, "TCP");
            assert_eq!(
                get(&fields, "Loopback address family").value,
                "AF_INET (IPv4)"
            );
            let sum = decode_frame_summary(DLT_NULL, &frame);
            assert_eq!(sum.protocol_kind, ProtocolKind::Tcp);
            let (kind, _, _) = protocol_metadata(DLT_NULL, &frame, &fields);
            assert_eq!(kind, ProtocolKind::Tcp);
            assert!(inspect_tcp_header(DLT_NULL, &frame).is_some());
        }

        for family in [24u32, 28, 30] {
            for raw_hdr in [family.to_le_bytes(), family.to_be_bytes()] {
                let mut frame = raw_hdr.to_vec();
                frame.extend(&v6_pkt);
                let (proto, _, fields) = decode(DLT_NULL, &frame);
                assert_eq!(
                    proto, "TCP",
                    "DLT_NULL failed for family={family} {raw_hdr:?}"
                );
                assert_eq!(
                    get(&fields, "Loopback address family").value,
                    "AF_INET6 (IPv6)"
                );
                let sum = decode_frame_summary(DLT_NULL, &frame);
                assert_eq!(sum.protocol_kind, ProtocolKind::Tcp);
                let (kind, _, _) = protocol_metadata(DLT_NULL, &frame, &fields);
                assert_eq!(kind, ProtocolKind::Tcp);
                assert_eq!(
                    inspect_tcp_header(DLT_NULL, &frame).map(|t| t.dst_port),
                    Some(443)
                );
            }
        }

        // DLT_LOOP strictly requires network (big-endian) byte order.
        let mut loop_be_v4 = 2u32.to_be_bytes().to_vec();
        loop_be_v4.extend(&v4_pkt);
        assert_eq!(decode(DLT_LOOP, &loop_be_v4).0, "TCP");
        assert!(inspect_tcp_header(DLT_LOOP, &loop_be_v4).is_some());

        let mut loop_le_v4 = 2u32.to_le_bytes().to_vec();
        loop_le_v4.extend(&v4_pkt);
        assert_eq!(decode(DLT_LOOP, &loop_le_v4).0, "Malformed/partial");
        assert!(inspect_tcp_header(DLT_LOOP, &loop_le_v4).is_none());

        for family in [24u32, 28, 30] {
            let mut loop_be_v6 = family.to_be_bytes().to_vec();
            loop_be_v6.extend(&v6_pkt);
            assert_eq!(decode(DLT_LOOP, &loop_be_v6).0, "TCP");
            assert!(inspect_tcp_header(DLT_LOOP, &loop_be_v6).is_some());

            let mut loop_le_v6 = family.to_le_bytes().to_vec();
            loop_le_v6.extend(&v6_pkt);
            assert_eq!(decode(DLT_LOOP, &loop_le_v6).0, "Malformed/partial");
            assert!(inspect_tcp_header(DLT_LOOP, &loop_le_v6).is_none());
        }
    }

    #[test]
    fn zero_alloc_formatters_match_expected_wire_output() {
        assert_eq!(format_tcp_flags_names(0), "none");
        assert_eq!(format_tcp_flags_names(0x02), "SYN");
        assert_eq!(format_tcp_flags_names(0x12), "SYN, ACK");
        assert_eq!(format_tcp_flags_names(0x18), "PSH, ACK");
        assert_eq!(
            format_tcp_flags_names(0xff),
            "SYN, FIN, RST, PSH, ACK, URG, ECE, CWR"
        );

        let mut buf = String::new();
        assert!(!write_tcp_flags_names(&mut buf, 0));
        assert!(buf.is_empty());
        assert!(write_tcp_flags_names(&mut buf, 0x11));
        assert_eq!(buf, "FIN, ACK");

        assert_eq!(
            format_mac(&[0x00, 0x0a, 0x1b, 0x2c, 0xde, 0xff]),
            "00:0a:1b:2c:de:ff"
        );
        assert_eq!(
            format_mac_annotated(&[0xff; 6]),
            "ff:ff:ff:ff:ff:ff (Broadcast)"
        );
        assert_eq!(
            format_mac_annotated(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]),
            "01:00:5e:00:00:01 (Multicast)"
        );
        assert_eq!(byte_values(&[], ":"), "");
        assert_eq!(byte_values(&[0x01, 0xab, 0xff], " "), "01 ab ff");
        assert_eq!(format_ipv4_flags(0), "offset 0");
        assert_eq!(format_ipv4_flags(0x4000), "DF · offset 0");
        assert_eq!(format_ipv4_flags(0xe001), "Reserved, DF, MF · offset 8");
    }

    #[test]
    fn locate_transport_payload_handles_all_linktypes_vlans_extensions_fragments_and_bounds() {
        let tcp_payload = b"GET / HTTP/1.1\r\n\r\n";
        let mut tcp = vec![
            0xc0, 0x01, // src 49153
            0x00, 0x50, // dst 80
            0, 0, 0, 1, // seq
            0, 0, 0, 2,    // ack
            0x60, // hdr_len = 24 (4B options)
            0x18, // PSH, ACK
            0x12, 0x34, // window 0x1234
            0, 0, // checksum
            0, 0, // urgent
            1, 1, 1, 1, // 4B NOP options
        ];
        tcp.extend_from_slice(tcp_payload);
        let ipv4_tcp = ip4(6, &tcp, &[1, 1, 1, 1]); // 24B IPv4 header

        // 1. Ethernet + stacked QinQ/VLAN + trailing Ethernet padding
        let mut vlan_frame = eth(0x88a8, &[0x00, 10, 0x81, 0x00, 0x60, 42, 0x08, 0x00]);
        vlan_frame.extend_from_slice(&ipv4_tcp);
        vlan_frame.extend_from_slice(&[0x00; 12]); // trailing Ethernet padding must be excluded
        let r = locate_transport_payload(DLT_EN10MB, &vlan_frame).expect("vlan tcp");
        assert!(r.is_tcp);
        assert_eq!((r.src_port, r.dst_port), (49153, 80));
        assert_eq!(r.tcp_flags, Some(0x18));
        assert_eq!(r.tcp_window, Some(0x1234));
        assert_eq!(r.payload, tcp_payload);
        assert_eq!(r.payload_offset, 14 + 8 + 24 + 24);
        assert_eq!(
            &vlan_frame[r.payload_offset..r.payload_offset + r.payload.len()],
            r.payload
        );

        // 2. Linux SLL & SLL2
        let mut sll = vec![0; 16];
        sll[14..16].copy_from_slice(&ETH_IPV4.to_be_bytes());
        sll.extend_from_slice(&ipv4_tcp);
        let r_sll = locate_transport_payload(DLT_LINUX_SLL, &sll).expect("sll tcp");
        assert_eq!(r_sll.payload, tcp_payload);
        assert_eq!(
            &sll[r_sll.payload_offset..r_sll.payload_offset + r_sll.payload.len()],
            r_sll.payload
        );

        let mut sll2 = vec![0; 20];
        sll2[0..2].copy_from_slice(&ETH_IPV4.to_be_bytes());
        sll2.extend_from_slice(&ipv4_tcp);
        let r_sll2 = locate_transport_payload(DLT_LINUX_SLL2, &sll2).expect("sll2 tcp");
        assert_eq!(r_sll2.payload, tcp_payload);
        assert_eq!(
            &sll2[r_sll2.payload_offset..r_sll2.payload_offset + r_sll2.payload.len()],
            r_sll2.payload
        );

        // 3. PKTAP v1 wrapping Ethernet
        let mut pktap = vec![0u8; 112];
        pktap[..4].copy_from_slice(&112u32.to_le_bytes());
        pktap[4..8].copy_from_slice(&1u32.to_le_bytes());
        pktap[8..12].copy_from_slice(&DLT_EN10MB.to_le_bytes());
        pktap.extend_from_slice(&vlan_frame);
        let r_pktap = locate_transport_payload(pktap::DLT_PKTAP, &pktap).expect("pktap tcp");
        assert_eq!(r_pktap.payload, tcp_payload);
        assert_eq!(r_pktap.payload_offset, 112 + 14 + 8 + 24 + 24);
        assert_eq!(
            &pktap[r_pktap.payload_offset..r_pktap.payload_offset + r_pktap.payload.len()],
            r_pktap.payload
        );

        // 4. DLT_NULL (LE/BE) & DLT_LOOP (BE only) & DLT_RAW
        let mut null_le = 2u32.to_le_bytes().to_vec();
        null_le.extend_from_slice(&ipv4_tcp);
        let r_null = locate_transport_payload(DLT_NULL, &null_le).expect("null tcp");
        assert_eq!(r_null.payload, tcp_payload);
        assert_eq!(r_null.payload_offset, 4 + 24 + 24);
        assert!(locate_transport_payload(DLT_LOOP, &null_le).is_none());

        let mut loop_be = 2u32.to_be_bytes().to_vec();
        loop_be.extend_from_slice(&ipv4_tcp);
        let r_loop = locate_transport_payload(DLT_LOOP, &loop_be).expect("loop tcp");
        assert_eq!(r_loop.payload, tcp_payload);
        assert_eq!(r_loop.payload_offset, 4 + 24 + 24);

        let r_raw = locate_transport_payload(DLT_RAW, &ipv4_tcp).expect("raw tcp");
        assert_eq!(r_raw.payload, tcp_payload);
        assert_eq!(r_raw.payload_offset, 24 + 24);

        // 5. IPv6 with Hop-by-Hop + Dest Options -> UDP with trailing IP padding
        let udp_payload = b"\xde\xad\xbe\xef";
        let mut udp = vec![0x12, 0x34, 0x00, 0x35, 0x00, 12, 0x00, 0x00];
        udp.extend_from_slice(udp_payload);
        udp.extend_from_slice(&[0xcc; 4]); // trailing bytes past udp_len=12
        let hbh = [60u8, 0, 1, 4, 0, 0, 0, 0];
        let dst_opt = [17u8, 0, 1, 4, 0, 0, 0, 0];
        let mut ip6 = vec![0x60, 0, 0, 0];
        ip6.extend(((hbh.len() + dst_opt.len() + udp.len()) as u16).to_be_bytes());
        ip6.push(0);
        ip6.push(64);
        ip6.extend([0u8; 32]);
        ip6.extend(hbh);
        ip6.extend(dst_opt);
        ip6.extend(&udp);
        let r_v6 = locate_transport_payload(DLT_RAW, &ip6).expect("ipv6 ext udp");
        assert!(!r_v6.is_tcp);
        assert_eq!((r_v6.src_port, r_v6.dst_port), (0x1234, 53));
        assert_eq!(r_v6.tcp_flags, None);
        assert_eq!(r_v6.tcp_window, None);
        assert_eq!(r_v6.payload, udp_payload);
        assert_eq!(r_v6.payload_offset, 40 + 8 + 8 + 8);
        assert_eq!(
            &ip6[r_v6.payload_offset..r_v6.payload_offset + r_v6.payload.len()],
            r_v6.payload
        );

        // 6. Capture-truncated UDP payload still exposes captured prefix
        let r_trunc =
            locate_transport_payload(DLT_RAW, &ip6[..40 + 8 + 8 + 8 + 2]).expect("trunc udp");
        assert_eq!(r_trunc.payload, &udp_payload[..2]);
        assert_eq!(r_trunc.payload_offset, 40 + 8 + 8 + 8);

        // 7. Non-initial IPv4 & IPv6 fragments are skipped
        let mut frag_v4 = ipv4_tcp.clone();
        frag_v4[6..8].copy_from_slice(&1u16.to_be_bytes()); // offset = 8B
        assert!(locate_transport_payload(DLT_RAW, &frag_v4).is_none());

        let mut frag_v6 = vec![0x60, 0, 0, 0, 0, 28, 44, 64];
        frag_v6.extend([0u8; 32]);
        frag_v6.extend([6u8, 0, 0x00, 0x08, 0, 0, 0, 1]); // non-initial fragment
        frag_v6.extend([0u8; 20]);
        assert!(locate_transport_payload(DLT_RAW, &frag_v6).is_none());

        // 8. Invalid TCP/UDP header bounds and non-TCP/UDP protocols return None
        let mut bad_tcp_hdr = tcp[..20].to_vec();
        bad_tcp_hdr[12] = 0xa0; // 40B > 20B declared
        assert!(locate_transport_payload(DLT_RAW, &ip4(6, &bad_tcp_hdr, &[])).is_none());

        // Capture-truncated TCP header options
        assert!(locate_transport_payload(DLT_RAW, &ipv4_tcp[..24 + 22]).is_none());

        // Invalid UDP length (< 8 or > IP payload)
        assert!(
            locate_transport_payload(DLT_RAW, &ip4(17, &[0, 1, 0, 53, 0, 4, 0, 0], &[])).is_none()
        );
        assert!(
            locate_transport_payload(DLT_RAW, &ip4(17, &[0, 1, 0, 53, 0, 99, 0, 0], &[])).is_none()
        );

        // ICMP & ARP return None
        assert!(
            locate_transport_payload(DLT_RAW, &ip4(1, &[8, 0, 0, 0, 0, 1, 0, 1], &[])).is_none()
        );
        assert!(locate_transport_payload(DLT_EN10MB, &eth(ETH_ARP, &[0u8; 28])).is_none());
    }

    #[test]
    fn decode_summary_only_matches_full_decode_across_protocols_and_endpoints() {
        // TCP SYN+ACK over Ethernet + VLAN + IPv4
        let tcp = [
            0x01, 0xbb, 0xc0, 0x01, 0, 0, 0, 10, 0, 0, 0, 20, 0x50, 0x12, 0xff, 0xff, 0, 0, 0, 0,
        ];
        let mut vlan_tcp = eth(0x8100, &[0x00, 42, 0x08, 0x00]);
        vlan_tcp.extend(ip4(6, &tcp, &[]));

        // UDP over IPv6
        let mut ip6_udp = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        ip6_udp.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ip6_udp.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        ip6_udp.extend([0x12, 0x34, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00]);
        let eth_v6_udp = eth(ETH_IPV6, &ip6_udp);

        // ICMPv4 Echo Request
        let eth_icmp = eth(ETH_IPV4, &ip4(1, &[8, 0, 0, 0, 0x12, 0x34, 0, 1], &[]));

        // ICMPv6 Neighbor Solicitation (includes target in summary)
        let mut icmp6_ns = vec![135, 0, 0, 0, 0, 0, 0, 0];
        icmp6_ns.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        let mut ip6_ns = vec![0x60, 0, 0, 0, 0, icmp6_ns.len() as u8, 58, 255];
        ip6_ns.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ip6_ns.extend([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ip6_ns.extend(icmp6_ns);

        // ARP Request
        let mut arp_body = vec![0, 1, 8, 0, 6, 4, 0, 1];
        arp_body.extend([
            2, 0, 0, 0, 0, 1, 192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 198, 51, 100, 20,
        ]);
        let eth_arp = eth(ETH_ARP, &arp_body);

        // PKTAP v1 wrapping eth_icmp
        let mut pktap_frame = vec![0u8; 112];
        pktap_frame[..4].copy_from_slice(&112u32.to_le_bytes());
        pktap_frame[4..8].copy_from_slice(&1u32.to_le_bytes());
        pktap_frame[8..12].copy_from_slice(&DLT_EN10MB.to_le_bytes());
        pktap_frame.extend(&eth_icmp);

        let cases: Vec<(u32, Vec<u8>)> = vec![
            (DLT_EN10MB, vlan_tcp.clone()),
            (DLT_EN10MB, eth_v6_udp.clone()),
            (DLT_EN10MB, eth_icmp.clone()),
            (DLT_RAW, ip6_ns),
            (DLT_EN10MB, eth_arp),
            (pktap::DLT_PKTAP, pktap_frame),
            (DLT_EN10MB, vec![0x01, 0x02, 0x03]), // malformed
        ];

        for (dlt, frame) in &cases {
            let (full_proto, full_summary, _) = decode(*dlt, frame);
            let fast = decode_summary_only(*dlt, frame);
            assert_eq!(fast.protocol, full_proto);
            assert_eq!(fast.protocol_kind, protocol_kind(&full_proto));
            assert_eq!(fast.summary, full_summary);
        }

        let tcp_fast = decode_summary_only(DLT_EN10MB, &vlan_tcp);
        assert_eq!(tcp_fast.source_mac.as_deref(), Some("02:00:00:00:00:01"));
        assert_eq!(
            tcp_fast.destination_mac.as_deref(),
            Some("02:00:00:00:00:02")
        );
        assert_eq!(tcp_fast.source_ip.as_deref(), Some("192.0.2.10"));
        assert_eq!(tcp_fast.destination_ip.as_deref(), Some("198.51.100.20"));
        assert_eq!(tcp_fast.source_port, Some(443));
        assert_eq!(tcp_fast.destination_port, Some(49153));
        assert_eq!(tcp_fast.tcp_flags, Some(0x12));
        assert_eq!(tcp_fast.icmpv4_kind, None);

        let udp_fast = decode_summary_only(DLT_EN10MB, &eth_v6_udp);
        assert_eq!(udp_fast.source_ip.as_deref(), Some("2001:db8::1"));
        assert_eq!(udp_fast.destination_ip.as_deref(), Some("2001:db8::2"));
        assert_eq!(udp_fast.source_port, Some(0x1234));
        assert_eq!(udp_fast.destination_port, Some(53));
        assert_eq!(udp_fast.tcp_flags, None);

        let icmp_fast = decode_summary_only(DLT_EN10MB, &eth_icmp);
        assert_eq!(icmp_fast.icmpv4_kind, Some(Icmpv4Kind::EchoRequest));
        assert_eq!(icmp_fast.source_port, None);
    }

    #[test]
    fn icmp_echo_requires_zero_code_and_vlan_unknown_ethertype_aligns_with_decode() {
        // ICMPv4/ICMPv6 Echo Request/Reply accept code == 0 and reject nonzero code.
        assert_eq!(
            icmp_echo(1, &[8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01]),
            Some((true, 0x1234, 1))
        );
        assert_eq!(
            icmp_echo(1, &[0, 0, 0, 0, 0x12, 0x34, 0x00, 0x01]),
            Some((false, 0x1234, 1))
        );
        assert_eq!(
            icmp_echo(58, &[128, 0, 0, 0, 0xab, 0xcd, 0x00, 0x02]),
            Some((true, 0xabcd, 2))
        );
        assert_eq!(
            icmp_echo(58, &[129, 0, 0, 0, 0xab, 0xcd, 0x00, 0x02]),
            Some((false, 0xabcd, 2))
        );
        for (proto, kind) in [(1, 8), (1, 0), (58, 128), (58, 129)] {
            assert_eq!(icmp_echo(proto, &[kind, 1, 0, 0, 0x12, 0x34, 0, 1]), None);
            assert_eq!(icmp_echo(proto, &[kind, 7, 0, 0, 0x12, 0x34, 0, 1]), None);
        }

        // VLAN-tagged frames with unknown EtherTypes classify identically in decode and walk_link.
        let vlan_lldp = eth(0x8100, &[0x00, 10, 0x88, 0xcc, 0x02, 0x07, 0x04, 0x00]);
        let (proto, _, fields) = decode(DLT_EN10MB, &vlan_lldp);
        let (kind, _, layers) = protocol_metadata(DLT_EN10MB, &vlan_lldp, &fields);
        assert_eq!(protocol_kind(&proto), ProtocolKind::Ethernet);
        assert_eq!(kind, ProtocolKind::Ethernet);
        assert!(layers.iter().any(|l| l.protocol == ProtocolKind::Vlan));

        let mut sll_vlan_unknown = vec![0u8; 16];
        sll_vlan_unknown[14..16].copy_from_slice(&0x8100u16.to_be_bytes());
        sll_vlan_unknown.extend_from_slice(&[0x00, 20, 0x88, 0xe5, 0xde, 0xad]);
        let (sll_proto, _, sll_fields) = decode(DLT_LINUX_SLL, &sll_vlan_unknown);
        let (sll_kind, _, sll_layers) =
            protocol_metadata(DLT_LINUX_SLL, &sll_vlan_unknown, &sll_fields);
        assert_eq!(protocol_kind(&sll_proto), ProtocolKind::LinkType);
        assert_eq!(sll_kind, ProtocolKind::LinkType);
        assert!(sll_layers.iter().any(|l| l.protocol == ProtocolKind::Vlan));
    }

    #[test]
    fn dlt_raw_unknown_ip_version_classifies_as_malformed() {
        for frame in [&[][..], &[0x00; 20][..], &[0x35; 20][..], &[0x55; 20][..], &[0xf0; 20][..]] {
            let (proto, _, fields) = decode(DLT_RAW, frame);
            let (kind, _, _) = protocol_metadata(DLT_RAW, frame, &fields);
            assert_eq!(protocol_kind(&proto), ProtocolKind::Malformed);
            assert_eq!(kind, ProtocolKind::Malformed);
        }
    }
}
