//! Lightweight zero-`Capture` frame header & endpoint extractor matching
//! `protocol_analyzer_core::decode_frame_summary` and `Capture` field semantics.

use protocol_analyzer_core::{
    decode_frame_summary, inspect_transport,
    pktap::{self, ProcessAttribution, ProcessIdentity},
    FrameHeaderSummary, Icmpv4Kind, VlanStack,
};
use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};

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
const MAX_VLAN_TAGS: usize = 8;
const MAX_IPV6_EXT_HEADERS: usize = 8;

/// Stack-allocated canonical wire address (zero heap allocation per endpoint).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EndpointAddr {
    V4([u8; 4]),
    Mac([u8; 6]),
    V6([u8; 16]),
}

impl EndpointAddr {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            4 => Some(Self::V4(bytes.try_into().ok()?)),
            6 => Some(Self::Mac(bytes.try_into().ok()?)),
            16 => Some(Self::V6(bytes.try_into().ok()?)),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::V4(b) => b,
            Self::Mac(b) => b,
            Self::V6(b) => b,
        }
    }

    pub fn format_display(&self) -> String {
        match self {
            Self::V4(b) => Ipv4Addr::from(*b).to_string(),
            Self::V6(b) => Ipv6Addr::from(*b).to_string(),
            Self::Mac([a, b, c, d, e, f]) => {
                format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
            }
        }
    }
}

/// Inline stack buffer holding up to 6 unique endpoints extracted from a single frame
/// (Ethernet dst/src MAC + up to 4 ARP/IP endpoints), avoiding a heap `Vec` per frame.
#[derive(Clone, Debug)]
pub struct FrameEndpoints {
    items: [(EndpointAddr, i64); 6],
    len: usize,
}

impl FrameEndpoints {
    #[inline]
    pub fn new() -> Self {
        Self {
            items: [(EndpointAddr::V4([0; 4]), 0); 6],
            len: 0,
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[(EndpointAddr, i64)] {
        &self.items[..self.len]
    }

    #[inline]
    fn push(&mut self, addr: EndpointAddr, side: i64) {
        for (existing, sides) in &mut self.items[..self.len] {
            if *existing == addr {
                *sides |= side;
                return;
            }
        }
        if self.len < self.items.len() {
            self.items[self.len] = (addr, side);
            self.len += 1;
        }
    }
}

impl Default for FrameEndpoints {
    fn default() -> Self {
        Self::new()
    }
}

impl std::ops::Deref for FrameEndpoints {
    type Target = [(EndpointAddr, i64)];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

pub struct ExtractedFrame {
    pub protocol: Cow<'static, str>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub endpoints: FrameEndpoints,
}

pub(crate) struct IngestFrame {
    pub protocol: Cow<'static, str>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub endpoints: FrameEndpoints,
    pub full_transport: bool,
    vlan_bytes: [u8; MAX_VLAN_TAGS * 2],
    vlan_byte_len: usize,
    pub summary_lower: String,
    pub icmpv4_kind: Option<Icmpv4Kind>,
}

impl IngestFrame {
    #[inline]
    pub(crate) fn vlan_slice(&self) -> Option<&[u8]> {
        (self.vlan_byte_len > 0).then_some(&self.vlan_bytes[..self.vlan_byte_len])
    }
}

/// Extract process attribution directly from a raw `DLT_PKTAP` record without
/// cloning the frame or running full packet decoding.
pub(crate) fn parse_pktap_attribution(bytes: &[u8]) -> Option<ProcessAttribution> {
    fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    }
    fn c_name(bytes: &[u8]) -> Option<String> {
        let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        if end == 0 {
            return None;
        }
        Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
    }
    fn identity(pid: i32, process_name: Option<String>) -> Option<ProcessIdentity> {
        let pid = (pid > 0).then_some(pid);
        let name = process_name.filter(|s| !s.is_empty());
        (pid.is_some() || name.is_some()).then_some(ProcessIdentity { pid, name })
    }

    let view = pktap::inner_frame_view(bytes)?;
    if view.linktype > u16::MAX as u32 {
        return None;
    }
    if bytes.len() >= 40 && le_u32(bytes, 36)? & 0x0008_0000 != 0 {
        let recorded_name = |at: usize| {
            let offset = bytes[at] as usize;
            (offset != 0)
                .then(|| c_name(&bytes[offset..view.payload_offset]))
                .flatten()
        };
        let result = ProcessAttribution {
            process: identity(le_u32(bytes, 28)? as i32, recorded_name(4)),
            effective_process: identity(le_u32(bytes, 32)? as i32, recorded_name(5)),
        };
        return (result.process.is_some() || result.effective_process.is_some()).then_some(result);
    }
    let result = ProcessAttribution {
        process: identity(le_u32(bytes, 52)? as i32, c_name(&bytes[56..76])),
        effective_process: identity(le_u32(bytes, 84)? as i32, c_name(&bytes[88..108])),
    };
    (result.process.is_some() || result.effective_process.is_some()).then_some(result)
}

pub struct ExtractedRowSummary {
    pub summary: FrameHeaderSummary,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub source_mac: Option<String>,
    pub destination_mac: Option<String>,
}

#[inline]
fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        data.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

#[inline]
fn push_endpoint(endpoints: &mut FrameEndpoints, addr: EndpointAddr, side: i64) {
    endpoints.push(addr, side);
}

/// Extract raw wire endpoints and TCP/UDP ports without constructing a `Capture`
/// or allocating `Vec<Field>`.
pub fn extract_endpoints_and_ports(
    linktype: u32,
    data: &[u8],
) -> (FrameEndpoints, Option<u16>, Option<u16>) {
    let mut endpoints = FrameEndpoints::new();
    let mut vlan_bytes = [0u8; MAX_VLAN_TAGS * 2];
    let mut vlan_byte_len = 0usize;
    let (_, src_port, dst_port, _) = extract_inner(
        linktype,
        data,
        &mut endpoints,
        &mut vlan_bytes,
        &mut vlan_byte_len,
    );
    (endpoints, src_port, dst_port)
}

/// Extract index metadata (protocol label, raw wire endpoints, ports) in a
/// single wire-bytes pass with zero heap `String` allocations on known linktypes.
pub fn extract_for_index(linktype: u32, data: &[u8]) -> ExtractedFrame {
    let mut endpoints = FrameEndpoints::new();
    let mut vlan_bytes = [0u8; MAX_VLAN_TAGS * 2];
    let mut vlan_byte_len = 0usize;
    let (proto, src_port, dst_port, _) = extract_inner(
        linktype,
        data,
        &mut endpoints,
        &mut vlan_bytes,
        &mut vlan_byte_len,
    );
    let protocol = match proto {
        Some(static_label) => Cow::Borrowed(static_label),
        None => Cow::Owned(decode_frame_summary(linktype, data).protocol),
    };
    ExtractedFrame {
        protocol,
        src_port,
        dst_port,
        endpoints,
    }
}

/// Extract all SQLite ingest fields (protocol, endpoints, ports, `full_transport`,
/// big-endian VLAN tags, lowercased summary, and ICMPv4 kind) without redundant
/// link/IP/transport re-parsing or temporary `Vec` allocations.
pub(crate) fn extract_for_ingest(linktype: u32, data: &[u8]) -> IngestFrame {
    let mut endpoints = FrameEndpoints::new();
    let mut vlan_bytes = [0u8; MAX_VLAN_TAGS * 2];
    let mut vlan_byte_len = 0usize;
    let (proto, src_port, dst_port, mut full_transport) = extract_inner(
        linktype,
        data,
        &mut endpoints,
        &mut vlan_bytes,
        &mut vlan_byte_len,
    );
    let header = decode_frame_summary(linktype, data);
    let protocol = match proto {
        Some(static_label) => Cow::Borrowed(static_label),
        None => {
            // Unknown linktype fallback: preserve exact core semantics.
            let transport = if src_port.is_some() && dst_port.is_some() {
                inspect_transport(linktype, data)
            } else {
                None
            };
            full_transport = transport.is_some();
            if let Some(tags) = transport
                .map(|t| t.vlan)
                .or_else(|| VlanStack::on_ip_frame(linktype, data))
                .filter(|v| !v.is_empty())
            {
                let ids = tags.ids();
                let count = ids.len().min(MAX_VLAN_TAGS);
                for (i, &vid) in ids[..count].iter().enumerate() {
                    let pair = vid.to_be_bytes();
                    vlan_bytes[i * 2] = pair[0];
                    vlan_bytes[i * 2 + 1] = pair[1];
                }
                vlan_byte_len = count * 2;
            }
            Cow::Owned(header.protocol)
        }
    };
    let mut summary_lower = header.summary;
    if summary_lower.is_ascii() {
        summary_lower.make_ascii_lowercase();
    } else {
        summary_lower = summary_lower.to_lowercase();
    }
    IngestFrame {
        protocol,
        src_port,
        dst_port,
        endpoints,
        full_transport,
        vlan_bytes,
        vlan_byte_len,
        summary_lower,
        icmpv4_kind: header.icmpv4_kind,
    }
}

/// Build row display columns (protocol, summary, src/dst IP & MAC including ARP)
/// without constructing a `Capture` or `Vec<Field>`.
pub fn extract_for_row(linktype: u32, data: &[u8]) -> ExtractedRowSummary {
    let summary = decode_frame_summary(linktype, data);
    let mut source_ip = summary.source_ip.clone();
    let mut destination_ip = summary.destination_ip.clone();
    let mut source_mac = summary.source_mac.clone();
    let mut destination_mac = summary.destination_mac.clone();
    if summary.protocol == "ARP" {
        let (endpoints, _, _) = extract_endpoints_and_ports(linktype, data);
        for &(addr, sides) in endpoints.as_slice() {
            match addr {
                EndpointAddr::Mac(_) => {
                    if sides & 1 != 0 && source_mac.is_none() {
                        source_mac = Some(addr.format_display());
                    }
                    if sides & 2 != 0 && destination_mac.is_none() {
                        destination_mac = Some(addr.format_display());
                    }
                }
                EndpointAddr::V4(_) | EndpointAddr::V6(_) => {
                    if sides & 1 != 0 && source_ip.is_none() {
                        source_ip = Some(addr.format_display());
                    }
                    if sides & 2 != 0 && destination_ip.is_none() {
                        destination_ip = Some(addr.format_display());
                    }
                }
            }
        }
    }
    ExtractedRowSummary {
        summary,
        source_ip,
        destination_ip,
        source_mac,
        destination_mac,
    }
}

#[inline]
fn strip_vlan_tags(
    data: &[u8],
    mut kind: u16,
    mut offset: usize,
    vlan_bytes: &mut [u8; MAX_VLAN_TAGS * 2],
    vlan_byte_len: &mut usize,
) -> (Option<u16>, usize) {
    let mut tags = 0usize;
    while VLAN_TYPES.contains(&kind) && tags < MAX_VLAN_TAGS {
        let Some(end) = offset.checked_add(4) else {
            *vlan_byte_len = 0;
            return (None, data.len());
        };
        if end > data.len() {
            *vlan_byte_len = 0;
            return (None, data.len());
        }
        let vid = read_u16(data, offset).unwrap_or(0) & 0x0fff;
        let pair = vid.to_be_bytes();
        vlan_bytes[tags * 2] = pair[0];
        vlan_bytes[tags * 2 + 1] = pair[1];
        tags += 1;
        kind = read_u16(data, offset + 2).unwrap_or(0);
        offset = end;
    }
    *vlan_byte_len = tags * 2;
    (Some(kind), offset)
}

#[inline]
fn is_complete_transport(proto: u8, transport: &[u8]) -> bool {
    match proto {
        6 if transport.len() >= 20 => {
            let header_len = usize::from(transport[12] >> 4) * 4;
            (20..=transport.len()).contains(&header_len)
        }
        17 if transport.len() >= 8 => {
            let udp_len = usize::from(u16::from_be_bytes([transport[4], transport[5]]));
            (8..=transport.len()).contains(&udp_len)
        }
        _ => false,
    }
}

#[inline]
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
        DLT_LOOP => match_family(u32::from_be_bytes(raw)),
        DLT_NULL => {
            match_family(u32::from_le_bytes(raw)).or_else(|| match_family(u32::from_be_bytes(raw)))
        }
        _ => None,
    }
}

fn extract_inner(
    linktype: u32,
    data: &[u8],
    endpoints: &mut FrameEndpoints,
    vlan_bytes: &mut [u8; MAX_VLAN_TAGS * 2],
    vlan_byte_len: &mut usize,
) -> (Option<&'static str>, Option<u16>, Option<u16>, bool) {
    *vlan_byte_len = 0;
    let (inner_linktype, inner_data) = if linktype == pktap::DLT_PKTAP {
        let Some(inner) = pktap::inner_frame_view(data) else {
            return (Some("Malformed/partial"), None, None, false);
        };
        let Some(bytes) = data.get(inner.payload_offset..) else {
            return (Some("Malformed/partial"), None, None, false);
        };
        if inner.linktype == pktap::DLT_PKTAP {
            return (Some("LINKTYPE 258"), None, None, false);
        }
        (inner.linktype, bytes)
    } else {
        (linktype, data)
    };

    let (ethertype, offset, link_label) = match inner_linktype {
        DLT_EN10MB => {
            if let Some(dst) = inner_data
                .get(0..6)
                .and_then(|b| <[u8; 6]>::try_from(b).ok())
            {
                push_endpoint(endpoints, EndpointAddr::Mac(dst), 2);
            }
            if let Some(src) = inner_data
                .get(6..12)
                .and_then(|b| <[u8; 6]>::try_from(b).ok())
            {
                push_endpoint(endpoints, EndpointAddr::Mac(src), 1);
            }
            if inner_data.len() < 14 {
                (None, inner_data.len(), Some("Ethernet"))
            } else {
                let et = read_u16(inner_data, 12).unwrap();
                let (kind, at) = strip_vlan_tags(inner_data, et, 14, vlan_bytes, vlan_byte_len);
                (kind, at, Some("Ethernet"))
            }
        }
        DLT_LINUX_SLL => {
            if inner_data.len() < 16 {
                (None, inner_data.len(), Some("Linux SLL"))
            } else {
                let addr_len = usize::from(read_u16(inner_data, 4).unwrap()).min(8);
                if addr_len == 6 {
                    if let Ok(src) = <[u8; 6]>::try_from(&inner_data[6..12]) {
                        push_endpoint(endpoints, EndpointAddr::Mac(src), 1);
                    }
                }
                let proto = read_u16(inner_data, 14).unwrap();
                let (kind, at) = strip_vlan_tags(inner_data, proto, 16, vlan_bytes, vlan_byte_len);
                (kind, at, Some("Linux SLL"))
            }
        }
        DLT_LINUX_SLL2 => {
            if inner_data.len() < 20 {
                (None, inner_data.len(), Some("Linux SLL2"))
            } else {
                let proto = read_u16(inner_data, 0).unwrap();
                let addr_len = usize::from(inner_data[11]).min(8);
                if addr_len == 6 {
                    if let Ok(src) = <[u8; 6]>::try_from(&inner_data[12..18]) {
                        push_endpoint(endpoints, EndpointAddr::Mac(src), 1);
                    }
                }
                let (kind, at) = strip_vlan_tags(inner_data, proto, 20, vlan_bytes, vlan_byte_len);
                (kind, at, Some("Linux SLL2"))
            }
        }
        DLT_RAW => {
            let kind = match inner_data.first().map(|b| b >> 4) {
                Some(4) => Some(ETH_IPV4),
                Some(6) => Some(ETH_IPV6),
                _ => None,
            };
            (kind, 0, None)
        }
        DLT_NULL | DLT_LOOP => (match_loopback_family(inner_linktype, inner_data), 4, None),
        _ => return (None, None, None, false),
    };

    if let Some(label) = link_label {
        match ethertype {
            Some(ETH_IPV4) | Some(ETH_IPV6) => {}
            Some(ETH_ARP) => {
                *vlan_byte_len = 0;
                let proto = extract_arp(inner_data, offset, endpoints);
                return (Some(proto), None, None, false);
            }
            Some(_) => {
                *vlan_byte_len = 0;
                return (Some(label), None, None, false);
            }
            None => {
                *vlan_byte_len = 0;
                return (Some("Malformed/partial"), None, None, false);
            }
        }
    } else if ethertype.is_none() {
        *vlan_byte_len = 0;
        return (Some("Malformed/partial"), None, None, false);
    }

    let Some(version) = inner_data.get(offset).map(|v| v >> 4) else {
        return (Some("Malformed/partial"), None, None, false);
    };
    let expected = match version {
        4 => ETH_IPV4,
        6 => ETH_IPV6,
        _ => return (Some("Malformed/partial"), None, None, false),
    };
    if ethertype != Some(expected) {
        return (Some("Malformed/partial"), None, None, false);
    }

    let (proto, sp, dp, full_transport) = if version == 4 {
        extract_ipv4(inner_data, offset, endpoints)
    } else {
        extract_ipv6(inner_data, offset, endpoints)
    };
    (Some(proto), sp, dp, full_transport)
}

fn extract_arp(data: &[u8], offset: usize, endpoints: &mut FrameEndpoints) -> &'static str {
    let Some(header) = data.get(offset..) else {
        return "Malformed/partial";
    };
    if header.len() < 8 {
        return "Malformed/partial";
    }
    let htype = read_u16(data, offset).unwrap_or(0);
    let ptype = read_u16(data, offset + 2).unwrap_or(0);
    let hlen = data[offset + 4] as usize;
    let plen = data[offset + 5] as usize;
    let Some(addr_bytes) = hlen
        .checked_mul(2)
        .and_then(|n| n.checked_add(plen.checked_mul(2)?))
    else {
        return "Malformed/partial";
    };
    let Some(end) = offset
        .checked_add(8)
        .and_then(|n| n.checked_add(addr_bytes))
    else {
        return "Malformed/partial";
    };
    if end > data.len() {
        return "Malformed/partial";
    }
    let sha = offset + 8;
    let spa = sha + hlen;
    let tha = spa + plen;
    let tpa = tha + hlen;
    if htype == 1 && hlen == 6 {
        if let Ok(a) = <[u8; 6]>::try_from(&data[sha..sha + 6]) {
            push_endpoint(endpoints, EndpointAddr::Mac(a), 1);
        }
        if let Ok(a) = <[u8; 6]>::try_from(&data[tha..tha + 6]) {
            push_endpoint(endpoints, EndpointAddr::Mac(a), 2);
        }
    }
    if ptype == ETH_IPV4 && plen == 4 {
        if let Ok(a) = <[u8; 4]>::try_from(&data[spa..spa + 4]) {
            push_endpoint(endpoints, EndpointAddr::V4(a), 1);
        }
        if let Ok(a) = <[u8; 4]>::try_from(&data[tpa..tpa + 4]) {
            push_endpoint(endpoints, EndpointAddr::V4(a), 2);
        }
    } else if ptype == ETH_IPV6 && plen == 16 {
        if let Ok(a) = <[u8; 16]>::try_from(&data[spa..spa + 16]) {
            push_endpoint(endpoints, EndpointAddr::V6(a), 1);
        }
        if let Ok(a) = <[u8; 16]>::try_from(&data[tpa..tpa + 16]) {
            push_endpoint(endpoints, EndpointAddr::V6(a), 2);
        }
    }
    "ARP"
}

fn extract_ipv4(
    data: &[u8],
    offset: usize,
    endpoints: &mut FrameEndpoints,
) -> (&'static str, Option<u16>, Option<u16>, bool) {
    let Some(first) = data.get(offset).copied() else {
        return ("Malformed/partial", None, None, false);
    };
    if first >> 4 != 4 {
        return ("Malformed/partial", None, None, false);
    }
    if let Some(src) = data
        .get(offset + 12..offset + 16)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
    {
        push_endpoint(endpoints, EndpointAddr::V4(src), 1);
    }
    if let Some(dst) = data
        .get(offset + 16..offset + 20)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
    {
        push_endpoint(endpoints, EndpointAddr::V4(dst), 2);
    }
    let ihl = usize::from(first & 0x0f) * 4;
    let total_len = read_u16(data, offset + 2).map(usize::from);
    let Some(header_end) = offset.checked_add(ihl) else {
        return ("Malformed/partial", None, None, false);
    };
    if ihl < 20 || total_len.is_some_and(|len| len < ihl) || header_end > data.len() {
        return ("Malformed/partial", None, None, false);
    }
    let proto = data[offset + 9];
    let protocol = match proto {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        58 => "ICMPv6",
        _ => "IPv4",
    };
    let frag = read_u16(data, offset + 6).unwrap_or(0);
    if frag & 0x1fff != 0 {
        return (protocol, None, None, false);
    }
    let bounded_end = total_len
        .and_then(|len| offset.checked_add(len))
        .map(|end| end.min(data.len()))
        .unwrap_or(data.len());
    let packet_data = &data[..bounded_end];
    if matches!(proto, 6 | 17) && packet_data.len() >= header_end + 4 {
        let full_transport = frag & 0x3fff == 0
            && total_len.is_some_and(|len| {
                offset
                    .checked_add(len)
                    .is_some_and(|end| end <= data.len() && is_complete_transport(proto, &data[header_end..end]))
            });
        (
            protocol,
            read_u16(packet_data, header_end),
            read_u16(packet_data, header_end + 2),
            full_transport,
        )
    } else {
        (protocol, None, None, false)
    }
}

fn extract_ipv6(
    data: &[u8],
    offset: usize,
    endpoints: &mut FrameEndpoints,
) -> (&'static str, Option<u16>, Option<u16>, bool) {
    let Some(first) = data.get(offset).copied() else {
        return ("Malformed/partial", None, None, false);
    };
    if first >> 4 != 6 || data.len() < offset.saturating_add(40) {
        return ("Malformed/partial", None, None, false);
    }
    if let Ok(src) = <[u8; 16]>::try_from(&data[offset + 8..offset + 24]) {
        push_endpoint(endpoints, EndpointAddr::V6(src), 1);
    }
    if let Ok(dst) = <[u8; 16]>::try_from(&data[offset + 24..offset + 40]) {
        push_endpoint(endpoints, EndpointAddr::V6(dst), 2);
    }
    let payload_len = read_u16(data, offset + 4).map(usize::from);
    let bounded_end = payload_len
        .and_then(|len| offset.checked_add(40)?.checked_add(len))
        .map(|end| end.min(data.len()))
        .unwrap_or(data.len());
    let packet_data = &data[..bounded_end];
    let ip_slice = &packet_data[offset..];

    let mut pos = 40usize;
    let mut next_header = ip_slice[6];
    let mut is_non_initial_fragment = false;
    let mut is_fragmented = false;
    let mut truncated = false;

    for _ in 0..MAX_IPV6_EXT_HEADERS {
        let ext_len = match next_header {
            0 | 43 | 60 => {
                if pos + 2 > ip_slice.len() {
                    truncated = true;
                    break;
                }
                (usize::from(ip_slice[pos + 1]) + 1) * 8
            }
            44 => {
                if pos + 8 > ip_slice.len() {
                    truncated = true;
                    break;
                }
                8
            }
            51 => {
                if pos + 2 > ip_slice.len() {
                    truncated = true;
                    break;
                }
                let ah_len = (usize::from(ip_slice[pos + 1]) + 2) * 4;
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
            .is_none_or(|end| end > ip_slice.len())
        {
            truncated = true;
            break;
        }
        let nh = ip_slice[pos];
        if next_header == 44 {
            let frag_field = u16::from_be_bytes([ip_slice[pos + 2], ip_slice[pos + 3]]);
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

    if truncated {
        return ("IPv6", None, None, false);
    }

    let protocol = match next_header {
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        _ => "IPv6",
    };

    if is_non_initial_fragment {
        return (protocol, None, None, false);
    }

    let transport = offset + pos;
    if matches!(next_header, 6 | 17) && packet_data.len() >= transport + 4 {
        let full_transport = !is_fragmented
            && payload_len.is_some_and(|len| {
                len > 0
                    && offset
                        .checked_add(40)
                        .and_then(|base| base.checked_add(len))
                        .is_some_and(|end| {
                            end <= data.len()
                                && ip_slice
                                    .get(pos..)
                                    .is_some_and(|t| is_complete_transport(next_header, t))
                        })
            });
        (
            protocol,
            read_u16(packet_data, transport),
            read_u16(packet_data, transport + 2),
            full_transport,
        )
    } else {
        (protocol, None, None, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_matches_core(linktype: u32, data: &[u8], expect_borrowed: bool) {
        let extracted = extract_for_index(linktype, data);
        let core = decode_frame_summary(linktype, data);
        assert_eq!(
            extracted.protocol.as_ref(),
            core.protocol.as_str(),
            "protocol mismatch for linktype {linktype}"
        );
        if expect_borrowed {
            assert!(
                matches!(extracted.protocol, Cow::Borrowed(_)),
                "expected zero-alloc Cow::Borrowed for linktype {linktype}, got {:?}",
                extracted.protocol
            );
        }
    }

    #[test]
    fn single_pass_extractor_matches_core_across_linktypes_and_extensions() {
        // Ethernet + 802.1ad + 802.1Q + IPv4 + TCP
        let mut qinq_tcp = Vec::new();
        qinq_tcp.extend_from_slice(&[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1]);
        qinq_tcp.extend_from_slice(&0x88a8u16.to_be_bytes());
        qinq_tcp.extend_from_slice(&[0x00, 0x64]);
        qinq_tcp.extend_from_slice(&0x8100u16.to_be_bytes());
        qinq_tcp.extend_from_slice(&[0x00, 0xc8]);
        qinq_tcp.extend_from_slice(&0x0800u16.to_be_bytes());
        qinq_tcp.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x28, 0, 1, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ]);
        qinq_tcp.extend_from_slice(&[
            0x1f, 0x90, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ]);
        assert_matches_core(DLT_EN10MB, &qinq_tcp, true);
        let ex = extract_for_index(DLT_EN10MB, &qinq_tcp);
        assert_eq!(ex.src_port, Some(8080));
        assert_eq!(ex.dst_port, Some(443));

        // Linux SLL + IPv4 + UDP
        let mut sll_udp = vec![0u8; 16];
        sll_udp[4..6].copy_from_slice(&6u16.to_be_bytes());
        sll_udp[6..12].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        sll_udp[14..16].copy_from_slice(&ETH_IPV4.to_be_bytes());
        sll_udp.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x1c, 0, 1, 0, 0, 64, 17, 0, 0, 192, 168, 1, 1, 8, 8, 8, 8,
        ]);
        sll_udp.extend_from_slice(&[0xd4, 0x31, 0x00, 0x35, 0x00, 0x08, 0, 0]);
        assert_matches_core(DLT_LINUX_SLL, &sll_udp, true);
        let ex = extract_for_index(DLT_LINUX_SLL, &sll_udp);
        assert_eq!(ex.src_port, Some(54321));
        assert_eq!(ex.dst_port, Some(53));

        // Linux SLL2 + non-IP ethertype
        let mut sll2_other = vec![0u8; 20];
        sll2_other[0..2].copy_from_slice(&0x88ccu16.to_be_bytes()); // LLDP
        assert_matches_core(DLT_LINUX_SLL2, &sll2_other, true);

        // Raw IPv6 + Hop-by-Hop + Fragment(offset=0) + TCP
        let mut raw_v6 = vec![0u8; 40];
        raw_v6[0] = 0x60;
        raw_v6[4..6].copy_from_slice(&36u16.to_be_bytes()); // 8 (HBH) + 8 (Frag) + 20 (TCP)
        raw_v6[6] = 0; // Hop-by-Hop
        raw_v6[7] = 64;
        raw_v6[23] = 1;
        raw_v6[39] = 2;
        raw_v6.extend_from_slice(&[44, 0, 0, 0, 0, 0, 0, 0]); // HBH -> Fragment
        raw_v6.extend_from_slice(&[6, 0, 0, 1, 0, 0, 0, 1]); // Frag (off=0, MF=1) -> TCP
        raw_v6.extend_from_slice(&[
            0xc3, 0x50, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ]);
        assert_matches_core(DLT_RAW, &raw_v6, true);
        let ex = extract_for_index(DLT_RAW, &raw_v6);
        assert_eq!(ex.src_port, Some(50000));
        assert_eq!(ex.dst_port, Some(80));

        // Raw IPv6 + non-initial Fragment (offset=1) -> protocol TCP, no ports
        let mut raw_v6_noninit = raw_v6.clone();
        raw_v6_noninit[40 + 8 + 2] = 0x00;
        raw_v6_noninit[40 + 8 + 3] = 0x08; // frag_off = 1
        assert_matches_core(DLT_RAW, &raw_v6_noninit, true);
        let ex = extract_for_index(DLT_RAW, &raw_v6_noninit);
        assert_eq!(ex.src_port, None);
        assert_eq!(ex.dst_port, None);

        // Raw IPv6 + truncated extension header -> protocol IPv6
        let mut raw_v6_trunc = vec![0u8; 40];
        raw_v6_trunc[0] = 0x60;
        raw_v6_trunc[4..6].copy_from_slice(&4u16.to_be_bytes());
        raw_v6_trunc[6] = 44; // Fragment (needs 8 bytes)
        raw_v6_trunc.extend_from_slice(&[6, 0, 0, 0]);
        assert_matches_core(DLT_RAW, &raw_v6_trunc, true);

        // Null / Loopback with IPv4 ICMP and IPv6 ICMPv6 (AF_INET6=28)
        let mut null_icmp = Vec::new();
        null_icmp.extend_from_slice(&2u32.to_le_bytes());
        null_icmp.extend_from_slice(&[
            0x45, 0, 0, 28, 0, 1, 0, 0, 64, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1, 8, 0, 0, 0, 0, 1,
            0, 1,
        ]);
        assert_matches_core(DLT_NULL, &null_icmp, true);

        let mut loop_icmpv6 = Vec::new();
        loop_icmpv6.extend_from_slice(&28u32.to_be_bytes());
        let mut v6_icmp = vec![0u8; 44];
        v6_icmp[0] = 0x60;
        v6_icmp[4..6].copy_from_slice(&4u16.to_be_bytes());
        v6_icmp[6] = 58;
        v6_icmp[40] = 128;
        loop_icmpv6.extend_from_slice(&v6_icmp);
        assert_matches_core(DLT_LOOP, &loop_icmpv6, true);

        // Truncated ARP & Valid ARP
        let mut arp_trunc = vec![0u8; 14 + 10];
        arp_trunc[12..14].copy_from_slice(&ETH_ARP.to_be_bytes());
        arp_trunc[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        assert_matches_core(DLT_EN10MB, &arp_trunc, true);

        let mut arp_ok = vec![0u8; 14 + 28];
        arp_ok[12..14].copy_from_slice(&ETH_ARP.to_be_bytes());
        arp_ok[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        assert_matches_core(DLT_EN10MB, &arp_ok, true);

        // Truncated PKTAP & Unknown linktype fallback
        assert_matches_core(pktap::DLT_PKTAP, &[0u8; 4], true);
        assert_matches_core(999, &[1, 2, 3, 4], false);
    }

    fn assert_ingest_matches_core(linktype: u32, data: &[u8]) {
        let ingested = extract_for_ingest(linktype, data);
        let core_summary = decode_frame_summary(linktype, data);
        let core_transport = inspect_transport(linktype, data);
        let core_vlans = core_transport
            .map(|t| t.vlan)
            .or_else(|| VlanStack::on_ip_frame(linktype, data))
            .filter(|v| !v.is_empty())
            .map(|v| v.to_bytes());
        assert_eq!(
            ingested.protocol.as_ref(),
            core_summary.protocol.as_str(),
            "protocol mismatch for linktype {linktype}"
        );
        assert_eq!(
            ingested.summary_lower,
            core_summary.summary.to_lowercase(),
            "summary mismatch for linktype {linktype}"
        );
        assert_eq!(
            ingested.icmpv4_kind, core_summary.icmpv4_kind,
            "icmpv4_kind mismatch for linktype {linktype}"
        );
        assert_eq!(
            ingested.full_transport,
            core_transport.is_some(),
            "full_transport mismatch for linktype {linktype}"
        );
        assert_eq!(
            ingested.vlan_slice(),
            core_vlans.as_deref(),
            "vlan_bytes mismatch for linktype {linktype}"
        );
    }

    fn build_pktap_v1(inner_linktype: u32, pid: i32, name: &[u8], epid: i32, ename: &[u8], inner: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 108];
        buf[0..4].copy_from_slice(&108u32.to_le_bytes());
        buf[4..8].copy_from_slice(&1u32.to_le_bytes());
        buf[8..12].copy_from_slice(&inner_linktype.to_le_bytes());
        buf[52..56].copy_from_slice(&(pid as u32).to_le_bytes());
        let n = name.len().min(20);
        buf[56..56 + n].copy_from_slice(&name[..n]);
        buf[84..88].copy_from_slice(&(epid as u32).to_le_bytes());
        let en = ename.len().min(20);
        buf[88..88 + en].copy_from_slice(&ename[..en]);
        buf.extend_from_slice(inner);
        buf
    }

    fn build_pktap_v2(inner_linktype: u16, pid: i32, name: Option<&[u8]>, epid: i32, ename: Option<&[u8]>, inner: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 40];
        buf[6..8].copy_from_slice(&inner_linktype.to_le_bytes());
        buf[28..32].copy_from_slice(&(pid as u32).to_le_bytes());
        buf[32..36].copy_from_slice(&(epid as u32).to_le_bytes());
        buf[36..40].copy_from_slice(&0x0008_0000u32.to_le_bytes());
        if let Some(n) = name {
            buf[4] = buf.len() as u8;
            buf.extend_from_slice(n);
            buf.push(0);
        }
        if let Some(en) = ename {
            buf[5] = buf.len() as u8;
            buf.extend_from_slice(en);
            buf.push(0);
        }
        buf[0] = buf.len() as u8;
        buf.extend_from_slice(inner);
        buf
    }

    #[test]
    fn parse_pktap_attribution_matches_full_capture_decode_for_v1_and_v2() {
        use protocol_analyzer_core::{Capture, Knowledge, Observation, SourceMetadata, StopReason};
        let inner = [
            2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0, 1, 0, 0,
            64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0x1f, 0x90, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0,
            0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ];
        let cases = vec![
            build_pktap_v1(DLT_EN10MB, 42, b"curl", 99, b"nsurlsessiond", &inner),
            build_pktap_v1(DLT_EN10MB, 0, b"kernel_task", -1, b"", &inner),
            build_pktap_v1(DLT_EN10MB, -1, b"", 0, b"", &inner),
            build_pktap_v1(u32::from(u16::MAX) + 1, 42, b"bad_dlt", 0, b"", &inner),
            build_pktap_v2(DLT_EN10MB as u16, 123, Some(b"ssh"), 456, Some(b"agent"), &inner),
            build_pktap_v2(DLT_EN10MB as u16, 123, None, 0, Some(b"eff_only"), &inner),
            build_pktap_v2(DLT_EN10MB as u16, 0, None, -1, None, &inner),
            vec![0u8; 16],
        ];
        for bytes in cases {
            let direct = parse_pktap_attribution(&bytes);
            let obs = Observation {
                timestamp_ticks: Some(1_000),
                ticks_per_second: Some(1_000_000_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: pktap::DLT_PKTAP,
                original_len: bytes.len() as u32,
                data: bytes.clone(),
            };
            let capture = Capture::from_observations(
                vec![obs],
                SourceMetadata {
                    backend: String::new(),
                    interface: None,
                    clock: None,
                },
                StopReason::Completed,
                Knowledge::Unknown,
                Knowledge::Unknown,
            )
            .unwrap();
            assert_eq!(direct, capture.attribution(0));
            assert_ingest_matches_core(pktap::DLT_PKTAP, &bytes);
        }
    }

    #[test]
    fn extract_for_ingest_matches_core_transport_vlan_and_summary() {
        // QinQ with VID 0 and VID 200 + IPv4 + full TCP
        let mut qinq_tcp = Vec::new();
        qinq_tcp.extend_from_slice(&[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1]);
        qinq_tcp.extend_from_slice(&0x88a8u16.to_be_bytes());
        qinq_tcp.extend_from_slice(&[0x00, 0x00]); // VID 0
        qinq_tcp.extend_from_slice(&0x8100u16.to_be_bytes());
        qinq_tcp.extend_from_slice(&[0x00, 0xc8]); // VID 200
        qinq_tcp.extend_from_slice(&0x0800u16.to_be_bytes());
        qinq_tcp.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x28, 0, 1, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ]);
        qinq_tcp.extend_from_slice(&[
            0x1f, 0x90, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ]);
        assert_ingest_matches_core(DLT_EN10MB, &qinq_tcp);

        // Truncated TCP (ports visible, full_transport must be false!)
        let trunc_tcp = &qinq_tcp[..qinq_tcp.len() - 4];
        assert_ingest_matches_core(DLT_EN10MB, trunc_tcp);

        // IPv4 MF=1 first fragment (ports visible, full_transport must be false!)
        let mut frag_mf = qinq_tcp.clone();
        frag_mf[14 + 8 + 6] = 0x20; // MF bit
        assert_ingest_matches_core(DLT_EN10MB, &frag_mf);

        // VLAN + IPv4 ethertype with empty/malformed IP payload (VLAN still recorded by VlanStack::on_ip_frame)
        let vlan_empty_ip = &qinq_tcp[..14 + 8];
        assert_ingest_matches_core(DLT_EN10MB, vlan_empty_ip);

        // IPv4 + UDP (valid vs invalid udp_len)
        let mut eth_udp = Vec::new();
        eth_udp.extend_from_slice(&[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00]);
        eth_udp.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x1c, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ]);
        eth_udp.extend_from_slice(&[0xd4, 0x31, 0x00, 0x35, 0x00, 0x08, 0, 0]);
        assert_ingest_matches_core(DLT_EN10MB, &eth_udp);
        let mut bad_udp_len = eth_udp.clone();
        bad_udp_len[14 + 20 + 5] = 0x20; // declared UDP length > remaining bytes
        assert_ingest_matches_core(DLT_EN10MB, &bad_udp_len);

        // IPv6 + Atomic Fragment (off=0, MF=0 -> full_transport true) vs MF=1 (false) vs jumbogram (payload_len=0 -> false)
        let mut v6_atomic = vec![0u8; 40];
        v6_atomic[0] = 0x60;
        v6_atomic[4..6].copy_from_slice(&28u16.to_be_bytes());
        v6_atomic[6] = 44; // Fragment
        v6_atomic[7] = 64;
        v6_atomic[23] = 1;
        v6_atomic[39] = 2;
        v6_atomic.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 1]); // atomic fragment (off=0, MF=0) -> TCP
        v6_atomic.extend_from_slice(&[
            0xc3, 0x50, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ]);
        assert_ingest_matches_core(DLT_RAW, &v6_atomic);
        let mut v6_mf = v6_atomic.clone();
        v6_mf[40 + 3] = 1; // MF=1
        assert_ingest_matches_core(DLT_RAW, &v6_mf);
        let mut v6_jumbo = v6_atomic.clone();
        v6_jumbo[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert_ingest_matches_core(DLT_RAW, &v6_jumbo);

        // ICMPv4 Echo Request
        let mut eth_icmp = Vec::new();
        eth_icmp.extend_from_slice(&[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00]);
        eth_icmp.extend_from_slice(&[
            0x45, 0, 0, 28, 0, 1, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 8, 0, 0, 0, 0, 1, 0,
            1,
        ]);
        assert_ingest_matches_core(DLT_EN10MB, &eth_icmp);

        // Unknown linktype fallback
        assert_ingest_matches_core(999, &[1, 2, 3, 4]);
    }
}
