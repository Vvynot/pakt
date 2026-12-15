//! Application-layer (L7) protocol decoders (DNS, TLS, HTTP/1.x, QUIC, DHCP).
//!
//! All decoders are zero-dependency, panic-proof on arbitrary or truncated inputs,
//! and produce frame-absolute byte spans suitable for hex-view highlighting.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::dns::{decode_dns_srv_target, iter_tcp_dns_messages, split_dns_txt_string};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

pub use crate::dns::{
    decode_dns_message, format_qclass, format_qtype, opcode_name, qclass_name, qtype_name,
    rcode_name, DnsDecodedMessage, DnsDecodedQuestion, DnsDecodedRecord, DnsRecordSection,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum L7Protocol {
    Dns,
    Mdns,
    Tls,
    Http,
    Quic,
    Dhcp,
    Dhcpv6,
    Ntp,
}

impl L7Protocol {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dns => "DNS",
            Self::Mdns => "mDNS",
            Self::Tls => "TLS",
            Self::Http => "HTTP",
            Self::Quic => "QUIC",
            Self::Dhcp => "DHCP",
            Self::Dhcpv6 => "DHCPv6",
            Self::Ntp => "NTP",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L7Field {
    pub name: String,
    pub value: String,
    pub offset: usize,
    pub len: usize,
    /// Selectable subfields in frame byte order.
    pub children: Vec<L7Field>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L7Layer {
    pub protocol: L7Protocol,
    pub title: String,
    pub summary: String,
    pub host_or_sni: Option<String>,
    pub offset: usize,
    pub len: usize,
    pub fields: Vec<L7Field>,
}

/// Compact application-layer summary produced without allocating per-field inspection records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L7QuickSummary {
    pub protocol: L7Protocol,
    pub summary: String,
    pub host_or_sni: Option<String>,
    pub is_error: bool,
}

/// Fast application-layer summary inspector for visible-row rendering and filtering.
///
/// Skips `Vec<L7Field>` construction across TLS, DNS/mDNS, HTTP/1.x, QUIC, and DHCP while
/// maintaining the same strict protocol validation and panic-proof bounds as [`inspect_l7`].
pub fn inspect_l7_summary(
    is_tcp: bool,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<L7QuickSummary> {
    if payload.is_empty() {
        return None;
    }

    if !is_tcp {
        if matches!((src_port, dst_port), (67, 68) | (68, 67) | (67, 67)) {
            let require_msg_type = src_port == 67 && dst_port == 67;
            if let Some(summary) = inspect_dhcp_summary(payload, require_msg_type) {
                return Some(summary);
            }
        }

        if src_port == 123 || dst_port == 123 {
            if let Some(header) = validate_ntp(payload) {
                return Some(ntp_summary(header));
            }
        }
        if is_dhcpv6_port_pair(src_port, dst_port) {
            if let Some(header_len) = validate_dhcpv6(payload) {
                return Some(dhcpv6_summary(payload, header_len));
            }
        }
        if let Some(protocol) = udp_dns_protocol(src_port, dst_port) {
            if let Some(summary) = inspect_dns_udp_summary(payload, protocol) {
                return Some(summary);
            }
        }

        if let Some(summary) = inspect_quic_summary(src_port, dst_port, payload) {
            return Some(summary);
        }

        return None;
    }

    if src_port == 53 || dst_port == 53 {
        if let Some(summary) = inspect_dns_tcp_summary(payload) {
            return Some(summary);
        }
    }

    if let Some(summary) = inspect_tls_summary(src_port, dst_port, payload) {
        return Some(summary);
    }

    if let Some(summary) = inspect_http_summary(payload) {
        return Some(summary);
    }

    None
}

/// Inspect a TCP or UDP transport payload for supported application-layer protocols.
///
/// `payload_offset` is the frame-absolute byte offset where `payload` begins. All returned
/// [`L7Layer`] and [`L7Field`] offsets are frame-absolute and guaranteed to stay within
/// `[payload_offset, payload_offset + payload.len()]`.
pub fn inspect_l7(
    is_tcp: bool,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    payload_offset: usize,
) -> Option<L7Layer> {
    payload_offset.checked_add(payload.len())?;
    if payload.is_empty() {
        return None;
    }

    if !is_tcp {
        // 1. DHCP (UDP 67 <-> 68, plus relayed 67 <-> 67 with validated DHCP Message Type)
        if matches!((src_port, dst_port), (67, 68) | (68, 67) | (67, 67)) {
            let require_msg_type = src_port == 67 && dst_port == 67;
            if let Some(layer) = decode_dhcp(payload, payload_offset, require_msg_type) {
                return Some(layer);
            }
        }

        if src_port == 123 || dst_port == 123 {
            if let Some(layer) = decode_ntp(payload, payload_offset) {
                return Some(layer);
            }
        }
        if is_dhcpv6_port_pair(src_port, dst_port) {
            if let Some(layer) = decode_dhcpv6(payload, payload_offset) {
                return Some(layer);
            }
        }
        if let Some(protocol) = udp_dns_protocol(src_port, dst_port) {
            if let Some(layer) = decode_dns_udp(payload, payload_offset, protocol, dst_port) {
                return Some(layer);
            }
        }

        // 3. QUIC (Long Header with valid version, or Short Header on 443/8443)
        if let Some(layer) = decode_quic(src_port, dst_port, payload, payload_offset) {
            return Some(layer);
        }

        return None;
    }

    // TCP L7 dispatch:
    // 1. DNS over TCP (port 53 with 2-byte big-endian length prefix)
    if src_port == 53 || dst_port == 53 {
        if let Some(layer) = decode_dns_tcp(payload, payload_offset) {
            return Some(layer);
        }
    }

    // 2. TLS Record & Handshake / Alert
    if let Some(layer) = decode_tls(src_port, dst_port, payload, payload_offset) {
        return Some(layer);
    }

    // 3. HTTP/1.x Request or Response
    if let Some(layer) = decode_http(payload, payload_offset) {
        return Some(layer);
    }

    None
}

fn push_field(
    fields: &mut Vec<L7Field>,
    name: impl Into<String>,
    value: impl Into<String>,
    offset: usize,
    len: usize,
) {
    fields.push(L7Field {
        name: name.into(),
        value: value.into(),
        offset,
        len,
        children: Vec::new(),
    });
}

fn read_be16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_be24(data: &[u8], offset: usize) -> Option<usize> {
    let bytes = data.get(offset..offset.checked_add(3)?)?;
    Some((usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]))
}

fn read_be32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn hex_bytes(bytes: &[u8], max_bytes: usize) -> String {
    let shown = bytes.len().min(max_bytes);
    let extra = if bytes.len() > max_bytes { 3 } else { 0 };
    let mut out = String::with_capacity(shown * 2 + extra);
    for &b in &bytes[..shown] {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    if extra > 0 {
        out.push_str("...");
    }
    out
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

fn validate_ntp(payload: &[u8]) -> Option<&[u8; 48]> {
    let header: &[u8; 48] = payload.get(..48)?.try_into().ok()?;
    let version = (header[0] >> 3) & 7;
    let mode = header[0] & 7;
    ((3..=4).contains(&version) && (1..=5).contains(&mode)).then_some(header)
}

fn ntp_summary(header: &[u8; 48]) -> L7QuickSummary {
    let mode = match header[0] & 7 {
        1 => "Symmetric Active",
        2 => "Symmetric Passive",
        3 => "Client",
        4 => "Server",
        _ => "Broadcast",
    };
    let version = (header[0] >> 3) & 7;
    let stratum = header[1];
    L7QuickSummary {
        protocol: L7Protocol::Ntp,
        summary: format!("NTPv{version} {mode} · Stratum {stratum}"),
        host_or_sni: None,
        is_error: false,
    }
}

fn decode_ntp(payload: &[u8], offset: usize) -> Option<L7Layer> {
    let header = validate_ntp(payload)?;
    let mut fields = Vec::with_capacity(9);
    let li = header[0] >> 6;
    let leap = ["无告警", "增加闰秒", "减少闰秒", "时钟未同步"][usize::from(li)];
    push_field(
        &mut fields,
        "NTP Leap Indicator",
        format!("{li} ({leap})"),
        offset,
        1,
    );
    push_field(
        &mut fields,
        "NTP Version",
        ((header[0] >> 3) & 7).to_string(),
        offset,
        1,
    );
    push_field(
        &mut fields,
        "NTP Mode",
        (header[0] & 7).to_string(),
        offset,
        1,
    );
    push_field(
        &mut fields,
        "NTP Stratum",
        header[1].to_string(),
        offset + 1,
        1,
    );
    let reference = &header[12..16];
    let reference_id = if header[1] <= 1 {
        let trimmed = reference
            .iter()
            .rposition(|&b| b != 0)
            .map_or(&[][..], |end| &reference[..=end]);
        if !trimmed.is_empty() && trimmed.iter().all(|byte| byte.is_ascii_graphic()) {
            String::from_utf8_lossy(trimmed).into_owned()
        } else {
            hex_bytes(reference, 4)
        }
    } else {
        hex_bytes(reference, 4)
    };
    push_field(
        &mut fields,
        "NTP Reference ID",
        reference_id,
        offset + 12,
        4,
    );
    for (name, start) in [
        ("NTP Reference Timestamp", 16),
        ("NTP Originate Timestamp", 24),
        ("NTP Receive Timestamp", 32),
        ("NTP Transmit Timestamp", 40),
    ] {
        let seconds = read_be32(header, start)?;
        let fraction = read_be32(header, start + 4)?;
        let value = if seconds == 0 && fraction == 0 {
            "0（未设置）".to_string()
        } else {
            format!("{seconds} s + 0x{fraction:08x}/2³²")
        };
        push_field(&mut fields, name, value, offset + start, 8);
    }
    Some(L7Layer {
        protocol: L7Protocol::Ntp,
        title: "Network Time Protocol".to_string(),
        summary: ntp_summary(header).summary,
        host_or_sni: None,
        offset,
        len: payload.len(),
        fields,
    })
}

const DHCPV6_MESSAGE_NAMES: [&str; 13] = [
    "Solicit",
    "Advertise",
    "Request",
    "Confirm",
    "Renew",
    "Rebind",
    "Reply",
    "Release",
    "Decline",
    "Reconfigure",
    "Information-request",
    "Relay-forward",
    "Relay-reply",
];

fn is_dhcpv6_port_pair(src: u16, dst: u16) -> bool {
    matches!((src, dst), (546, 547) | (547, 546) | (547, 547))
}

fn dhcpv6_header_len(payload: &[u8]) -> Option<usize> {
    let len = match payload.first()? {
        1..=11 => 4,
        12 | 13 => 34,
        _ => return None,
    };
    (payload.len() >= len).then_some(len)
}

fn dhcpv6_option(payload: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let code = read_be16(payload, 0)?;
    let len = usize::from(read_be16(payload, 2)?);
    let (value, remaining) = payload[4..].split_at_checked(len)?;
    Some((code, value, remaining))
}

fn validate_dhcpv6(mut payload: &[u8]) -> Option<usize> {
    let outer_header_len = dhcpv6_header_len(payload)?;
    loop {
        let header_len = dhcpv6_header_len(payload)?;
        let mut options = &payload[header_len..];
        let mut relay_message = None;
        while !options.is_empty() {
            let (code, value, remaining) = dhcpv6_option(options)?;
            if code == 9 && (header_len != 34 || relay_message.replace(value).is_some()) {
                return None;
            }
            options = remaining;
        }
        if header_len == 4 {
            return Some(outer_header_len);
        }
        // Each iteration advances into a strictly smaller encapsulated message.
        payload = relay_message?;
    }
}

fn dhcpv6_summary(payload: &[u8], header_len: usize) -> L7QuickSummary {
    let name = DHCPV6_MESSAGE_NAMES[usize::from(payload[0]) - 1];
    let context = if header_len == 34 {
        format!("Hop {}", payload[1])
    } else {
        format!("XID 0x{:06x}", read_be24(payload, 1).unwrap())
    };
    L7QuickSummary {
        protocol: L7Protocol::Dhcpv6,
        summary: format!("DHCPv6 {name} · {context}"),
        host_or_sni: None,
        is_error: false,
    }
}

fn decode_dhcpv6(payload: &[u8], offset: usize) -> Option<L7Layer> {
    let header_len = validate_dhcpv6(payload)?;
    let msg_type = payload[0];
    let name = DHCPV6_MESSAGE_NAMES[usize::from(msg_type) - 1];
    let mut fields = Vec::new();
    push_field(
        &mut fields,
        "DHCPv6 Message Type",
        format!("{name} ({msg_type})"),
        offset,
        1,
    );
    if header_len == 34 {
        push_field(
            &mut fields,
            "DHCPv6 Hop Count",
            payload[1].to_string(),
            offset + 1,
            1,
        );
        for (name, start) in [("DHCPv6 Link Address", 2), ("DHCPv6 Peer Address", 18)] {
            let octets: [u8; 16] = payload[start..start + 16].try_into().ok()?;
            push_field(
                &mut fields,
                name,
                Ipv6Addr::from(octets).to_string(),
                offset + start,
                16,
            );
        }
    } else {
        let xid = read_be24(payload, 1)?;
        push_field(
            &mut fields,
            "DHCPv6 Transaction ID",
            format!("0x{xid:06x}"),
            offset + 1,
            3,
        );
    }
    let mut option_budget = 128;
    append_dhcpv6_options(
        &mut fields,
        &payload[header_len..],
        offset + header_len,
        0,
        &mut option_budget,
    );
    Some(L7Layer {
        protocol: L7Protocol::Dhcpv6,
        title: "Dynamic Host Configuration Protocol for IPv6".to_string(),
        summary: dhcpv6_summary(payload, header_len).summary,
        host_or_sni: None,
        offset,
        len: payload.len(),
        fields,
    })
}

fn append_dhcpv6_options(
    fields: &mut Vec<L7Field>,
    mut options: &[u8],
    mut offset: usize,
    depth: usize,
    option_budget: &mut usize,
) {
    const MAX_OPTION_DEPTH: usize = 4;
    while !options.is_empty() {
        if depth >= MAX_OPTION_DEPTH || *option_budget == 0 {
            push_field(
                fields,
                "DHCPv6 其余选项",
                "达到选项展开上限",
                offset,
                options.len(),
            );
            return;
        }
        let Some((code, value, remaining)) = dhcpv6_option(options) else {
            push_field(
                fields,
                "DHCPv6 选项尾部",
                "异常：选项头部或长度超出父选项范围",
                offset,
                options.len(),
            );
            return;
        };
        *option_budget -= 1;
        let label = match code {
            3 => "DHCPv6 IA_NA (3)".to_string(),
            5 => "DHCPv6 IAADDR (5)".to_string(),
            6 => "DHCPv6 ORO (6)".to_string(),
            9 => "DHCPv6 Relay Message (9)".to_string(),
            13 => "DHCPv6 Status Code (13)".to_string(),
            25 => "DHCPv6 IA_PD (25)".to_string(),
            26 => "DHCPv6 IAPREFIX (26)".to_string(),
            _ => format!("DHCPv6 Option {code}"),
        };
        let len = 4 + value.len();
        let mut field = L7Field {
            name: label,
            value: format!("{} bytes", value.len()),
            offset,
            len,
            children: Vec::new(),
        };
        decode_dhcpv6_option_fields(&mut field, code, value, depth, option_budget);
        fields.push(field);
        options = remaining;
        offset += len;
    }
}

fn decode_dhcpv6_option_fields(
    field: &mut L7Field,
    code: u16,
    value: &[u8],
    depth: usize,
    option_budget: &mut usize,
) {
    let offset = field.offset + 4;
    let fields = &mut field.children;
    let fixed_len = match code {
        3 | 25 => 12,
        5 => 24,
        6 => 0,
        13 => 2,
        26 => 25,
        _ => return,
    };
    if value.len() < fixed_len || (code == 6 && value.len() % 2 != 0) {
        field.value.push_str(if code == 6 {
            " · 异常：选项代码列表长度不是偶数"
        } else {
            " · 异常：固定字段不完整"
        });
        return;
    }

    if code == 5 {
        let octets: [u8; 16] = value[..16].try_into().unwrap();
        push_field(
            fields,
            "IPv6 Address",
            Ipv6Addr::from(octets).to_string(),
            offset,
            16,
        );
    }
    let numbers: &[(usize, &str)] = match code {
        3 | 25 => &[(0, "IAID"), (4, "T1"), (8, "T2")],
        5 => &[(16, "Preferred Lifetime"), (20, "Valid Lifetime")],
        26 => &[(0, "Preferred Lifetime"), (4, "Valid Lifetime")],
        _ => &[],
    };
    for &(pos, name) in numbers {
        let number = read_be32(value, pos).unwrap();
        let text = if name == "IAID" {
            format!("0x{number:08x}")
        } else if number == u32::MAX {
            "无限期".to_string()
        } else {
            format!("{number} s")
        };
        push_field(fields, name, text, offset + pos, 4);
    }

    match code {
        26 => {
            let octets: [u8; 16] = value[9..25].try_into().unwrap();
            push_field(fields, "Prefix Length", value[8].to_string(), offset + 8, 1);
            push_field(
                fields,
                "IPv6 Prefix",
                Ipv6Addr::from(octets).to_string(),
                offset + 9,
                16,
            );
        }
        6 => {
            let mut codes = String::new();
            for pair in value.chunks_exact(2).take(16) {
                if !codes.is_empty() {
                    codes.push_str(", ");
                }
                let _ = write!(codes, "{}", u16::from_be_bytes([pair[0], pair[1]]));
            }
            if value.len() > 32 {
                let _ = write!(codes, " · 其余 {} 项", value.len() / 2 - 16);
            }
            if !codes.is_empty() {
                push_field(fields, "Requested Option Codes", codes, offset, value.len());
            }
            return;
        }
        13 => {
            push_field(
                fields,
                "Status Code",
                read_be16(value, 0).unwrap().to_string(),
                offset,
                2,
            );
            let message = &value[2..];
            if !message.is_empty() {
                let text = match std::str::from_utf8(message) {
                    Ok(text) => format!("{:?}", truncate_str(text, 120)),
                    Err(_) => "异常：状态消息不是有效的 UTF-8".to_string(),
                };
                push_field(fields, "Status Message", text, offset + 2, message.len());
            }
            return;
        }
        _ => {}
    }

    append_dhcpv6_options(
        fields,
        &value[fixed_len..],
        offset + fixed_len,
        depth + 1,
        option_budget,
    );
}

// ============================================================================
// 1. DNS Decoder (UDP/53, mDNS UDP/5353, TCP/53)
// ============================================================================

fn udp_dns_protocol(src_port: u16, dst_port: u16) -> Option<L7Protocol> {
    if src_port == 5353 || dst_port == 5353 {
        Some(L7Protocol::Mdns)
    } else if src_port == 53 || dst_port == 53 {
        Some(L7Protocol::Dns)
    } else {
        None
    }
}

fn dns_summary(msg: &DnsDecodedMessage, protocol: L7Protocol) -> String {
    let summary = msg.summary();
    if protocol == L7Protocol::Mdns {
        summary.replacen("DNS", "mDNS", 1)
    } else {
        summary
    }
}

fn inspect_dns_udp_summary(payload: &[u8], protocol: L7Protocol) -> Option<L7QuickSummary> {
    let msg = decode_dns_message(payload, 0)?;
    Some(L7QuickSummary {
        protocol,
        summary: dns_summary(&msg, protocol),
        host_or_sni: msg.primary_qname().map(str::to_string),
        is_error: msg.is_error(),
    })
}

fn inspect_dns_tcp_summary(payload: &[u8]) -> Option<L7QuickSummary> {
    let mut count = 0usize;
    let mut host_or_sni: Option<String> = None;
    let mut is_error = false;
    let mut first_summary = String::new();
    let mut combined_tail = String::new();

    for (_, _, msg_bytes) in iter_tcp_dns_messages(payload) {
        let Some(msg) = decode_dns_message(msg_bytes, 0) else {
            break;
        };
        if host_or_sni.is_none() {
            host_or_sni = msg.primary_qname().map(str::to_string);
        }
        is_error |= msg.is_error();
        if count == 0 {
            first_summary = msg.summary();
        } else {
            combined_tail.push_str(" | ");
            combined_tail.push_str(&msg.summary());
        }
        count += 1;
    }

    if count == 0 {
        return None;
    }

    let summary = if count == 1 {
        first_summary
    } else {
        format!("DNS (TCP, {count} messages): {first_summary}{combined_tail}")
    };

    Some(L7QuickSummary {
        protocol: L7Protocol::Dns,
        summary,
        host_or_sni,
        is_error,
    })
}

fn decode_dns_udp(
    payload: &[u8],
    payload_offset: usize,
    protocol: L7Protocol,
    dst_port: u16,
) -> Option<L7Layer> {
    let msg = decode_dns_message(payload, payload_offset)?;
    let title = if protocol == L7Protocol::Mdns {
        "Domain Name System (mDNS)"
    } else {
        "Domain Name System"
    };
    Some(build_dns_layer(
        &msg,
        payload,
        protocol,
        title,
        None,
        (protocol == L7Protocol::Mdns).then_some(dst_port),
    ))
}

fn decode_dns_tcp(payload: &[u8], payload_offset: usize) -> Option<L7Layer> {
    let mut messages = Vec::new();
    let mut complete_end = 0;

    for (prefix_offset, msg_start, msg_bytes) in iter_tcp_dns_messages(payload) {
        let Some(msg_base) = payload_offset.checked_add(msg_start) else {
            break;
        };
        let Some(msg) = decode_dns_message(msg_bytes, msg_base) else {
            break;
        };
        messages.push((payload_offset + prefix_offset, msg_bytes, msg));
        complete_end = msg_start + msg_bytes.len();
    }

    if messages.is_empty() {
        return None;
    }

    if messages.len() == 1 {
        let (prefix_abs, msg_bytes, msg) = &messages[0];
        return Some(build_dns_layer(
            msg,
            msg_bytes,
            L7Protocol::Dns,
            "Domain Name System (TCP)",
            Some(*prefix_abs),
            None,
        ));
    }

    let mut fields = Vec::new();
    let mut summaries = Vec::with_capacity(messages.len());
    let mut host_or_sni: Option<String> = None;

    for (idx, (prefix_abs, msg_bytes, msg)) in messages.iter().enumerate() {
        let name_prefix = format!("Message #{} · ", idx + 1);
        append_dns_fields(
            &mut fields,
            msg,
            msg_bytes,
            Some(*prefix_abs),
            &name_prefix,
            None,
        );
        if host_or_sni.is_none() {
            host_or_sni = msg.primary_qname().map(str::to_string);
        }
        summaries.push(msg.summary());
    }

    Some(L7Layer {
        protocol: L7Protocol::Dns,
        title: "Domain Name System (TCP)".to_string(),
        summary: format!(
            "DNS (TCP, {} messages): {}",
            messages.len(),
            summaries.join(" | ")
        ),
        host_or_sni,
        offset: payload_offset,
        len: complete_end,
        fields,
    })
}

fn append_dns_fields(
    fields: &mut Vec<L7Field>,
    msg: &DnsDecodedMessage,
    msg_bytes: &[u8],
    tcp_prefix: Option<usize>,
    name_prefix: &str,
    mdns_dst_port: Option<u16>,
) {
    if let Some(prefix_offset) = tcp_prefix {
        push_field(
            fields,
            format!("{name_prefix}DNS TCP Length"),
            format!("{} bytes", msg.len),
            prefix_offset,
            2,
        );
    }

    let base = msg.offset;
    push_field(
        fields,
        format!("{name_prefix}DNS Transaction ID"),
        format!("0x{:04x} ({})", msg.id, msg.id),
        base,
        2,
    );

    let mut flag_bits = Vec::new();
    if msg.aa {
        flag_bits.push("AA");
    }
    if msg.tc {
        flag_bits.push("TC");
    }
    if msg.rd {
        flag_bits.push("RD");
    }
    if msg.ra {
        flag_bits.push("RA");
    }
    if msg.ad {
        flag_bits.push("AD");
    }
    if msg.cd {
        flag_bits.push("CD");
    }
    let qr = if msg.is_response { "Response" } else { "Query" };
    let flags_list = if flag_bits.is_empty() {
        "none".to_string()
    } else {
        flag_bits.join(",")
    };
    push_field(
        fields,
        format!("{name_prefix}DNS Flags"),
        format!(
            "0x{:04x} ({qr}, {}, flags=[{flags_list}], RCODE={} ({}))",
            msg.flags,
            msg.opcode_name(),
            msg.rcode,
            msg.rcode_name()
        ),
        base.saturating_add(2),
        2,
    );

    push_field(
        fields,
        format!("{name_prefix}DNS RCODE"),
        format!("{} ({})", msg.rcode, msg.rcode_name()),
        base.saturating_add(3),
        1,
    );

    push_field(
        fields,
        format!("{name_prefix}DNS Counts"),
        format!(
            "QD={} AN={} NS={} AR={}",
            msg.qdcount, msg.ancount, msg.nscount, msg.arcount
        ),
        base.saturating_add(4),
        8,
    );

    let is_mdns = mdns_dst_port.is_some();
    let multi_q = msg.questions.len() > 1;
    for (idx, q) in msg.questions.iter().enumerate() {
        let qtype_s = format_qtype(q.qtype);
        let qclass_s = dns_class(
            q.qclass,
            is_mdns,
            (!msg.is_response).then_some("单播响应 (QU)"),
        );
        let suffix = if multi_q {
            format!(" #{}", idx + 1)
        } else {
            String::new()
        };
        push_field(
            fields,
            format!("{name_prefix}DNS Question{suffix}"),
            format!("{} {qtype_s} {qclass_s}", q.name),
            q.offset,
            q.len,
        );
        push_field(
            fields,
            format!("{name_prefix}DNS QNAME{suffix}"),
            q.name.clone(),
            q.name_offset,
            q.name_len,
        );
        push_field(
            fields,
            format!("{name_prefix}DNS QTYPE{suffix}"),
            format!("{qtype_s} ({})", q.qtype),
            q.qtype_offset,
            2,
        );
        push_field(
            fields,
            format!("{name_prefix}DNS QCLASS{suffix}"),
            if is_mdns {
                qclass_s
            } else {
                format!("{qclass_s} ({})", q.qclass)
            },
            q.qclass_offset,
            2,
        );
    }

    for rr in &msg.records {
        let rtype_s = format_qtype(rr.rtype);
        let field_name = format!("{name_prefix}DNS {} {rtype_s}", rr.section.label());
        let value = if rr.rtype == 41 {
            format!("{} {}", rr.name, rr.rdata)
        } else {
            format!("{} → {} (TTL {}s)", rr.name, rr.rdata, rr.ttl)
        };
        let mut children = Vec::with_capacity(5);
        let fixed = rr.rdata_offset - 10;
        let class = if rr.rtype == 41 {
            if is_mdns && rr.rclass & 0x8000 != 0 {
                format!(
                    "UDP payload size: {} bytes (0x{:04x})",
                    rr.rclass, rr.rclass
                )
            } else {
                format!("UDP payload size: {} bytes", rr.rclass)
            }
        } else {
            // TKEY/TSIG are meta records, and transfer/mail/ANY types are query-only.
            let cacheable = !matches!(rr.rtype, 0 | 249..=255);
            dns_class(
                rr.rclass,
                is_mdns,
                (cacheable && msg.is_response && mdns_dst_port == Some(5353))
                    .then_some("缓存刷新 (Cache Flush)"),
            )
        };
        let ttl = if rr.rtype == 41 {
            format!("0x{:08x}", rr.ttl)
        } else {
            format!("{}s", rr.ttl)
        };
        push_field(
            &mut children,
            "TYPE",
            format!("{rtype_s} ({})", rr.rtype),
            fixed,
            2,
        );
        push_field(&mut children, "CLASS", class, fixed + 2, 2);
        push_field(&mut children, "TTL", ttl, fixed + 4, 4);
        push_field(
            &mut children,
            "RDLENGTH",
            rr.rdata_len.to_string(),
            fixed + 8,
            2,
        );
        push_field(
            &mut children,
            "RDATA",
            rr.rdata.clone(),
            rr.rdata_offset,
            rr.rdata_len,
        );
        let rdata_start = rr.rdata_offset - msg.offset;
        append_dns_rdata_fields(&mut children[4].children, rr, msg_bytes, rdata_start);
        fields.push(L7Field {
            name: field_name,
            value,
            offset: rr.offset,
            len: rr.len,
            children,
        });
    }
}

fn dns_class(wire_class: u16, is_mdns: bool, flag_label: Option<&str>) -> String {
    if is_mdns && wire_class & 0x8000 != 0 {
        if let Some(label) = flag_label {
            format!("{} · {label}", format_qclass(wire_class & 0x7fff))
        } else {
            format!("0x{wire_class:04x} · 异常：CLASS 最高位在此处不适用")
        }
    } else {
        format_qclass(wire_class)
    }
}

fn append_dns_rdata_fields(
    fields: &mut Vec<L7Field>,
    rr: &DnsDecodedRecord,
    msg: &[u8],
    start: usize,
) {
    let end = start + rr.rdata_len;
    let rdata = &msg[start..end];
    if rr.rtype == 33 && rdata.len() >= 6 {
        for (pos, name) in [
            (0, "优先级 (Priority)"),
            (2, "权重 (Weight)"),
            (4, "端口 (Port)"),
        ] {
            let value = read_be16(rdata, pos).unwrap();
            push_field(fields, name, value.to_string(), rr.rdata_offset + pos, 2);
        }
        if rdata.len() > 6 {
            let target = decode_dns_srv_target(msg, start + 6, end)
                .unwrap_or_else(|| "异常：目标主机编码无效".to_string());
            push_field(
                fields,
                "目标主机 (Target)",
                target,
                rr.rdata_offset + 6,
                rdata.len() - 6,
            );
        }
    } else if rr.rtype == 16 {
        let mut remaining = rdata;
        for i in 1..=16 {
            if remaining.is_empty() {
                return;
            }
            let offset = rr.rdata_offset + (rdata.len() - remaining.len());
            let Some((text, rest)) = split_dns_txt_string(remaining) else {
                push_field(
                    fields,
                    "TXT 尾部",
                    "异常：字符字符串长度超出 RDLENGTH",
                    offset,
                    remaining.len(),
                );
                return;
            };
            push_field(
                fields,
                format!("TXT 字符字符串 #{i}"),
                format!("{:?}", String::from_utf8_lossy(text)),
                offset,
                1 + text.len(),
            );
            remaining = rest;
        }
        if !remaining.is_empty() {
            push_field(
                fields,
                "TXT 其余数据",
                "更多字符字符串未展开",
                rr.rdata_offset + (rdata.len() - remaining.len()),
                remaining.len(),
            );
        }
    }
}

fn build_dns_layer(
    msg: &DnsDecodedMessage,
    msg_bytes: &[u8],
    protocol: L7Protocol,
    title: &str,
    tcp_prefix: Option<usize>,
    mdns_dst_port: Option<u16>,
) -> L7Layer {
    let mut fields = Vec::with_capacity(6 + msg.questions.len() * 4 + msg.records.len());
    append_dns_fields(&mut fields, msg, msg_bytes, tcp_prefix, "", mdns_dst_port);

    L7Layer {
        protocol,
        title: title.to_string(),
        summary: dns_summary(msg, protocol),
        host_or_sni: msg.primary_qname().map(str::to_string),
        offset: tcp_prefix.unwrap_or(msg.offset),
        len: msg.len + usize::from(tcp_prefix.is_some()) * 2,
        fields,
    }
}

// ============================================================================
// 2. TLS Record & Handshake / Alert Decoder
// ============================================================================

const TLS_HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn is_well_known_tls_port(port: u16) -> bool {
    matches!(
        port,
        443 | 465 | 636 | 853 | 989 | 990 | 992 | 993 | 995 | 5061 | 8443 | 8883
    )
}

fn is_valid_tls_version(ver: u16) -> bool {
    matches!(ver, 0x0300..=0x0304)
}

fn is_grease_u16(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0xff)
}

fn tls_version_name(ver: u16) -> &'static str {
    match ver {
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => "Unknown TLS",
    }
}

fn tls_content_type_name(ct: u8) -> &'static str {
    match ct {
        20 => "Change Cipher Spec",
        21 => "Alert",
        22 => "Handshake",
        23 => "Application Data",
        _ => "Unknown",
    }
}

fn tls_handshake_type_name(hs: u8) -> &'static str {
    match hs {
        0 => "HelloRequest",
        1 => "ClientHello",
        2 => "ServerHello",
        4 => "NewSessionTicket",
        5 => "EndOfEarlyData",
        8 => "EncryptedExtensions",
        11 => "Certificate",
        12 => "ServerKeyExchange",
        13 => "CertificateRequest",
        14 => "ServerHelloDone",
        15 => "CertificateVerify",
        16 => "ClientKeyExchange",
        20 => "Finished",
        24 => "KeyUpdate",
        _ => "Handshake",
    }
}

fn tls_alert_level_name(level: u8) -> &'static str {
    match level {
        1 => "Warning",
        2 => "Fatal",
        _ => "Unknown",
    }
}

fn tls_alert_known_description(desc: u8) -> Option<&'static str> {
    match desc {
        0 => Some("close_notify"),
        10 => Some("unexpected_message"),
        20 => Some("bad_record_mac"),
        21 => Some("decryption_failed"),
        22 => Some("record_overflow"),
        30 => Some("decompression_failure"),
        40 => Some("handshake_failure"),
        41 => Some("no_certificate"),
        42 => Some("bad_certificate"),
        43 => Some("unsupported_certificate"),
        44 => Some("certificate_revoked"),
        45 => Some("certificate_expired"),
        46 => Some("certificate_unknown"),
        47 => Some("illegal_parameter"),
        48 => Some("unknown_ca"),
        49 => Some("access_denied"),
        50 => Some("decode_error"),
        51 => Some("decrypt_error"),
        70 => Some("protocol_version"),
        71 => Some("insufficient_security"),
        80 => Some("internal_error"),
        86 => Some("inappropriate_fallback"),
        90 => Some("user_canceled"),
        100 => Some("no_renegotiation"),
        109 => Some("missing_extension"),
        110 => Some("unsupported_extension"),
        112 => Some("unrecognized_name"),
        113 => Some("bad_certificate_status_response"),
        115 => Some("unknown_psk_identity"),
        116 => Some("certificate_required"),
        120 => Some("no_application_protocol"),
        _ => None,
    }
}

fn tls_alert_description_name(desc: u8) -> &'static str {
    tls_alert_known_description(desc).unwrap_or("unknown_alert")
}

fn tls_cipher_suite_name(cs: u16) -> Option<&'static str> {
    match cs {
        0x1301 => Some("TLS_AES_128_GCM_SHA256"),
        0x1302 => Some("TLS_AES_256_GCM_SHA384"),
        0x1303 => Some("TLS_CHACHA20_POLY1305_SHA256"),
        0x1304 => Some("TLS_AES_128_CCM_SHA256"),
        0x1305 => Some("TLS_AES_128_CCM_8_SHA256"),
        0xc02b => Some("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
        0xc02c => Some("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
        0xc02f => Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
        0xc030 => Some("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
        0xcca8 => Some("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
        0xcca9 => Some("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
        0xc013 => Some("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
        0xc014 => Some("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
        0xc009 => Some("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
        0xc00a => Some("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
        0xc027 => Some("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
        0xc023 => Some("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
        0x009c => Some("TLS_RSA_WITH_AES_128_GCM_SHA256"),
        0x009d => Some("TLS_RSA_WITH_AES_256_GCM_SHA384"),
        0x002f => Some("TLS_RSA_WITH_AES_128_CBC_SHA"),
        0x0035 => Some("TLS_RSA_WITH_AES_256_CBC_SHA"),
        0x003c => Some("TLS_RSA_WITH_AES_128_CBC_SHA256"),
        0x003d => Some("TLS_RSA_WITH_AES_256_CBC_SHA256"),
        0x009e => Some("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
        0x009f => Some("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
        0x00ff => Some("TLS_EMPTY_RENEGOTIATION_INFO_SCSV"),
        _ => None,
    }
}

fn format_cipher_suite(cs: u16) -> String {
    match tls_cipher_suite_name(cs) {
        Some(name) => name.to_string(),
        None => format!("0x{cs:04x}"),
    }
}

fn tls_group_name(group: u16) -> Option<&'static str> {
    match group {
        0x0017 => Some("secp256r1"),
        0x0018 => Some("secp384r1"),
        0x0019 => Some("secp521r1"),
        0x001d => Some("X25519"),
        0x001e => Some("X448"),
        0x11ec => Some("X25519MLKEM768"),
        0x6399 => Some("X25519Kyber768Draft00"),
        _ => None,
    }
}

fn looks_like_tls_record_header(data: &[u8]) -> bool {
    if data.len() < 5 {
        return false;
    }
    let ct = data[0];
    let ver = u16::from_be_bytes([data[1], data[2]]);
    let len = usize::from(u16::from_be_bytes([data[3], data[4]]));
    matches!(ct, 0x14..=0x17)
        && is_valid_tls_version(ver)
        && len <= 18_432
        && (len != 0 || ct == 23)
}

struct ValidatedTlsRecord<'a> {
    content_type: u8,
    rec_ver: u16,
    rec_len: usize,
    record: &'a [u8],
    is_coalesced_plaintext_alert: bool,
}

fn validate_tls_record(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ValidatedTlsRecord<'_>> {
    if !looks_like_tls_record_header(payload) {
        return None;
    }

    let content_type = payload[0];
    let rec_ver = read_be16(payload, 1)?;
    let rec_len = usize::from(read_be16(payload, 3)?);
    let rec_end_declared = 5usize.checked_add(rec_len)?;
    let avail_end = payload.len().min(rec_end_declared);
    // Strictly bound all parsing for this TLS record to its own slice so subsequent
    // coalesced records in `payload` can never bleed into this record's parser.
    let record = &payload[..avail_end];
    let known_port = is_well_known_tls_port(src_port) || is_well_known_tls_port(dst_port);

    let is_coalesced_plaintext_alert = content_type == 21
        && rec_len >= 4
        && rec_len % 2 == 0
        && avail_end == rec_end_declared
        && record[5..]
            .chunks_exact(2)
            .all(|pair| matches!(pair[0], 1 | 2) && tls_alert_known_description(pair[1]).is_some());

    // Content-type-specific strict validation to avoid misclassifying random binary TCP data.
    match content_type {
        20 => {
            // Change Cipher Spec must have length 1 and payload byte 0x01.
            if rec_len != 1 || record.get(5).copied() != Some(1) {
                return None;
            }
        }
        21 => {
            // Alert: plaintext (2B or coalesced 2B pairs with valid level+description) or protected record.
            if rec_len < 2 {
                return None;
            }
            if rec_len == 2 {
                let level = *record.get(5)?;
                record.get(6)?;
                if level != 1 && level != 2 {
                    return None;
                }
            } else if !known_port
                && rec_end_declared != payload.len()
                && !is_coalesced_plaintext_alert
            {
                return None;
            }
        }
        22 => {
            // Handshake requires at least 4-byte handshake header within this record.
            if rec_len < 4 || record.len() < 9 {
                return None;
            }
            let hs_type = record[5];
            let hs_len = read_be24(record, 6)?;
            let valid_hs = matches!(
                hs_type,
                0 | 1 | 2 | 4 | 5 | 8 | 11 | 12 | 13 | 14 | 15 | 16 | 20 | 24
            );
            if !valid_hs {
                // Could be an encrypted TLS 1.2 Finished/Handshake record on a TLS port.
                if !known_port || rec_end_declared != payload.len() {
                    return None;
                }
            } else if matches!(hs_type, 1 | 2) {
                // ClientHello / ServerHello must have a valid legacy version at offset 9..11
                // strictly within this TLS record and handshake message body.
                if hs_len < 38 || hs_len > 65_535 {
                    return None;
                }
                let hello_end = record.len().min(9usize.saturating_add(hs_len));
                let hello_ver = read_be16(&record[..hello_end], 9)?;
                if !is_valid_tls_version(hello_ver) {
                    return None;
                }
            } else if hs_len > 16_777_215 || (!known_port && hs_len + 4 > rec_len) {
                return None;
            }
        }
        23 => {
            // Application Data: require exact framing, chained valid TLS record, or known TLS port.
            let exact_fit = rec_end_declared == payload.len();
            let chained = rec_end_declared < payload.len()
                && payload
                    .get(rec_end_declared..)
                    .is_some_and(looks_like_tls_record_header);
            if !exact_fit && !chained && !known_port {
                return None;
            }
        }
        _ => return None,
    }

    Some(ValidatedTlsRecord {
        content_type,
        rec_ver,
        rec_len,
        record,
        is_coalesced_plaintext_alert,
    })
}

fn inspect_tls_summary(src_port: u16, dst_port: u16, payload: &[u8]) -> Option<L7QuickSummary> {
    let rec = validate_tls_record(src_port, dst_port, payload)?;
    let mut summary = match rec.content_type {
        23 => Some(L7QuickSummary {
            protocol: L7Protocol::Tls,
            summary: "Application Data".to_string(),
            host_or_sni: None,
            is_error: false,
        }),
        20 => Some(L7QuickSummary {
            protocol: L7Protocol::Tls,
            summary: format!("{} Change Cipher Spec", tls_version_name(rec.rec_ver)),
            host_or_sni: None,
            is_error: false,
        }),
        21 => {
            if rec.rec_len == 2 && rec.record.len() >= 7 {
                let level = rec.record[5];
                let desc = rec.record[6];
                let level_name = tls_alert_level_name(level);
                let desc_name = tls_alert_description_name(desc);
                Some(L7QuickSummary {
                    protocol: L7Protocol::Tls,
                    summary: format!("TLS Alert {level_name} · {desc_name} ({desc})"),
                    host_or_sni: None,
                    is_error: level == 2,
                })
            } else if rec.is_coalesced_plaintext_alert {
                let alert_pairs = &rec.record[5..];
                let total_alerts = alert_pairs.len() / 2;
                let mut is_error = false;
                let mut summary = String::with_capacity(64);
                let _ = write!(summary, "TLS Alerts ({total_alerts}): ");
                for (idx, pair) in alert_pairs.chunks_exact(2).enumerate() {
                    if pair[0] == 2 {
                        is_error = true;
                    }
                    if idx < 16 {
                        if idx > 0 {
                            summary.push_str(", ");
                        }
                        let _ = write!(
                            summary,
                            "{} · {} ({})",
                            tls_alert_level_name(pair[0]),
                            tls_alert_description_name(pair[1]),
                            pair[1]
                        );
                    }
                }
                Some(L7QuickSummary {
                    protocol: L7Protocol::Tls,
                    summary,
                    host_or_sni: None,
                    is_error,
                })
            } else {
                Some(L7QuickSummary {
                    protocol: L7Protocol::Tls,
                    summary: format!(
                        "{} Alert ({}B，长度 > 2 B，可能为加密或合并告警)",
                        tls_version_name(rec.rec_ver),
                        rec.rec_len
                    ),
                    host_or_sni: None,
                    is_error: false,
                })
            }
        }
        22 => {
            let mut host_or_sni: Option<String> = None;
            let summary = inspect_tls_handshake_summary(rec.record, rec.rec_ver, &mut host_or_sni)?;
            Some(L7QuickSummary {
                protocol: L7Protocol::Tls,
                summary,
                host_or_sni,
                is_error: false,
            })
        }
        _ => None,
    }?;
    append_tls_record_coverage(&mut summary.summary, payload, rec.rec_len);
    Some(summary)
}

fn append_tls_record_coverage(summary: &mut String, payload: &[u8], first_len: usize) {
    const MAX_RECORDS: usize = 16;
    const TRUNCATED: &str = " (truncated)";
    let handshake_truncated = summary.ends_with(TRUNCATED);
    if handshake_truncated {
        summary.truncate(summary.len() - TRUNCATED.len());
    }
    let mut covered = 0;
    let mut count = 0;
    let mut stop = None;
    while covered < payload.len() && count < MAX_RECORDS {
        let remaining = &payload[covered..];
        let body_len = if count == 0 {
            first_len
        } else if remaining.len() < 5 {
            stop = Some(("首部不完整", remaining.len(), 5));
            break;
        } else if looks_like_tls_record_header(remaining) {
            usize::from(read_be16(remaining, 3).unwrap())
        } else {
            break;
        };
        if remaining.len() - 5 < body_len {
            stop = Some(("记录体不完整", remaining.len() - 5, body_len));
            break;
        }
        covered += 5 + body_len;
        count += 1;
    }
    let _ = write!(
        summary,
        " · TLS 记录：{count} 条完整，覆盖 {covered}/{} B",
        payload.len()
    );
    if let Some((reason, captured, declared)) = stop {
        let _ = write!(
            summary,
            " · 第 {} 条{reason}（记录偏移 {covered}，{captured}/{declared} B）",
            count + 1
        );
    } else if covered < payload.len() {
        summary.push_str(if count == MAX_RECORDS {
            " · 达到记录扫描上限"
        } else {
            " · 下一记录首部无效"
        });
    }
    if handshake_truncated || stop.is_some() {
        summary.push_str(TRUNCATED);
    }
}

fn inspect_tls_handshake_summary(
    record: &[u8],
    rec_ver: u16,
    host_or_sni: &mut Option<String>,
) -> Option<String> {
    let hs_type = *record.get(5)?;
    let hs_len = read_be24(record, 6)?;
    let hs_name = tls_handshake_type_name(hs_type);
    let known_hs = matches!(
        hs_type,
        0 | 1 | 2 | 4 | 5 | 8 | 11 | 12 | 13 | 14 | 15 | 16 | 20 | 24
    );
    if !known_hs {
        let enc_len = record.len().saturating_sub(5);
        return Some(format!(
            "{} Encrypted Handshake ({enc_len}B)",
            tls_version_name(rec_ver)
        ));
    }

    let declared_body_end = 9usize.checked_add(hs_len)?;
    let body_end = record.len().min(declared_body_end);
    let hello_slice = &record[..body_end];
    match hs_type {
        1 => inspect_tls_client_hello_summary(hello_slice, declared_body_end, host_or_sni),
        2 => Some(parse_tls_server_hello(hello_slice, declared_body_end)?.summary()),
        _ => Some(format!(
            "{} {hs_name} ({hs_len}B)",
            tls_version_name(rec_ver)
        )),
    }
}

fn inspect_tls_client_hello_summary(
    payload: &[u8],
    declared_body_end: usize,
    host_or_sni: &mut Option<String>,
) -> Option<String> {
    let body_end = payload.len();
    let mut offered_versions = String::new();
    if body_end < 43 {
        return Some("TLS ClientHello (truncated)".to_string());
    }

    let mut pos = 43usize;
    if pos >= body_end {
        return Some("TLS ClientHello".to_string());
    }
    let sid_len = usize::from(*payload.get(pos)?);
    let sid_end = pos.checked_add(1)?.checked_add(sid_len)?;
    if sid_end > body_end {
        return Some("TLS ClientHello".to_string());
    }
    pos = sid_end;

    if pos.checked_add(2)? <= body_end {
        let cs_len = usize::from(read_be16(payload, pos)?);
        let cs_end = pos.checked_add(2)?.checked_add(cs_len)?;
        if cs_len % 2 == 0 && cs_end <= body_end {
            pos = cs_end;
        } else {
            return Some("TLS ClientHello".to_string());
        }
    }

    if pos < body_end {
        let comp_len = usize::from(*payload.get(pos)?);
        let comp_end = pos.checked_add(1)?.checked_add(comp_len)?;
        if comp_end > body_end {
            return Some("TLS ClientHello".to_string());
        }
        pos = comp_end;
    }

    let mut alpn_list: Vec<String> = Vec::new();
    if pos.checked_add(2).is_some_and(|end| end <= body_end) {
        let ext_total = usize::from(read_be16(payload, pos)?);
        let mut ext_pos = pos.checked_add(2)?;
        if let Some(ext_declared_end) = ext_pos
            .checked_add(ext_total)
            .filter(|&end| end <= declared_body_end)
        {
            let ext_end = ext_declared_end.min(body_end);
            let mut ext_count = 0usize;

            while ext_pos.checked_add(4).is_some_and(|e| e <= ext_end) && ext_count < 128 {
                ext_count += 1;
                let ext_type = read_be16(payload, ext_pos)?;
                let ext_len = usize::from(read_be16(payload, ext_pos + 2)?);
                let data_start = ext_pos.checked_add(4)?;
                let data_end = data_start.checked_add(ext_len)?;
                if data_end > ext_end {
                    break;
                }

                match ext_type {
                    0x0000 => {
                        if let Some((sni, _, _)) = parse_tls_sni(payload, data_start, data_end) {
                            *host_or_sni = Some(sni);
                        }
                    }
                    0x0010 => {
                        let protos = parse_tls_alpn(payload, data_start, data_end);
                        if !protos.is_empty() {
                            alpn_list = protos;
                        }
                    }
                    0x002b => {
                        offered_versions =
                            format_tls_offered_versions(payload, data_start, data_end);
                    }
                    _ => {}
                }

                ext_pos = data_end;
            }
        }
    }

    let mut summary = String::from("TLS ClientHello");
    if !offered_versions.is_empty() {
        summary.push_str(" · 客户端提供 ");
        summary.push_str(&offered_versions);
    }
    if let Some(sni) = host_or_sni.as_deref() {
        summary.push_str(" · SNI ");
        summary.push_str(sni);
    }
    if !alpn_list.is_empty() {
        summary.push_str(" · ALPN ");
        for (i, p) in alpn_list.iter().enumerate() {
            if i > 0 {
                summary.push_str(", ");
            }
            summary.push_str(p);
        }
    }
    Some(summary)
}

struct TlsServerHello<'a> {
    legacy_version: u16,
    random: Option<&'a [u8]>,
    session_id: Option<&'a [u8]>,
    cipher_suite: Option<u16>,
    // The byte offset distinguishes explicit supported_versions from the legacy fallback.
    selected_version: Option<(u16, usize)>,
    alpn: Option<(Vec<String>, usize, usize)>,
    truncated: bool,
}

impl TlsServerHello<'_> {
    fn is_retry_request(&self) -> bool {
        self.random
            .is_some_and(|random| random == TLS_HELLO_RETRY_REQUEST_RANDOM)
    }

    fn summary(&self) -> String {
        let label = if self.is_retry_request() {
            "HelloRetryRequest"
        } else {
            "ServerHello"
        };
        let mut summary = match self.selected_version {
            Some((version, _)) => format!("{} {label}", tls_version_name(version)),
            None => format!("{label} · 服务端选择未知"),
        };
        if let Some(cipher) = self.cipher_suite {
            let _ = write!(summary, " · {}", format_cipher_suite(cipher));
        }
        if let Some((protos, _, _)) = &self.alpn {
            let _ = write!(summary, " · ALPN {}", protos.join(", "));
        }
        if self.truncated {
            summary.push_str(" (truncated)");
        }
        summary
    }
}

fn parse_tls_server_hello(payload: &[u8], declared_body_end: usize) -> Option<TlsServerHello<'_>> {
    let mut hello = TlsServerHello {
        legacy_version: read_be16(payload, 9)?,
        random: payload.get(11..43),
        session_id: None,
        cipher_suite: None,
        selected_version: None,
        alpn: None,
        truncated: payload.len() < declared_body_end,
    };
    let Some(&sid_len) = payload.get(43).filter(|&&len| len <= 32) else {
        return Some(hello);
    };
    let sid_end = 44 + usize::from(sid_len);
    let Some(session_id) = payload.get(43..sid_end) else {
        return Some(hello);
    };
    hello.session_id = Some(session_id);
    hello.cipher_suite = read_be16(payload, sid_end);
    let mut pos = sid_end + 3; // Cipher suite and compression method.
    if pos > payload.len() {
        return Some(hello);
    }

    let mut has_supported_versions = false;
    if pos < declared_body_end {
        let Some(ext_len) = read_be16(payload, pos).map(usize::from) else {
            return Some(hello);
        };
        pos += 2;
        if pos + ext_len != declared_body_end {
            return Some(hello);
        }
        for _ in 0..128 {
            let Some(ext_type) = read_be16(payload, pos) else {
                break;
            };
            let Some(ext_len) = read_be16(payload, pos + 2).map(usize::from) else {
                break;
            };
            let data_start = pos + 4;
            let data_end = data_start + ext_len;
            if data_end > payload.len() {
                break;
            }
            match ext_type {
                0x002b => {
                    has_supported_versions = true;
                    if ext_len == 2 {
                        let version = read_be16(payload, data_start)?;
                        if is_valid_tls_version(version) {
                            hello.selected_version = Some((version, data_start));
                        }
                    }
                }
                0x0010 => {
                    let protos = parse_tls_alpn(payload, data_start, data_end);
                    if !protos.is_empty() {
                        hello.alpn = Some((protos, data_start, ext_len));
                    }
                }
                _ => {}
            }
            pos = data_end;
        }
    }

    if pos == declared_body_end
        && !has_supported_versions
        && !hello.is_retry_request()
        && (0x0300..=0x0303).contains(&hello.legacy_version)
    {
        hello.selected_version = Some((hello.legacy_version, 9));
    }
    Some(hello)
}

fn decode_tls(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    payload_offset: usize,
) -> Option<L7Layer> {
    let ValidatedTlsRecord {
        content_type,
        rec_ver,
        rec_len,
        record,
        is_coalesced_plaintext_alert,
    } = validate_tls_record(src_port, dst_port, payload)?;

    let mut fields = Vec::with_capacity(16);
    push_field(
        &mut fields,
        "TLS Content Type",
        format!("{} ({content_type})", tls_content_type_name(content_type)),
        payload_offset,
        1,
    );
    push_field(
        &mut fields,
        "记录层版本 (Record Version)",
        format!("0x{rec_ver:04x}"),
        payload_offset.checked_add(1)?,
        2,
    );
    push_field(
        &mut fields,
        "TLS Record Length",
        format!("{rec_len} bytes"),
        payload_offset.checked_add(3)?,
        2,
    );

    let mut host_or_sni: Option<String> = None;
    let mut summary = match content_type {
        20 => format!("{} Change Cipher Spec", tls_version_name(rec_ver)),
        21 => {
            if rec_len == 2 && record.len() >= 7 {
                let level = record[5];
                let desc = record[6];
                let level_name = tls_alert_level_name(level);
                let desc_name = tls_alert_description_name(desc);
                push_field(
                    &mut fields,
                    "TLS Alert Level",
                    format!("{level_name} ({level})"),
                    payload_offset.checked_add(5)?,
                    1,
                );
                push_field(
                    &mut fields,
                    "TLS Alert Description",
                    format!("{desc_name} ({desc})"),
                    payload_offset.checked_add(6)?,
                    1,
                );
                format!("TLS Alert {level_name} · {desc_name} ({desc})")
            } else if is_coalesced_plaintext_alert {
                let alert_pairs = &record[5..];
                let total_alerts = alert_pairs.len() / 2;
                let mut parts = Vec::with_capacity(total_alerts.min(16));
                for (idx, pair) in alert_pairs.chunks_exact(2).take(16).enumerate() {
                    let level = pair[0];
                    let desc = pair[1];
                    let level_name = tls_alert_level_name(level);
                    let desc_name = tls_alert_description_name(desc);
                    let alert_off = payload_offset.checked_add(5 + idx * 2)?;
                    push_field(
                        &mut fields,
                        format!("TLS Alert #{}", idx + 1),
                        format!("{level_name} ({level}) · {desc_name} ({desc})"),
                        alert_off,
                        2,
                    );
                    parts.push(format!("{level_name} · {desc_name} ({desc})"));
                }
                format!("TLS Alerts ({total_alerts}): {}", parts.join(", "))
            } else {
                let data_len = record.len().saturating_sub(5);
                if data_len > 0 {
                    push_field(
                        &mut fields,
                        "TLS Alert Payload",
                        format!("{data_len} bytes (长度 > 2 B，可能为加密或合并告警)"),
                        payload_offset.checked_add(5)?,
                        data_len,
                    );
                }
                format!(
                    "{} Alert ({rec_len}B，长度 > 2 B，可能为加密或合并告警)",
                    tls_version_name(rec_ver)
                )
            }
        }
        22 => decode_tls_handshake(
            record,
            payload_offset,
            rec_ver,
            &mut fields,
            &mut host_or_sni,
        )?,
        23 => {
            let data_len = record.len().saturating_sub(5);
            if data_len > 0 {
                push_field(
                    &mut fields,
                    "TLS Encrypted Payload",
                    format!("{data_len} bytes"),
                    payload_offset.checked_add(5)?,
                    data_len,
                );
            }
            format!(
                "{} Application Data ({rec_len}B)",
                tls_version_name(rec_ver)
            )
        }
        _ => return None,
    };
    append_tls_record_coverage(&mut summary, payload, rec_len);

    Some(L7Layer {
        protocol: L7Protocol::Tls,
        title: "Transport Layer Security (TLS)".to_string(),
        summary,
        host_or_sni,
        offset: payload_offset,
        len: record.len(),
        fields,
    })
}

fn decode_tls_handshake(
    record: &[u8],
    payload_offset: usize,
    rec_ver: u16,
    fields: &mut Vec<L7Field>,
    host_or_sni: &mut Option<String>,
) -> Option<String> {
    let hs_type = *record.get(5)?;
    let hs_len = read_be24(record, 6)?;
    let hs_name = tls_handshake_type_name(hs_type);

    let known_hs = matches!(
        hs_type,
        0 | 1 | 2 | 4 | 5 | 8 | 11 | 12 | 13 | 14 | 15 | 16 | 20 | 24
    );
    if !known_hs {
        let enc_len = record.len().saturating_sub(5);
        push_field(
            fields,
            "TLS Encrypted Handshake",
            format!("{enc_len} bytes"),
            payload_offset.checked_add(5)?,
            enc_len,
        );
        return Some(format!(
            "{} Encrypted Handshake ({enc_len}B)",
            tls_version_name(rec_ver)
        ));
    }

    push_field(
        fields,
        "TLS Handshake Type",
        format!("{hs_name} ({hs_type})"),
        payload_offset.checked_add(5)?,
        1,
    );
    push_field(
        fields,
        "TLS Handshake Length",
        format!("{hs_len} bytes"),
        payload_offset.checked_add(6)?,
        3,
    );

    let declared_body_end = 9usize.checked_add(hs_len)?;
    let body_end = record.len().min(declared_body_end);
    let hello_slice = &record[..body_end];
    match hs_type {
        1 => decode_tls_client_hello(
            hello_slice,
            payload_offset,
            declared_body_end,
            fields,
            host_or_sni,
        ),
        2 => decode_tls_server_hello(hello_slice, payload_offset, declared_body_end, fields),
        _ => Some(format!(
            "{} {hs_name} ({hs_len}B)",
            tls_version_name(rec_ver)
        )),
    }
}

fn decode_tls_client_hello(
    payload: &[u8],
    payload_offset: usize,
    declared_body_end: usize,
    fields: &mut Vec<L7Field>,
    host_or_sni: &mut Option<String>,
) -> Option<String> {
    let body_end = payload.len();
    let client_ver = read_be16(payload, 9)?;
    let mut offered_versions = String::new();
    push_field(
        fields,
        "Hello 兼容版本 (Legacy Version)",
        format!("0x{client_ver:04x}"),
        payload_offset.checked_add(9)?,
        2,
    );

    if body_end < 43 {
        return Some("TLS ClientHello (truncated)".to_string());
    }
    let random = payload.get(11..43)?;
    push_field(
        fields,
        "TLS Client Random",
        format!("32B ({})", hex_bytes(random, 8)),
        payload_offset.checked_add(11)?,
        32,
    );

    let mut pos = 43usize;
    if pos >= body_end {
        return Some("TLS ClientHello".to_string());
    }
    let sid_len = usize::from(*payload.get(pos)?);
    let sid_end = pos.checked_add(1)?.checked_add(sid_len)?;
    if sid_end > body_end {
        return Some("TLS ClientHello".to_string());
    }
    push_field(
        fields,
        "TLS Session ID",
        if sid_len == 0 {
            "0 bytes".to_string()
        } else {
            format!(
                "{sid_len} bytes ({})",
                hex_bytes(payload.get(pos + 1..sid_end)?, 8)
            )
        },
        payload_offset.checked_add(pos)?,
        1 + sid_len,
    );
    pos = sid_end;

    // Cipher Suites
    if pos.checked_add(2)? <= body_end {
        let cs_len = usize::from(read_be16(payload, pos)?);
        let cs_start = pos.checked_add(2)?;
        let cs_end = cs_start.checked_add(cs_len)?;
        if cs_len % 2 == 0 && cs_end <= body_end {
            let count = cs_len / 2;
            let mut notable = Vec::new();
            let mut cursor = cs_start;
            while cursor + 2 <= cs_end {
                let cs = read_be16(payload, cursor)?;
                if !is_grease_u16(cs) && notable.len() < 4 {
                    notable.push(format_cipher_suite(cs));
                }
                cursor += 2;
            }
            let detail = if notable.is_empty() {
                format!("{count} suites")
            } else {
                format!("{count} suites ({})", notable.join(", "))
            };
            push_field(
                fields,
                "TLS Cipher Suites",
                detail,
                payload_offset.checked_add(pos)?,
                2 + cs_len,
            );
            pos = cs_end;
        } else {
            return Some("TLS ClientHello".to_string());
        }
    }

    // Compression Methods
    if pos < body_end {
        let comp_len = usize::from(*payload.get(pos)?);
        let comp_end = pos.checked_add(1)?.checked_add(comp_len)?;
        if comp_end > body_end {
            return Some("TLS ClientHello".to_string());
        }
        pos = comp_end;
    }

    // Extensions
    let mut alpn_list: Vec<String> = Vec::new();
    if pos.checked_add(2).is_some_and(|end| end <= body_end) {
        let ext_total = usize::from(read_be16(payload, pos)?);
        let mut ext_pos = pos.checked_add(2)?;
        if let Some(ext_declared_end) = ext_pos
            .checked_add(ext_total)
            .filter(|&end| end <= declared_body_end)
        {
            let ext_end = ext_declared_end.min(body_end);
            let mut ext_count = 0usize;

            while ext_pos.checked_add(4).is_some_and(|e| e <= ext_end) && ext_count < 128 {
                ext_count += 1;
                let ext_type = read_be16(payload, ext_pos)?;
                let ext_len = usize::from(read_be16(payload, ext_pos + 2)?);
                let data_start = ext_pos.checked_add(4)?;
                let data_end = data_start.checked_add(ext_len)?;
                if data_end > ext_end {
                    break;
                }

                match ext_type {
                    // Server Name Indication (SNI)
                    0x0000 => {
                        if let Some((sni, sni_rel_off, sni_len)) =
                            parse_tls_sni(payload, data_start, data_end)
                        {
                            push_field(
                                fields,
                                "TLS SNI",
                                sni.clone(),
                                payload_offset.checked_add(sni_rel_off)?,
                                sni_len,
                            );
                            *host_or_sni = Some(sni);
                        }
                    }
                    // ALPN
                    0x0010 => {
                        let protos = parse_tls_alpn(payload, data_start, data_end);
                        if !protos.is_empty() {
                            push_field(
                                fields,
                                "TLS ALPN",
                                protos.join(", "),
                                payload_offset.checked_add(data_start)?,
                                ext_len,
                            );
                            alpn_list = protos;
                        }
                    }
                    // Supported Versions (ClientHello format: 1B list_len + 2B versions)
                    0x002b => {
                        offered_versions =
                            format_tls_offered_versions(payload, data_start, data_end);
                        if !offered_versions.is_empty() {
                            push_field(
                                fields,
                                "客户端提供 (Supported Versions)",
                                offered_versions.clone(),
                                payload_offset.checked_add(data_start)?,
                                ext_len,
                            );
                        }
                    }
                    // Supported Groups
                    0x000a => {
                        let groups = parse_tls_supported_groups(payload, data_start, data_end);
                        if !groups.is_empty() {
                            push_field(
                                fields,
                                "TLS Supported Groups",
                                groups.join(", "),
                                payload_offset.checked_add(data_start)?,
                                ext_len,
                            );
                        }
                    }
                    _ => {}
                }

                ext_pos = data_end;
            }
        }
    }

    let mut summary = String::from("TLS ClientHello");
    if !offered_versions.is_empty() {
        summary.push_str(" · 客户端提供 ");
        summary.push_str(&offered_versions);
    }
    if let Some(sni) = host_or_sni.as_deref() {
        summary.push_str(" · SNI ");
        summary.push_str(sni);
    }
    if !alpn_list.is_empty() {
        summary.push_str(" · ALPN ");
        for (i, p) in alpn_list.iter().enumerate() {
            if i > 0 {
                summary.push_str(", ");
            }
            summary.push_str(p);
        }
    }
    Some(summary)
}

fn decode_tls_server_hello(
    payload: &[u8],
    payload_offset: usize,
    declared_body_end: usize,
    fields: &mut Vec<L7Field>,
) -> Option<String> {
    let hello = parse_tls_server_hello(payload, declared_body_end)?;
    push_field(
        fields,
        "Hello 兼容版本 (Legacy Version)",
        format!("0x{:04x}", hello.legacy_version),
        payload_offset + 9,
        2,
    );
    if let Some(random) = hello.random {
        push_field(
            fields,
            "TLS Server Random",
            if hello.is_retry_request() {
                "HelloRetryRequest magic (32B)".to_string()
            } else {
                format!("32B ({})", hex_bytes(random, 8))
            },
            payload_offset + 11,
            32,
        );
    }
    if let Some(session_id) = hello.session_id {
        push_field(
            fields,
            "TLS Session ID",
            format!("{} bytes", session_id.len() - 1),
            payload_offset + 43,
            session_id.len(),
        );
        if let Some(cs) = hello.cipher_suite {
            push_field(
                fields,
                "TLS Selected Cipher Suite",
                format!("{} (0x{cs:04x})", format_cipher_suite(cs)),
                payload_offset + 43 + session_id.len(),
                2,
            );
        }
    }
    if let Some((protos, pos, len)) = &hello.alpn {
        push_field(
            fields,
            "TLS ALPN",
            protos.join(", "),
            payload_offset + pos,
            *len,
        );
    }
    if let Some((version, pos)) = hello.selected_version {
        push_field(
            fields,
            "服务端选择 (Selected Version)",
            format!("{} (0x{version:04x})", tls_version_name(version)),
            payload_offset + pos,
            2,
        );
    }
    Some(hello.summary())
}

fn parse_tls_sni(payload: &[u8], start: usize, end: usize) -> Option<(String, usize, usize)> {
    let ext = payload.get(start..end)?;
    if ext.len() < 2 {
        return None;
    }
    let list_len = usize::from(read_be16(ext, 0)?);
    if list_len == 0 || 2usize.checked_add(list_len)? != ext.len() {
        return None;
    }
    let mut pos = 2usize;
    let mut first_host: Option<(String, usize, usize)> = None;
    while pos < ext.len() {
        if pos.checked_add(3)? > ext.len() {
            return None;
        }
        let name_type = ext[pos];
        let name_len = usize::from(read_be16(ext, pos + 1)?);
        let name_start = pos.checked_add(3)?;
        let name_end = name_start.checked_add(name_len)?;
        if name_end > ext.len() {
            return None;
        }
        if first_host.is_none() && name_type == 0 && name_len > 0 && name_len <= 255 {
            let bytes = &ext[name_start..name_end];
            if let Ok(host) = std::str::from_utf8(bytes) {
                if host.bytes().all(|b| b.is_ascii_graphic()) {
                    first_host = Some((host.to_string(), start.checked_add(name_start)?, name_len));
                }
            }
        }
        pos = name_end;
    }
    first_host
}

fn parse_tls_alpn(payload: &[u8], start: usize, end: usize) -> Vec<String> {
    let Some(ext) = payload.get(start..end) else {
        return Vec::new();
    };
    if ext.len() < 2 {
        return Vec::new();
    }
    let Some(list_len) = read_be16(ext, 0).map(usize::from) else {
        return Vec::new();
    };
    if list_len < 2 || 2usize.checked_add(list_len) != Some(ext.len()) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut pos = 2usize;
    while pos < ext.len() {
        let proto_len = usize::from(ext[pos]);
        pos += 1;
        let Some(proto_end) = pos.checked_add(proto_len) else {
            return Vec::new();
        };
        if proto_len == 0 || proto_end > ext.len() {
            return Vec::new();
        }
        if out.len() < 16 {
            if let Ok(proto) = std::str::from_utf8(&ext[pos..proto_end]) {
                if proto.bytes().all(|b| b.is_ascii_graphic()) {
                    out.push(proto.to_string());
                }
            }
        }
        pos = proto_end;
    }
    out
}

fn format_tls_offered_versions(payload: &[u8], start: usize, end: usize) -> String {
    let mut out = Vec::new();
    let Some(ext) = payload.get(start..end) else {
        return String::new();
    };
    let Some(&list_len_u8) = ext.first() else {
        return String::new();
    };
    let list_len = usize::from(list_len_u8);
    if list_len < 2 || list_len % 2 != 0 || 1usize.checked_add(list_len) != Some(ext.len()) {
        return String::new();
    }
    let mut pos = 1usize;
    while pos + 2 <= ext.len() && out.len() < 16 {
        if let Some(ver) = read_be16(ext, pos) {
            if is_valid_tls_version(ver) && !out.contains(&ver) {
                out.push(ver);
            }
        }
        pos += 2;
    }
    out.into_iter()
        .map(tls_version_name)
        .collect::<Vec<_>>()
        .join(", ")
}

fn parse_tls_supported_groups(payload: &[u8], start: usize, end: usize) -> Vec<String> {
    let mut out = Vec::new();
    let Some(ext) = payload.get(start..end) else {
        return out;
    };
    let Some(list_len) = read_be16(ext, 0).map(usize::from) else {
        return out;
    };
    if list_len < 2 || list_len % 2 != 0 || 2usize.checked_add(list_len) != Some(ext.len()) {
        return out;
    }
    let mut pos = 2usize;
    while pos + 2 <= ext.len() && out.len() < 8 {
        if let Some(group) = read_be16(ext, pos) {
            if !is_grease_u16(group) {
                if let Some(name) = tls_group_name(group) {
                    out.push(name.to_string());
                }
            }
        }
        pos += 2;
    }
    out
}

// ============================================================================
// 3. HTTP/1.x Decoder
// ============================================================================

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

fn find_line_end(data: &[u8], start: usize, max_scan: usize) -> Option<(usize, usize)> {
    let limit = data.len().min(start.saturating_add(max_scan));
    let mut i = start;
    while i < limit {
        if data[i] == b'\n' {
            let content_end = if i > start && data[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            return Some((content_end, i + 1));
        }
        i += 1;
    }
    None
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn trim_http_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn parse_http_content_length(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse::<usize>().ok()
}

fn inspect_http_summary(payload: &[u8]) -> Option<L7QuickSummary> {
    let is_response = payload.starts_with(b"HTTP/1.1 ") || payload.starts_with(b"HTTP/1.0 ");
    let matched_method = if !is_response {
        HTTP_METHODS
            .iter()
            .copied()
            .find(|m| payload.starts_with(m))
    } else {
        None
    };

    if !is_response && matched_method.is_none() {
        return None;
    }

    let (line_end, mut pos) = find_line_end(payload, 0, 4096)?;
    let first_line_bytes = payload.get(0..line_end)?;
    let first_line = std::str::from_utf8(first_line_bytes).ok()?;
    if first_line.bytes().any(|b| b < 0x20 && b != b'\t') {
        return None;
    }

    let summary_head: String;
    let is_error: bool;

    if is_response {
        let rest = first_line.get(9..)?;
        let (code_str, reason_str) = match rest.find(' ') {
            Some(sp) => (&rest[..sp], rest[sp + 1..].trim()),
            None => (rest, ""),
        };
        if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let status_code = code_str.parse::<u16>().ok()?;
        is_error = status_code >= 500;
        summary_head = if !reason_str.is_empty() {
            format!("HTTP {code_str} {reason_str}")
        } else {
            format!("HTTP {code_str}")
        };
    } else {
        let method_with_sp = matched_method?;
        let method_len = method_with_sp.len() - 1;
        let method = first_line.get(0..method_len)?;
        let after_method = first_line.get(method_len + 1..)?;
        let last_sp = after_method.rfind(' ')?;
        let uri = after_method.get(0..last_sp)?;
        let version = after_method.get(last_sp + 1..)?;
        if uri.is_empty() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
            return None;
        }
        is_error = false;
        summary_head = format!("HTTP {method} {}", truncate_str(uri, 64));
    }

    let mut host: Option<String> = None;
    let mut content_type: Option<String> = None;
    let mut header_count = 0usize;

    while pos < payload.len() && header_count < 32 {
        let Some((hdr_end, next_pos)) = find_line_end(payload, pos, 4096) else {
            break;
        };
        if hdr_end == pos {
            break;
        }
        let line_bytes = payload.get(pos..hdr_end)?;
        let Some(colon) = line_bytes.iter().position(|&b| b == b':') else {
            break;
        };
        let name_bytes = &line_bytes[..colon];
        if name_bytes.is_empty() || !name_bytes.iter().copied().all(is_http_token_byte) {
            break;
        }
        if !is_response && host.is_none() && name_bytes.eq_ignore_ascii_case(b"host") {
            let val_bytes = trim_http_ows(&line_bytes[colon + 1..]);
            if !val_bytes.is_empty() {
                host = Some(String::from_utf8_lossy(val_bytes).into_owned());
                break;
            }
        } else if is_response
            && content_type.is_none()
            && name_bytes.eq_ignore_ascii_case(b"content-type")
        {
            let val_bytes = trim_http_ows(&line_bytes[colon + 1..]);
            if !val_bytes.is_empty() {
                let raw = String::from_utf8_lossy(val_bytes);
                let ct_short = raw.split(';').next().unwrap_or(&raw).trim();
                if !ct_short.is_empty() {
                    content_type = Some(ct_short.to_owned());
                }
                break;
            }
        }
        header_count += 1;
        pos = next_pos;
    }

    let summary = if is_response {
        if let Some(ct_short) = content_type.as_deref() {
            format!("{summary_head} · {ct_short}")
        } else {
            summary_head
        }
    } else if let Some(h) = host.as_deref() {
        format!("{summary_head} · Host {h}")
    } else {
        summary_head
    };

    Some(L7QuickSummary {
        protocol: L7Protocol::Http,
        summary,
        host_or_sni: host,
        is_error,
    })
}

fn decode_http(payload: &[u8], payload_offset: usize) -> Option<L7Layer> {
    let is_response = payload.starts_with(b"HTTP/1.1 ") || payload.starts_with(b"HTTP/1.0 ");
    let matched_method = if !is_response {
        HTTP_METHODS
            .iter()
            .copied()
            .find(|m| payload.starts_with(m))
    } else {
        None
    };

    if !is_response && matched_method.is_none() {
        return None;
    }

    let (line_end, mut pos) = find_line_end(payload, 0, 4096)?;
    let first_line_bytes = payload.get(0..line_end)?;
    let first_line = std::str::from_utf8(first_line_bytes).ok()?;
    if first_line.bytes().any(|b| b < 0x20 && b != b'\t') {
        return None;
    }

    let mut fields = Vec::with_capacity(12);
    let summary_head: String;
    let title: &'static str;
    let mut status_code: Option<u16> = None;

    if is_response {
        // HTTP/1.x <3-digit status> [reason]
        let version = first_line.get(0..8)?;
        let rest = first_line.get(9..)?;
        let (code_str, reason_str) = match rest.find(' ') {
            Some(sp) => (&rest[..sp], rest[sp + 1..].trim()),
            None => (rest, ""),
        };
        if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        status_code = code_str.parse::<u16>().ok();

        title = "Hypertext Transfer Protocol (HTTP/1.x Response)";
        push_field(
            &mut fields,
            "HTTP Status Line",
            first_line,
            payload_offset,
            line_end,
        );
        push_field(&mut fields, "HTTP Version", version, payload_offset, 8);
        push_field(
            &mut fields,
            "HTTP Status Code",
            code_str,
            payload_offset.checked_add(9)?,
            3,
        );
        if !reason_str.is_empty() {
            let reason_start = 9 + code_str.len() + 1;
            let reason_len = line_end.saturating_sub(reason_start);
            push_field(
                &mut fields,
                "HTTP Reason Phrase",
                reason_str,
                payload_offset.checked_add(reason_start)?,
                reason_len,
            );
            summary_head = format!("HTTP {code_str} {reason_str}");
        } else {
            summary_head = format!("HTTP {code_str}");
        }
    } else {
        // <METHOD> <URI> HTTP/1.x
        let method_with_sp = matched_method?;
        let method_len = method_with_sp.len() - 1;
        let method = first_line.get(0..method_len)?;
        let after_method = first_line.get(method_len + 1..)?;
        let last_sp = after_method.rfind(' ')?;
        let uri = after_method.get(0..last_sp)?;
        let version = after_method.get(last_sp + 1..)?;
        if uri.is_empty() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
            return None;
        }
        let uri_start = method_len + 1;
        let ver_start = uri_start + last_sp + 1;

        title = "Hypertext Transfer Protocol (HTTP/1.x Request)";
        push_field(
            &mut fields,
            "HTTP Request Line",
            first_line,
            payload_offset,
            line_end,
        );
        push_field(
            &mut fields,
            "HTTP Method",
            method,
            payload_offset,
            method_len,
        );
        push_field(
            &mut fields,
            "HTTP URI",
            uri,
            payload_offset.checked_add(uri_start)?,
            uri.len(),
        );
        push_field(
            &mut fields,
            "HTTP Version",
            version,
            payload_offset.checked_add(ver_start)?,
            version.len(),
        );
        summary_head = format!("HTTP {method} {}", truncate_str(uri, 64));
    }

    // Parse headers on raw &[u8] (capped at 32) so non-UTF-8 obs-text bytes never abort
    // header parsing or lose subsequent headers.
    let mut host: Option<String> = None;
    let mut content_type: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut conflicting_content_length = false;
    let mut has_transfer_encoding = false;
    let mut header_count = 0usize;
    let mut body_start: Option<usize> = None;

    while pos < payload.len() && header_count < 32 {
        let Some((hdr_end, next_pos)) = find_line_end(payload, pos, 4096) else {
            break;
        };
        if hdr_end == pos {
            // Empty line separates headers from body.
            body_start = Some(next_pos);
            break;
        }
        let line_bytes = payload.get(pos..hdr_end)?;
        let Some(colon) = line_bytes.iter().position(|&b| b == b':') else {
            break;
        };
        let name_bytes = &line_bytes[..colon];
        if name_bytes.is_empty() || !name_bytes.iter().copied().all(is_http_token_byte) {
            break;
        }
        let name_raw = std::str::from_utf8(name_bytes).ok()?;
        let val_bytes = trim_http_ows(&line_bytes[colon + 1..]);
        let value = String::from_utf8_lossy(val_bytes).into_owned();
        push_field(
            &mut fields,
            format!("HTTP Header: {name_raw}"),
            value.clone(),
            payload_offset.checked_add(pos)?,
            hdr_end - pos,
        );
        if name_raw.eq_ignore_ascii_case("host") && host.is_none() && !value.is_empty() {
            host = Some(value);
        } else if name_raw.eq_ignore_ascii_case("content-type")
            && content_type.is_none()
            && !value.is_empty()
        {
            content_type = Some(value);
        } else if name_raw.eq_ignore_ascii_case("content-length") {
            if let Some(parsed) = parse_http_content_length(val_bytes) {
                match content_length {
                    None => content_length = Some(parsed),
                    Some(prev) if prev == parsed => {}
                    Some(_) => conflicting_content_length = true,
                }
            } else {
                conflicting_content_length = true;
            }
        } else if name_raw.eq_ignore_ascii_case("transfer-encoding") && !val_bytes.is_empty() {
            has_transfer_encoding = true;
        }
        header_count += 1;
        pos = next_pos;
    }

    let mut layer_len = payload.len();
    if let Some(b_start) = body_start {
        let remaining = payload.len().saturating_sub(b_start);
        let is_bodyless_response = is_response
            && status_code.is_some_and(|c| (100..=199).contains(&c) || c == 204 || c == 304);

        if is_bodyless_response {
            layer_len = b_start;
        } else if has_transfer_encoding {
            if remaining > 0 {
                push_field(
                    &mut fields,
                    "HTTP Body",
                    format!("{remaining} bytes captured"),
                    payload_offset.checked_add(b_start)?,
                    remaining,
                );
                layer_len = b_start + remaining;
            } else {
                layer_len = b_start;
            }
        } else if let Some(cl) = content_length.filter(|_| !conflicting_content_length) {
            let body_len = cl.min(remaining);
            if body_len > 0 {
                let body_desc = if body_len < cl {
                    format!("{body_len} / {cl} bytes captured")
                } else {
                    format!("{body_len} bytes captured")
                };
                push_field(
                    &mut fields,
                    "HTTP Body",
                    body_desc,
                    payload_offset.checked_add(b_start)?,
                    body_len,
                );
            }
            layer_len = b_start + body_len;
        } else if is_response {
            // Non-bodyless HTTP/1.x response without Content-Length or Transfer-Encoding is
            // delimited by connection close.
            if remaining > 0 {
                push_field(
                    &mut fields,
                    "HTTP Body",
                    format!("{remaining} bytes captured"),
                    payload_offset.checked_add(b_start)?,
                    remaining,
                );
                layer_len = b_start + remaining;
            } else {
                layer_len = b_start;
            }
        } else {
            // RFC 9112 §6.3: requests without Content-Length or Transfer-Encoding have no body;
            // do not mislabel subsequent pipelined request bytes as a body.
            layer_len = b_start;
        }
    }

    let summary = if is_response {
        if let Some(ct) = content_type.as_deref() {
            let ct_short = ct.split(';').next().unwrap_or(ct).trim();
            format!("{summary_head} · {ct_short}")
        } else {
            summary_head
        }
    } else if let Some(h) = host.as_deref() {
        format!("{summary_head} · Host {h}")
    } else {
        summary_head
    };

    Some(L7Layer {
        protocol: L7Protocol::Http,
        title: title.to_string(),
        summary,
        host_or_sni: host,
        offset: payload_offset,
        len: layer_len,
        fields,
    })
}

// ============================================================================
// 4. QUIC Decoder (RFC 9000 / RFC 9369)
// ============================================================================

/// Decode an RFC 9000 variable-length integer at `offset`.
/// Returns `(value, encoded_byte_len)`.
fn read_quic_varint(data: &[u8], offset: usize) -> Option<(u64, usize)> {
    let first = *data.get(offset)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    let bytes = data.get(offset..offset.checked_add(len)?)?;
    let val = match len {
        1 => u64::from(bytes[0] & 0x3f),
        2 => u64::from(u16::from_be_bytes([bytes[0] & 0x3f, bytes[1]])),
        4 => u64::from(u32::from_be_bytes([
            bytes[0] & 0x3f,
            bytes[1],
            bytes[2],
            bytes[3],
        ])),
        8 => u64::from_be_bytes([
            bytes[0] & 0x3f,
            bytes[1],
            bytes[2],
            bytes[3],
            bytes[4],
            bytes[5],
            bytes[6],
            bytes[7],
        ]),
        _ => return None,
    };
    Some((val, len))
}

fn quic_version_info(version: u32) -> Option<(String, String)> {
    match version {
        0x0000_0001 => Some(("QUIC v1 (RFC 9000)".to_string(), "QUIC v1".to_string())),
        0x6b33_43cf => Some(("QUIC v2 (RFC 9369)".to_string(), "QUIC v2".to_string())),
        0x0000_0000 => Some(("Version Negotiation".to_string(), "QUIC".to_string())),
        v if (v & 0xffff_ff00) == 0xff00_0000 => {
            let draft = v & 0xff;
            let label = format!("QUIC draft-{draft}");
            Some((label.clone(), label))
        }
        _ => None,
    }
}

fn quic_long_packet_type(version: u32, first_byte: u8) -> &'static str {
    if version == 0 {
        return "Version Negotiation";
    }
    let bits = (first_byte >> 4) & 0x03;
    if version == 0x6b33_43cf {
        // RFC 9369 §3.2 reordered packet type mapping for QUIC v2.
        match bits {
            0 => "Retry",
            1 => "Initial",
            2 => "0-RTT",
            3 => "Handshake",
            _ => "Long",
        }
    } else {
        // RFC 9000 §17.2 mapping for QUIC v1 and drafts.
        match bits {
            0 => "Initial",
            1 => "0-RTT",
            2 => "Handshake",
            3 => "Retry",
            _ => "Long",
        }
    }
}

struct QuicLongPacket {
    ver_short: String,
    pkt_type: &'static str,
    dcid_len: usize,
    scid_len: usize,
    end: usize,
    truncated: bool,
}

fn parse_quic_long_packet(
    payload: &[u8],
    pkt_start: usize,
    payload_offset: usize,
    pkt_index: usize,
    mut fields: Option<&mut Vec<L7Field>>,
) -> Option<QuicLongPacket> {
    let slice = payload.get(pkt_start..)?;
    let first = *slice.first()?;
    if (first & 0x80) == 0 || slice.len() < 7 {
        return None;
    }
    let version = read_be32(slice, 1)?;
    let (ver_long, ver_short) = quic_version_info(version)?;
    // Non-Version-Negotiation packets in RFC 9000/9369 set the Fixed Bit (0x40).
    if version != 0 && (first & 0x40) == 0 {
        return None;
    }

    let max_cid = if version == 0 { 255usize } else { 20usize };
    let dcid_len = usize::from(*slice.get(5)?);
    if dcid_len > max_cid {
        return None;
    }
    let dcid_start = 6usize;
    let dcid_end = dcid_start.checked_add(dcid_len)?;
    let dcid = slice.get(dcid_start..dcid_end)?;

    let scid_len_pos = dcid_end;
    let scid_len = usize::from(*slice.get(scid_len_pos)?);
    if scid_len > max_cid {
        return None;
    }
    let scid_start = scid_len_pos.checked_add(1)?;
    let scid_end = scid_start.checked_add(scid_len)?;
    let scid = slice.get(scid_start..scid_end)?;

    let pkt_type = quic_long_packet_type(version, first);
    let pkt_base = payload_offset.checked_add(pkt_start)?;
    let prefix = if fields.is_some() && pkt_index > 0 {
        format!("Packet #{} · ", pkt_index + 1)
    } else {
        String::new()
    };

    if let Some(f) = fields.as_deref_mut() {
        push_field(
            f,
            format!("{prefix}QUIC Header Form"),
            "Long Header",
            pkt_base,
            1,
        );
        push_field(
            f,
            format!("{prefix}QUIC Packet Type"),
            pkt_type,
            pkt_base,
            1,
        );
        push_field(
            f,
            format!("{prefix}QUIC Version"),
            format!("{ver_long} (0x{version:08x})"),
            pkt_base.checked_add(1)?,
            4,
        );
        push_field(
            f,
            format!("{prefix}QUIC DCID"),
            if dcid_len == 0 {
                "<empty> (0B)".to_string()
            } else {
                format!("{} ({dcid_len}B)", hex_bytes(dcid, 20))
            },
            pkt_base.checked_add(if dcid_len == 0 { 5 } else { dcid_start })?,
            if dcid_len == 0 { 1 } else { dcid_len },
        );
        push_field(
            f,
            format!("{prefix}QUIC SCID"),
            if scid_len == 0 {
                "<empty> (0B)".to_string()
            } else {
                format!("{} ({scid_len}B)", hex_bytes(scid, 20))
            },
            pkt_base.checked_add(if scid_len == 0 {
                scid_len_pos
            } else {
                scid_start
            })?,
            if scid_len == 0 { 1 } else { scid_len },
        );
    }

    let mut pos = scid_end;
    let mut pkt_end = slice.len();
    let mut truncated = false;

    match pkt_type {
        "Initial" => {
            if let Some((token_len_u64, tok_varint_len)) = read_quic_varint(slice, pos) {
                if let Some(f) = fields.as_deref_mut() {
                    push_field(
                        f,
                        format!("{prefix}QUIC Token Length"),
                        format!("{token_len_u64} bytes"),
                        pkt_base.checked_add(pos)?,
                        tok_varint_len,
                    );
                }
                pos = pos.checked_add(tok_varint_len)?;
                let token_end_opt = usize::try_from(token_len_u64)
                    .ok()
                    .and_then(|n| pos.checked_add(n))
                    .filter(|&e| e <= slice.len());
                if let Some(token_end) = token_end_opt {
                    let token_len = token_end - pos;
                    if token_len > 0 {
                        if let Some(f) = fields.as_deref_mut() {
                            push_field(
                                f,
                                format!("{prefix}QUIC Token"),
                                format!(
                                    "{} ({token_len}B)",
                                    hex_bytes(slice.get(pos..token_end)?, 16)
                                ),
                                pkt_base.checked_add(pos)?,
                                token_len,
                            );
                        }
                    }
                    pos = token_end;
                    if let Some((pkt_len_u64, pkt_varint_len)) = read_quic_varint(slice, pos) {
                        let len_end = pos.checked_add(pkt_varint_len)?;
                        let declared_end = usize::try_from(pkt_len_u64)
                            .ok()
                            .and_then(|n| len_end.checked_add(n));
                        if let Some(end) = declared_end.filter(|&e| e <= slice.len()) {
                            if let Some(f) = fields.as_deref_mut() {
                                push_field(
                                    f,
                                    format!("{prefix}QUIC Packet Length"),
                                    format!("{pkt_len_u64} bytes"),
                                    pkt_base.checked_add(pos)?,
                                    pkt_varint_len,
                                );
                            }
                            pkt_end = end;
                        } else {
                            if let Some(f) = fields.as_deref_mut() {
                                let captured_body = slice.len().saturating_sub(len_end);
                                push_field(
                                    f,
                                    format!("{prefix}QUIC Packet Length"),
                                    format!(
                                        "{pkt_len_u64} bytes (truncated, {captured_body}B captured)"
                                    ),
                                    pkt_base.checked_add(pos)?,
                                    pkt_varint_len,
                                );
                            }
                            pkt_end = slice.len();
                            truncated = true;
                        }
                    } else {
                        if let Some(f) = fields.as_deref_mut() {
                            push_field(
                                f,
                                format!("{prefix}QUIC Header Status"),
                                "Truncated (incomplete packet length header)",
                                pkt_base,
                                slice.len(),
                            );
                        }
                        pkt_end = slice.len();
                        truncated = true;
                    }
                } else {
                    if let Some(f) = fields.as_deref_mut() {
                        push_field(
                            f,
                            format!("{prefix}QUIC Header Status"),
                            "Truncated (incomplete token)",
                            pkt_base,
                            slice.len(),
                        );
                    }
                    pkt_end = slice.len();
                    truncated = true;
                }
            } else {
                if let Some(f) = fields.as_deref_mut() {
                    push_field(
                        f,
                        format!("{prefix}QUIC Header Status"),
                        "Truncated (incomplete token length header)",
                        pkt_base,
                        slice.len(),
                    );
                }
                pkt_end = slice.len();
                truncated = true;
            }
        }
        "0-RTT" | "Handshake" => {
            if let Some((pkt_len_u64, pkt_varint_len)) = read_quic_varint(slice, pos) {
                let len_end = pos.checked_add(pkt_varint_len)?;
                let declared_end = usize::try_from(pkt_len_u64)
                    .ok()
                    .and_then(|n| len_end.checked_add(n));
                if let Some(end) = declared_end.filter(|&e| e <= slice.len()) {
                    if let Some(f) = fields.as_deref_mut() {
                        push_field(
                            f,
                            format!("{prefix}QUIC Packet Length"),
                            format!("{pkt_len_u64} bytes"),
                            pkt_base.checked_add(pos)?,
                            pkt_varint_len,
                        );
                    }
                    pkt_end = end;
                } else {
                    if let Some(f) = fields.as_deref_mut() {
                        let captured_body = slice.len().saturating_sub(len_end);
                        push_field(
                            f,
                            format!("{prefix}QUIC Packet Length"),
                            format!("{pkt_len_u64} bytes (truncated, {captured_body}B captured)"),
                            pkt_base.checked_add(pos)?,
                            pkt_varint_len,
                        );
                    }
                    pkt_end = slice.len();
                    truncated = true;
                }
            } else {
                if let Some(f) = fields.as_deref_mut() {
                    push_field(
                        f,
                        format!("{prefix}QUIC Header Status"),
                        "Truncated (incomplete packet length header)",
                        pkt_base,
                        slice.len(),
                    );
                }
                pkt_end = slice.len();
                truncated = true;
            }
        }
        "Version Negotiation" => {
            if let Some(f) = fields.as_deref_mut() {
                let mut offered = Vec::new();
                let start_pos = pos;
                while pos.checked_add(4).is_some_and(|e| e <= slice.len()) && offered.len() < 16 {
                    let v = read_be32(slice, pos)?;
                    offered.push(format!("0x{v:08x}"));
                    pos += 4;
                }
                if !offered.is_empty() {
                    push_field(
                        f,
                        format!("{prefix}QUIC Supported Versions"),
                        offered.join(", "),
                        pkt_base.checked_add(start_pos)?,
                        pos - start_pos,
                    );
                }
            }
        }
        _ => {}
    }

    Some(QuicLongPacket {
        ver_short,
        pkt_type,
        dcid_len,
        scid_len,
        end: pkt_start.checked_add(pkt_end)?,
        truncated,
    })
}

const SUSPECTED_QUIC_SHORT_SUMMARY: &str = "疑似 QUIC · 短首部（无握手上下文）";

fn inspect_quic_summary(src_port: u16, dst_port: u16, payload: &[u8]) -> Option<L7QuickSummary> {
    let first = *payload.first()?;
    let quic_port = src_port == 443 || dst_port == 443 || src_port == 8443 || dst_port == 8443;

    if (first & 0x80) != 0 {
        let first_pkt = parse_quic_long_packet(payload, 0, 0, 0, None)?;
        let mut total_end = first_pkt.end;
        let mut any_truncated = first_pkt.truncated;
        let mut pkt_types = [""; 8];
        pkt_types[0] = first_pkt.pkt_type;
        let mut pkt_count = 1usize;

        while !any_truncated && total_end < payload.len() && pkt_count < 8 {
            if let Some(next_pkt) = parse_quic_long_packet(payload, total_end, 0, pkt_count, None) {
                total_end = next_pkt.end;
                any_truncated |= next_pkt.truncated;
                pkt_types[pkt_count] = next_pkt.pkt_type;
                pkt_count += 1;
                continue;
            }
            let rem = &payload[total_end..];
            if quic_port && rem.len() >= 18 && (rem[0] & 0x80) == 0 && (rem[0] & 0x40) != 0 {
                pkt_types[pkt_count] = "1-RTT";
                pkt_count += 1;
            }
            break;
        }

        let mut summary = String::with_capacity(64);
        summary.push_str(&first_pkt.ver_short);
        summary.push(' ');
        for (i, label) in pkt_types[..pkt_count].iter().enumerate() {
            if i > 0 {
                summary.push_str(" + ");
            }
            summary.push_str(label);
        }
        let _ = write!(
            summary,
            " · DCID {}B · SCID {}B",
            first_pkt.dcid_len, first_pkt.scid_len
        );
        if any_truncated {
            summary.push_str(" (truncated)");
        }
        return Some(L7QuickSummary {
            protocol: L7Protocol::Quic,
            summary,
            host_or_sni: None,
            is_error: false,
        });
    }

    if quic_port && payload.len() >= 18 && (first & 0x40) != 0 {
        return Some(L7QuickSummary {
            protocol: L7Protocol::Quic,
            summary: SUSPECTED_QUIC_SHORT_SUMMARY.to_string(),
            host_or_sni: None,
            is_error: false,
        });
    }

    None
}

fn decode_quic(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    payload_offset: usize,
) -> Option<L7Layer> {
    let first = *payload.first()?;
    let quic_port = src_port == 443 || dst_port == 443 || src_port == 8443 || dst_port == 8443;

    // Long Header (with coalesced QUIC packet support & accurate packet boundary spans)
    if (first & 0x80) != 0 {
        let mut fields = Vec::with_capacity(8);
        let first_pkt = parse_quic_long_packet(payload, 0, payload_offset, 0, Some(&mut fields))?;
        let mut total_end = first_pkt.end;
        let mut any_truncated = first_pkt.truncated;
        let mut pkt_types = vec![first_pkt.pkt_type];
        let mut pkt_idx = 1usize;

        while !any_truncated && total_end < payload.len() && pkt_idx < 8 {
            if let Some(next_pkt) = parse_quic_long_packet(
                payload,
                total_end,
                payload_offset,
                pkt_idx,
                Some(&mut fields),
            ) {
                total_end = next_pkt.end;
                any_truncated |= next_pkt.truncated;
                pkt_types.push(next_pkt.pkt_type);
                pkt_idx += 1;
                continue;
            }
            // Trailing coalesced 1-RTT Short Header packet on standard QUIC ports.
            let rem = &payload[total_end..];
            if quic_port && rem.len() >= 18 && (rem[0] & 0x80) == 0 && (rem[0] & 0x40) != 0 {
                let pkt_base = payload_offset.checked_add(total_end)?;
                let prefix = format!("Packet #{} · ", pkt_idx + 1);
                push_field(
                    &mut fields,
                    format!("{prefix}QUIC Header Form"),
                    "Short Header (1-RTT)",
                    pkt_base,
                    1,
                );
                push_field(
                    &mut fields,
                    format!("{prefix}QUIC Protected Payload"),
                    format!("{} bytes", rem.len() - 1),
                    pkt_base.checked_add(1)?,
                    rem.len() - 1,
                );
                pkt_types.push("1-RTT");
                total_end = payload.len();
            }
            break;
        }

        let types_label = pkt_types.join(" + ");
        let trunc_suffix = if any_truncated { " (truncated)" } else { "" };
        let summary = format!(
            "{} {types_label} · DCID {}B · SCID {}B{trunc_suffix}",
            first_pkt.ver_short, first_pkt.dcid_len, first_pkt.scid_len
        );
        return Some(L7Layer {
            protocol: L7Protocol::Quic,
            title: "QUIC Transport Protocol".to_string(),
            summary,
            host_or_sni: None,
            offset: payload_offset,
            len: total_end,
            fields,
        });
    }

    // Without connection context these bytes only resemble a QUIC short header.
    if quic_port && payload.len() >= 18 && (first & 0x40) != 0 {
        let spin = (first & 0x20) != 0;
        let mut fields = Vec::with_capacity(3);
        push_field(&mut fields, "首部形式", "疑似短首部", payload_offset, 1);
        push_field(
            &mut fields,
            "疑似 Spin Bit",
            if spin { "1" } else { "0" },
            payload_offset,
            1,
        );
        push_field(
            &mut fields,
            "未解析载荷（疑似加密）",
            format!("{} 字节", payload.len() - 1),
            payload_offset.checked_add(1)?,
            payload.len() - 1,
        );
        return Some(L7Layer {
            protocol: L7Protocol::Quic,
            title: "疑似 QUIC".to_string(),
            summary: SUSPECTED_QUIC_SHORT_SUMMARY.to_string(),
            host_or_sni: None,
            offset: payload_offset,
            len: payload.len(),
            fields,
        });
    }

    None
}

// ============================================================================
// 5. DHCP Decoder (UDP 67 <-> 68)
// ============================================================================

const DHCP_MAGIC_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];

fn dhcp_message_type_name(code: u8) -> &'static str {
    match code {
        1 => "Discover",
        2 => "Offer",
        3 => "Request",
        4 => "Decline",
        5 => "ACK",
        6 => "NAK",
        7 => "Release",
        8 => "Inform",
        _ => "Unknown",
    }
}

fn format_ipv4(bytes: &[u8]) -> Option<Ipv4Addr> {
    if bytes.len() != 4 {
        return None;
    }
    Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
}

fn format_mac(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(bytes.len() * 3 - 1);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

fn format_ipv4_list(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let mut ips = Vec::with_capacity(bytes.len() / 4);
    for chunk in bytes.chunks_exact(4) {
        ips.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]).to_string());
    }
    Some(ips.join(", "))
}

fn inspect_dhcp_summary(payload: &[u8], require_msg_type: bool) -> Option<L7QuickSummary> {
    if payload.len() < 240 {
        return None;
    }
    if payload.get(236..240)? != DHCP_MAGIC_COOKIE {
        return None;
    }
    let op = *payload.first()?;
    let op_name = match op {
        1 => "BOOTREQUEST",
        2 => "BOOTREPLY",
        _ => return None,
    };
    let hlen = usize::from(*payload.get(2)?);
    if hlen > 16 {
        return None;
    }
    let yiaddr = format_ipv4(payload.get(16..20)?)?;
    let mac_len = if hlen == 0 { 6 } else { hlen };
    let chaddr_bytes = payload.get(28..28 + mac_len)?;

    let mut msg_type_code: Option<u8> = None;
    let mut msg_type_name: Option<&'static str> = None;
    let mut has_valid_msg_type = false;
    let mut requested_ip: Option<Ipv4Addr> = None;
    let mut lease_time: Option<u32> = None;
    let mut hostname: Option<String> = None;

    let mut pos = 240usize;
    let mut opt_count = 0usize;
    while pos < payload.len() && opt_count < 64 {
        let code = payload[pos];
        if code == 0 {
            pos += 1;
            continue;
        }
        if code == 255 {
            break;
        }
        let Some(&opt_len_u8) = payload.get(pos + 1) else {
            break;
        };
        let opt_len = usize::from(opt_len_u8);
        let Some(data_start) = pos.checked_add(2) else {
            break;
        };
        let Some(data_end) = data_start.checked_add(opt_len) else {
            break;
        };
        let Some(data) = payload.get(data_start..data_end) else {
            break;
        };
        opt_count += 1;

        match code {
            53 if opt_len == 1 => {
                msg_type_code = Some(data[0]);
                msg_type_name = Some(dhcp_message_type_name(data[0]));
                if (1..=8).contains(&data[0]) {
                    has_valid_msg_type = true;
                }
            }
            50 if opt_len == 4 => {
                if let Some(ip) = format_ipv4(data) {
                    requested_ip = Some(ip);
                }
            }
            51 if opt_len == 4 => {
                lease_time = Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]));
            }
            12 if opt_len > 0 => {
                let raw = String::from_utf8_lossy(data);
                let clean: String = raw.chars().take(128).filter(|c| !c.is_control()).collect();
                if !clean.is_empty() {
                    hostname = Some(clean);
                }
            }
            _ => {}
        }

        pos = data_end;
    }

    if require_msg_type && !has_valid_msg_type {
        return None;
    }

    let type_label = msg_type_name.unwrap_or(op_name);
    let summary = if !yiaddr.is_unspecified() {
        match lease_time {
            Some(secs) => format!("DHCP {type_label} · {yiaddr} (lease {secs}s)"),
            None => format!("DHCP {type_label} · {yiaddr}"),
        }
    } else if let Some(req_ip) = requested_ip {
        format!("DHCP {type_label} · {req_ip}")
    } else if let Some(host) = hostname.as_deref() {
        let chaddr = format_mac(chaddr_bytes);
        format!("DHCP {type_label} · {host} ({chaddr})")
    } else {
        let chaddr = format_mac(chaddr_bytes);
        format!("DHCP {type_label} · {chaddr}")
    };

    Some(L7QuickSummary {
        protocol: L7Protocol::Dhcp,
        summary,
        host_or_sni: hostname,
        is_error: msg_type_code == Some(6),
    })
}

fn decode_dhcp(payload: &[u8], payload_offset: usize, require_msg_type: bool) -> Option<L7Layer> {
    if payload.len() < 240 {
        return None;
    }
    if payload.get(236..240)? != DHCP_MAGIC_COOKIE {
        return None;
    }
    let op = *payload.first()?;
    let op_name = match op {
        1 => "BOOTREQUEST",
        2 => "BOOTREPLY",
        _ => return None,
    };

    let raw_hlen = usize::from(*payload.get(2)?);
    if raw_hlen > 16 {
        return None;
    }
    let hlen = raw_hlen;
    let xid = read_be32(payload, 4)?;
    let ciaddr = format_ipv4(payload.get(12..16)?)?;
    let yiaddr = format_ipv4(payload.get(16..20)?)?;
    let siaddr = format_ipv4(payload.get(20..24)?)?;
    let giaddr = format_ipv4(payload.get(24..28)?)?;
    let mac_len = if hlen == 0 { 6 } else { hlen };
    let chaddr = format_mac(payload.get(28..28 + mac_len)?);

    let mut fields = Vec::with_capacity(16);
    push_field(
        &mut fields,
        "DHCP Operation",
        format!("{op_name} ({op})"),
        payload_offset,
        1,
    );
    push_field(
        &mut fields,
        "DHCP Transaction ID",
        format!("0x{xid:08x}"),
        payload_offset.checked_add(4)?,
        4,
    );
    push_field(
        &mut fields,
        "DHCP Client IP (ciaddr)",
        ciaddr.to_string(),
        payload_offset.checked_add(12)?,
        4,
    );
    push_field(
        &mut fields,
        "DHCP Your IP (yiaddr)",
        yiaddr.to_string(),
        payload_offset.checked_add(16)?,
        4,
    );
    push_field(
        &mut fields,
        "DHCP Server IP (siaddr)",
        siaddr.to_string(),
        payload_offset.checked_add(20)?,
        4,
    );
    if !giaddr.is_unspecified() {
        push_field(
            &mut fields,
            "DHCP Relay Agent IP (giaddr)",
            giaddr.to_string(),
            payload_offset.checked_add(24)?,
            4,
        );
    }
    push_field(
        &mut fields,
        "DHCP Client MAC (chaddr)",
        chaddr.clone(),
        payload_offset.checked_add(28)?,
        mac_len,
    );
    push_field(
        &mut fields,
        "DHCP Magic Cookie",
        "63825363 (DHCP)",
        payload_offset.checked_add(236)?,
        4,
    );

    let mut msg_type_name: Option<&'static str> = None;
    let mut has_valid_msg_type = false;
    let mut requested_ip: Option<Ipv4Addr> = None;
    let mut lease_time: Option<u32> = None;
    let mut hostname: Option<String> = None;

    let mut pos = 240usize;
    let mut opt_count = 0usize;
    while pos < payload.len() && opt_count < 64 {
        let code = payload[pos];
        if code == 0 {
            // Pad
            pos += 1;
            continue;
        }
        if code == 255 {
            // End
            break;
        }
        let Some(&opt_len_u8) = payload.get(pos + 1) else {
            break;
        };
        let opt_len = usize::from(opt_len_u8);
        let Some(data_start) = pos.checked_add(2) else {
            break;
        };
        let Some(data_end) = data_start.checked_add(opt_len) else {
            break;
        };
        let Some(data) = payload.get(data_start..data_end) else {
            break;
        };
        let opt_abs = payload_offset.checked_add(pos)?;
        let opt_span = 2 + opt_len;
        opt_count += 1;

        match code {
            53 if opt_len == 1 => {
                let name = dhcp_message_type_name(data[0]);
                msg_type_name = Some(name);
                if (1..=8).contains(&data[0]) {
                    has_valid_msg_type = true;
                }
                push_field(
                    &mut fields,
                    "DHCP Message Type",
                    format!("{name} ({})", data[0]),
                    opt_abs,
                    opt_span,
                );
            }
            50 if opt_len == 4 => {
                if let Some(ip) = format_ipv4(data) {
                    requested_ip = Some(ip);
                    push_field(
                        &mut fields,
                        "DHCP Requested IP",
                        ip.to_string(),
                        opt_abs,
                        opt_span,
                    );
                }
            }
            51 if opt_len == 4 => {
                let secs = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                lease_time = Some(secs);
                push_field(
                    &mut fields,
                    "DHCP Lease Time",
                    format!("{secs}s"),
                    opt_abs,
                    opt_span,
                );
            }
            54 if opt_len == 4 => {
                if let Some(ip) = format_ipv4(data) {
                    push_field(
                        &mut fields,
                        "DHCP Server ID",
                        ip.to_string(),
                        opt_abs,
                        opt_span,
                    );
                }
            }
            1 if opt_len == 4 => {
                if let Some(ip) = format_ipv4(data) {
                    push_field(
                        &mut fields,
                        "DHCP Subnet Mask",
                        ip.to_string(),
                        opt_abs,
                        opt_span,
                    );
                }
            }
            3 => {
                if let Some(list) = format_ipv4_list(data) {
                    push_field(&mut fields, "DHCP Router", list, opt_abs, opt_span);
                }
            }
            6 => {
                if let Some(list) = format_ipv4_list(data) {
                    push_field(&mut fields, "DHCP DNS Servers", list, opt_abs, opt_span);
                }
            }
            12 if opt_len > 0 => {
                let raw = String::from_utf8_lossy(data);
                let clean: String = raw.chars().take(128).filter(|c| !c.is_control()).collect();
                if !clean.is_empty() {
                    hostname = Some(clean.clone());
                    push_field(&mut fields, "DHCP Hostname", clean, opt_abs, opt_span);
                }
            }
            55 if opt_len > 0 => {
                let params = data
                    .iter()
                    .take(24)
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                push_field(
                    &mut fields,
                    "DHCP Parameter Request List",
                    params,
                    opt_abs,
                    opt_span,
                );
            }
            _ => {}
        }

        pos = data_end;
    }

    if require_msg_type && !has_valid_msg_type {
        return None;
    }

    let type_label = msg_type_name.unwrap_or(op_name);
    let summary = if !yiaddr.is_unspecified() {
        match lease_time {
            Some(secs) => format!("DHCP {type_label} · {yiaddr} (lease {secs}s)"),
            None => format!("DHCP {type_label} · {yiaddr}"),
        }
    } else if let Some(req_ip) = requested_ip {
        format!("DHCP {type_label} · {req_ip}")
    } else if let Some(host) = hostname.as_deref() {
        format!("DHCP {type_label} · {host} ({chaddr})")
    } else {
        format!("DHCP {type_label} · {chaddr}")
    };

    Some(L7Layer {
        protocol: L7Protocol::Dhcp,
        title: "Dynamic Host Configuration Protocol (DHCP)".to_string(),
        summary,
        host_or_sni: hostname,
        offset: payload_offset,
        len: payload.len(),
        fields,
    })
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    #[test]
    fn mdns_queries_expose_qu_and_exact_rr_children() {
        let offset = 42;
        let mut msg = vec![0, 0, 0, 0, 0, 1, 0, 6, 0, 1, 0, 2];
        msg.extend(b"\x03foo\x05local\x00\x00\x01\x80\x01");
        let question_class_offset = offset + msg.len() - 2;
        let mut rr_spans = Vec::new();
        for (rr_type, class, rdata) in [
            (1u16, 0x8001u16, &[192, 0, 2, 1][..]),
            (28, 0x8001, &[1; 16][..]),
            (5, 0x8001, &[0xc0, 0x0c]),
            (12, 0x8001, &[0xc0, 0x0c]),
            (33, 0x8001, &[0, 0, 0, 0, 0x1f, 0x90, 0xc0, 0x0c]),
            (16, 0x8001, b"\x03k=v"),
            (12, 0x8001, &[0xc0, 0x0c]),  // Authority
            (1, 0x8001, &[192, 0, 2, 2]), // Additional
            (41, 0x8001, &[]),            // OPT CLASS stores UDP payload size in all 16 bits.
        ] {
            let start = offset + msg.len();
            msg.extend([0xc0, 0x0c]);
            msg.extend(rr_type.to_be_bytes());
            msg.extend(class.to_be_bytes());
            msg.extend(120u32.to_be_bytes());
            msg.extend((rdata.len() as u16).to_be_bytes());
            msg.extend(rdata);
            rr_spans.push((start, rdata.len(), rr_type));
        }
        let quick = inspect_l7_summary(false, 5353, 5353, &msg).unwrap();
        let detail = inspect_l7(false, 5353, 5353, &msg, offset).unwrap();
        assert_eq!(
            (quick.protocol, detail.protocol),
            (L7Protocol::Mdns, L7Protocol::Mdns)
        );
        assert_eq!(quick.summary, detail.summary);
        let qclass = detail
            .fields
            .iter()
            .find(|field| field.name == "DNS QCLASS")
            .unwrap();
        assert_eq!(
            (&*qclass.value, qclass.offset, qclass.len),
            ("IN · 单播响应 (QU)", question_class_offset, 2)
        );
        let records: Vec<_> = detail
            .fields
            .iter()
            .filter(|field| !field.children.is_empty())
            .collect();
        assert_eq!(records.len(), rr_spans.len());
        for (rr, (start, len, rr_type)) in records.into_iter().zip(rr_spans) {
            assert_eq!((rr.offset, rr.len), (start, len + 12));
            let expected = [
                ("TYPE", start + 2, 2),
                ("CLASS", start + 4, 2),
                ("TTL", start + 6, 4),
                ("RDLENGTH", start + 10, 2),
                ("RDATA", start + 12, len),
            ];
            assert_eq!(rr.children.len(), expected.len());
            for (child, span) in rr.children.iter().zip(expected) {
                assert_eq!((child.name.as_str(), child.offset, child.len), span);
            }
            let class = if rr_type == 41 {
                "UDP payload size: 32769 bytes (0x8001)"
            } else {
                "0x8001 · 异常：CLASS 最高位在此处不适用"
            };
            assert_eq!(rr.children[1].value, class);
        }
        let dns = inspect_l7(false, 53, 53500, &msg, offset).unwrap();
        assert_eq!(dns.protocol, L7Protocol::Dns);
        assert!(!dns.fields.iter().any(|field| field.value.contains("(QU)")));
    }

    #[test]
    fn mdns_cache_flush_requires_a_cacheable_rr_in_a_response_to_port_5353() {
        let mut msg = vec![0, 0, 0x84, 0, 0, 1, 0, 1, 0, 1, 0, 3];
        msg.extend(b"\x03foo\x05local\x00\x00\x01\x80\x01");
        for (rtype, data) in [
            (1, &[192, 0, 2, 1][..]),
            (12, &[0xc0, 0x0c]),
            (1, &[192, 0, 2, 2]),
            (250, &[]),
            (41, &[]),
        ] {
            append_dns_test_rr(&mut msg, rtype, 0x8001, data);
        }
        for (flags, dst, expected_flushes) in [(0x84, 5353, 3), (0x84, 53000, 0), (0, 5353, 0)] {
            msg[2] = flags;
            let detail = inspect_l7(false, 5353, dst, &msg, 42).unwrap();
            let classes: Vec<_> = detail
                .fields
                .iter()
                .filter_map(|rr| rr.children.get(1))
                .collect();
            assert_eq!(classes.len(), 5);
            for (i, class) in classes[..4].iter().enumerate() {
                if i < expected_flushes {
                    assert_eq!(class.value, "IN · 缓存刷新 (Cache Flush)");
                } else {
                    assert!(class.value.starts_with("0x8001 · 异常"));
                }
            }
            assert_eq!(classes[4].value, "UDP payload size: 32769 bytes (0x8001)");
            let qclass = detail
                .fields
                .iter()
                .find(|field| field.name == "DNS QCLASS")
                .unwrap();
            if flags & 0x80 != 0 {
                assert!(qclass.value.starts_with("0x8001 · 异常"));
            } else {
                assert_eq!(qclass.value, "IN · 单播响应 (QU)");
            }
        }
    }

    fn append_dns_test_rr(msg: &mut Vec<u8>, rtype: u16, class: u16, rdata: &[u8]) {
        msg.extend([0xc0, 0x0c]);
        msg.extend(rtype.to_be_bytes());
        msg.extend(class.to_be_bytes());
        msg.extend(120u32.to_be_bytes());
        msg.extend((rdata.len() as u16).to_be_bytes());
        msg.extend(rdata);
    }

    #[test]
    fn dns_srv_and_txt_select_exact_wire_bytes_with_tcp_message_local_compression() {
        let mut msg = vec![0, 1, 0x84, 0, 0, 1, 0, 4, 0, 0, 0, 0];
        msg.extend(b"\x03foo\x05local\x00\x00\x21\x00\x01");
        let srv_start = msg.len() + 12;
        append_dns_test_rr(&mut msg, 33, 1, &[0, 1, 0, 2, 0x1f, 0x90, 0xc0, 0x0c]);
        let txt_start = msg.len() + 12;
        append_dns_test_rr(&mut msg, 16, 1, b"\x03k=v\x00\x01b\x04x");
        let long_txt_start = msg.len() + 12;
        append_dns_test_rr(&mut msg, 16, 1, &[0; 17]);
        append_dns_test_rr(&mut msg, 1, 1, &[192, 0, 2, 1]);

        let check_fields = |layer: L7Layer, msg_base, prefix: &str| {
            let mut records = layer
                .fields
                .iter()
                .filter(|field| field.name.starts_with(prefix) && !field.children.is_empty());
            let srv = &records.next().unwrap().children[4].children;
            for (field, (name, text, rel)) in srv.iter().zip([
                ("优先级 (Priority)", "1", 0),
                ("权重 (Weight)", "2", 2),
                ("端口 (Port)", "8080", 4),
                ("目标主机 (Target)", "foo.local", 6),
            ]) {
                assert_eq!(
                    (&*field.name, &*field.value, field.offset, field.len),
                    (name, text, msg_base + srv_start + rel, 2)
                );
            }
            assert_eq!(srv.len(), 4);
            let txt = &records.next().unwrap().children[4].children;
            assert_eq!(txt.len(), 4);
            for (field, (text, rel, len)) in
                txt[..3]
                    .iter()
                    .zip([("\"k=v\"", 0, 4), ("\"\"", 4, 1), ("\"b\"", 5, 2)])
            {
                assert_eq!(
                    (&*field.value, field.offset, field.len),
                    (text, msg_base + txt_start + rel, len)
                );
            }
            assert_eq!((txt[3].offset, txt[3].len), (msg_base + txt_start + 7, 2));
            assert!(txt[3].value.contains("超出 RDLENGTH"));
            let long_txt = &records.next().unwrap().children[4].children;
            assert_eq!(long_txt.len(), 17);
            assert_eq!(
                (long_txt[16].offset, long_txt[16].len),
                (msg_base + long_txt_start + 16, 1)
            );
            assert!(long_txt[16].value.contains("未展开"));
        };
        let base = 42;
        for port in [53, 5353] {
            let layer = inspect_l7(false, port, 53000, &msg, base).unwrap();
            assert_eq!(
                inspect_l7_summary(false, port, 53000, &msg)
                    .unwrap()
                    .summary,
                layer.summary
            );
            check_fields(layer, base, "DNS ");
        }
        let mut tcp = (msg.len() as u16).to_be_bytes().to_vec();
        tcp.extend_from_slice(&msg);
        tcp.extend_from_within(..);
        let layer = inspect_l7(true, 53, 53000, &tcp, base).unwrap();
        check_fields(layer, base + 2 + msg.len() + 2, "Message #2 · ");
    }

    #[test]
    fn ntp_requires_a_full_supported_header_and_exposes_timestamps() {
        let mut payload = [0u8; 48];
        payload[0] = 0x64; // LI=1, v4, server
        payload[1] = 1;
        payload[12..16].copy_from_slice(b"GPS1");
        payload[40..44].copy_from_slice(&12345u32.to_be_bytes());
        payload[47] = 1;
        let offset = 42;
        let quick = inspect_l7_summary(false, 123, 443, &payload).unwrap();
        let detail = inspect_l7(false, 123, 443, &payload, offset).unwrap();
        assert_eq!(quick.protocol, L7Protocol::Ntp);
        assert_eq!(quick.summary, detail.summary);
        assert_eq!(detail.fields[4].value, "GPS1");
        for (field, (start, len)) in
            detail.fields[4..]
                .iter()
                .zip([(12, 4), (16, 8), (24, 8), (32, 8), (40, 8)])
        {
            assert_eq!((field.offset, field.len), (offset + start, len));
        }
        assert!(detail.fields[5..8]
            .iter()
            .all(|field| field.value.contains("未设置")));
        assert_eq!(detail.fields[8].value, "12345 s + 0x00000001/2³²");
        let check_rejection = |data: &[u8]| {
            assert!(inspect_l7_summary(false, 123, 41234, data).is_none());
            assert!(inspect_l7(false, 123, 41234, data, offset).is_none());
        };
        check_rejection(&payload[..47]);
        for header in [0x14, 0x2c, 0x20, 0x26] {
            let mut invalid = payload;
            invalid[0] = header;
            check_rejection(&invalid);
        }
    }

    #[test]
    fn invalid_ntp_on_port_123_falls_through_to_dns_mdns_and_quic() {
        let dns =
            b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x05local\x00\x00\x01\x00\x01";
        for (port, payload, protocol) in [
            (53, &dns[..], L7Protocol::Dns),
            (5353, &dns[..], L7Protocol::Mdns),
            (443, &[0x40; 24][..], L7Protocol::Quic),
        ] {
            for (src, dst) in [(123, port), (port, 123)] {
                assert_eq!(
                    inspect_l7_summary(false, src, dst, payload)
                        .unwrap()
                        .protocol,
                    protocol
                );
                assert_eq!(
                    inspect_l7(false, src, dst, payload, 42).unwrap().protocol,
                    protocol
                );
            }
        }
    }

    #[test]
    fn dhcpv6_validates_regular_options_and_encapsulated_relay_messages() {
        let ordinary = [1, 0xab, 0xcd, 0xef, 0, 8, 0, 2, 0, 1];
        let offset = 62;
        let fast = inspect_l7_summary(false, 546, 547, &ordinary).unwrap();
        let layer = inspect_l7(false, 546, 547, &ordinary, offset).unwrap();
        assert_eq!(fast.protocol, L7Protocol::Dhcpv6);
        assert_eq!(fast.summary, layer.summary);
        assert_eq!(layer.fields[1].value, "0xabcdef");
        assert_eq!(
            (layer.fields[1].offset, layer.fields[1].len),
            (offset + 1, 3)
        );
        assert_eq!(
            (layer.fields[2].offset, layer.fields[2].len),
            (offset + 4, 6)
        );

        let mut relay = vec![0; 34];
        relay[0] = 12;
        relay[1] = 1;
        relay[2..4].copy_from_slice(&[0x20, 0x01]);
        relay[18..20].copy_from_slice(&[0xfe, 0x80]);
        relay.extend([0, 9, 0, ordinary.len() as u8]);
        relay.extend(ordinary);
        for message_type in [12, 13] {
            relay[0] = message_type;
            let quick = inspect_l7_summary(false, 547, 547, &relay).unwrap();
            let layer = inspect_l7(false, 547, 547, &relay, offset).unwrap();
            assert_eq!(quick.summary, layer.summary);
            assert_eq!(layer.fields[2].value, "2001::");
            assert_eq!(
                (layer.fields[2].offset, layer.fields[2].len),
                (offset + 2, 16)
            );
            assert_eq!(layer.fields[3].value, "fe80::");
            assert_eq!(
                (layer.fields[4].offset, layer.fields[4].len),
                (offset + 34, 14)
            );
        }
        let mut duplicate = relay.clone();
        duplicate.extend_from_slice(&relay[34..]);
        let mut invalid_inner = relay.clone();
        invalid_inner[38] = 14;
        for invalid in [
            &[0, 0, 0, 0][..],
            &[14, 0, 0, 0],
            &ordinary[..3],
            &ordinary[..9],
            &relay[..33],
            &relay[..34],
            &relay[..37],
            &duplicate,
            &invalid_inner,
        ] {
            assert!(inspect_l7_summary(false, 547, 546, invalid).is_none());
            assert!(inspect_l7(false, 547, 546, invalid, offset).is_none());
        }
        assert!(inspect_l7_summary(false, 546, 546, &ordinary).is_none());
    }

    use super::*;

    fn dhcpv6_test_option(code: u16, body: &[u8]) -> Vec<u8> {
        let mut option = code.to_be_bytes().to_vec();
        option.extend((body.len() as u16).to_be_bytes());
        option.extend_from_slice(body);
        option
    }

    #[test]
    fn dhcpv6_core_options_decode_nested_values_and_wire_spans() {
        let mut addr = Ipv6Addr::LOCALHOST.octets().to_vec();
        addr.extend(60u32.to_be_bytes());
        addr.extend(120u32.to_be_bytes());
        addr.extend(dhcpv6_test_option(13, b"\x00\x00ok"));
        let mut na = [1u32, 30, 45]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>();
        na.extend(dhcpv6_test_option(5, &addr));
        na.extend(dhcpv6_test_option(65000, &[7]));
        let mut prefix = vec![0, 0, 0, 60, 0, 0, 0, 120, 56];
        prefix.extend("2001:db8::".parse::<Ipv6Addr>().unwrap().octets());
        let mut pd = vec![0; 12];
        pd.extend(dhcpv6_test_option(26, &prefix));

        let mut reply = vec![7, 1, 2, 3];
        reply.extend(dhcpv6_test_option(3, &na));
        reply.extend(dhcpv6_test_option(25, &pd));
        reply.extend(dhcpv6_test_option(6, &[0, 23, 0, 24, 1, 0]));
        reply.extend(dhcpv6_test_option(13, &[0, 2]));

        let base = 62;
        let layer = inspect_l7(false, 547, 546, &reply, base).unwrap();
        let quick = inspect_l7_summary(false, 547, 546, &reply).unwrap();
        assert_eq!(quick.summary, layer.summary);
        let check = |parent: &L7Field, expected: &[(&str, usize, usize)]| {
            assert_eq!(parent.children.len(), expected.len());
            for (field, &(value, relative, len)) in parent.children.iter().zip(expected) {
                assert_eq!(
                    (&*field.value, field.offset - parent.offset, field.len),
                    (value, relative, len)
                );
            }
        };
        let na = &layer.fields[2];
        assert_eq!(
            (na.name.as_str(), na.offset),
            ("DHCPv6 IA_NA (3)", base + 4)
        );
        check(
            na,
            &[
                ("0x00000001", 4, 4),
                ("30 s", 8, 4),
                ("45 s", 12, 4),
                ("32 bytes", 16, 36),
                ("1 bytes", 52, 5),
            ],
        );
        let addr = &na.children[3];
        assert_eq!(addr.name, "DHCPv6 IAADDR (5)");
        check(
            addr,
            &[
                ("::1", 4, 16),
                ("60 s", 20, 4),
                ("120 s", 24, 4),
                ("4 bytes", 28, 8),
            ],
        );
        check(&addr.children[3], &[("0", 4, 2), ("\"ok\"", 6, 2)]);
        assert_eq!(na.children[4].name, "DHCPv6 Option 65000");
        assert!(na.children[4].children.is_empty());
        let pd = &layer.fields[3];
        assert_eq!(pd.name, "DHCPv6 IA_PD (25)");
        let prefix = &pd.children[3];
        assert_eq!(
            (prefix.name.as_str(), prefix.offset - pd.offset, prefix.len),
            ("DHCPv6 IAPREFIX (26)", 16, 29)
        );
        check(
            prefix,
            &[
                ("60 s", 4, 4),
                ("120 s", 8, 4),
                ("56", 12, 1),
                ("2001:db8::", 13, 16),
            ],
        );
        check(&layer.fields[4], &[("23, 24, 256", 4, 6)]);
        check(&layer.fields[5], &[("2", 4, 2)]);
    }

    #[test]
    fn dhcpv6_malformed_and_excess_options_stay_within_their_parent() {
        let mut na = vec![0; 12];
        na.extend([0, 5, 0, 24, 0xff]);
        let mut reply = vec![7, 1, 2, 3];
        reply.extend(dhcpv6_test_option(3, &na));
        for (code, body) in [
            (6, &[1][..]),
            (5, &[0; 23]),
            (26, &[0; 24]),
            (13, &[0]),
            (13, &[0, 0, 0xff]),
        ] {
            reply.extend(dhcpv6_test_option(code, body));
        }
        let layer = inspect_l7(false, 547, 546, &reply, 40).unwrap();
        let parent = &layer.fields[2];
        let bad = &parent.children[3];
        assert_eq!((bad.offset, bad.len), (parent.offset + 16, 5));
        assert!(bad.value.contains("超出父选项范围"));
        assert!(layer.fields[3..7]
            .iter()
            .all(|field| field.children.is_empty() && field.value.contains("异常")));
        assert!(layer.fields[7].children[1].value.contains("UTF-8"));

        let mut deep = dhcpv6_test_option(5, &[0; 24]);
        for _ in 0..5 {
            let mut outer = vec![0; 12];
            outer.extend(deep);
            deep = dhcpv6_test_option(3, &outer);
        }
        let mut extended = vec![7, 1, 2, 3];
        extended.extend(deep);
        extended.extend(dhcpv6_test_option(65000, &[]).repeat(130));
        let layer = inspect_l7(false, 547, 546, &extended, 40).unwrap();
        let mut nested = &layer.fields[2];
        for _ in 0..4 {
            nested = &nested.children[3];
        }
        assert_eq!(nested.name, "DHCPv6 其余选项");
        assert!(nested.children.is_empty());
        assert_eq!(layer.fields.len(), 2 + 125 + 1);
        let remainder = layer.fields.last().unwrap();
        assert_eq!(
            (remainder.name.as_str(), remainder.len),
            ("DHCPv6 其余选项", 6 * 4)
        );
    }

    fn assert_spans_within_payload(layer: &L7Layer, payload_offset: usize, payload_len: usize) {
        let end = payload_offset + payload_len;
        assert!(layer.offset >= payload_offset);
        assert!(layer.offset + layer.len <= end);
        for f in &layer.fields {
            assert!(
                f.offset >= payload_offset && f.offset + f.len <= end,
                "field '{}' span [{}..{}] out of payload range [{}..{}]",
                f.name,
                f.offset,
                f.offset + f.len,
                payload_offset,
                end
            );
        }
    }

    #[test]
    fn dns_udp_and_tcp_decode_with_exact_spans_and_nxdomain() {
        // UDP DNS Response: api.github.com -> 140.82.114.6 (TTL 60s)
        let mut resp = vec![
            0xaa, 0xbb, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        resp.extend_from_slice(&[
            3, b'a', b'p', b'i', 6, b'g', b'i', b't', b'h', b'u', b'b', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, 0x00, 0x01,
        ]);
        resp.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 140, 82, 114, 6,
        ]);

        let base = 42;
        let layer = inspect_l7(false, 53, 55000, &resp, base).expect("udp dns");
        assert_eq!(layer.protocol, L7Protocol::Dns);
        assert_eq!(layer.host_or_sni.as_deref(), Some("api.github.com"));
        assert_eq!(
            layer.summary,
            "DNS Response NOERROR api.github.com → 140.82.114.6 (TTL 60s)"
        );
        assert_spans_within_payload(&layer, base, resp.len());

        let txid = layer
            .fields
            .iter()
            .find(|f| f.name == "DNS Transaction ID")
            .unwrap();
        assert_eq!(txid.offset, base);
        assert_eq!(txid.len, 2);

        // DNS over TCP (2-byte length prefix)
        let mut tcp_dns = Vec::with_capacity(2 + resp.len());
        tcp_dns.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        tcp_dns.extend_from_slice(&resp);
        let tcp_layer = inspect_l7(true, 53, 55001, &tcp_dns, 54).expect("tcp dns");
        assert_eq!(tcp_layer.protocol, L7Protocol::Dns);
        assert_eq!(tcp_layer.title, "Domain Name System (TCP)");
        assert_eq!(tcp_layer.host_or_sni.as_deref(), Some("api.github.com"));
        assert_spans_within_payload(&tcp_layer, 54, tcp_dns.len());

        // NXDOMAIN
        let nx = vec![
            0x00, 0x42, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 3, b'b', b'a',
            b'd', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let nx_layer = inspect_l7(false, 53, 51234, &nx, 0).expect("nxdomain");
        assert_eq!(nx_layer.summary, "DNS Response NXDOMAIN bad.example");
        let rcode_field = nx_layer
            .fields
            .iter()
            .find(|f| f.name == "DNS RCODE")
            .unwrap();
        assert_eq!(rcode_field.value, "3 (NXDOMAIN)");
    }

    #[test]
    fn tls_13_client_hello_sni_alpn_server_hello_and_alert() {
        // Build a valid TLS 1.3 ClientHello with SNI "api.github.com", ALPN "h2, http/1.1", Supported Versions (TLS 1.3, 1.2)
        let sni = b"api.github.com";
        let mut sni_ext_data = Vec::new();
        let entry_len = 1 + 2 + sni.len();
        sni_ext_data.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext_data.push(0); // host_name
        sni_ext_data.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(sni);

        let mut alpn_ext_data = Vec::new();
        let alpn_list = [
            2u8, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ];
        alpn_ext_data.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
        alpn_ext_data.extend_from_slice(&alpn_list);

        let sv_ext_data = [4u8, 0x03, 0x04, 0x03, 0x03]; // TLS 1.3, TLS 1.2

        let mut exts = Vec::new();
        // SNI (0x0000)
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext_data);
        // ALPN (0x0010)
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&(alpn_ext_data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&alpn_ext_data);
        // Supported Versions (0x002b)
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&(sv_ext_data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sv_ext_data);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy TLS 1.2
        ch_body.extend_from_slice(&[0x11u8; 32]); // client random
        ch_body.push(0); // session id len = 0
                         // Cipher suites: TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256
        ch_body.extend_from_slice(&4u16.to_be_bytes());
        ch_body.extend_from_slice(&0x1301u16.to_be_bytes());
        ch_body.extend_from_slice(&0x1303u16.to_be_bytes());
        // Compression methods: null
        ch_body.extend_from_slice(&[1, 0]);
        // Extensions
        ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&exts);

        let mut hs = vec![1u8]; // ClientHello
        let hs_len = ch_body.len();
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&ch_body);

        let mut record = vec![0x16, 0x03, 0x01]; // Handshake, TLS 1.0 record layer
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);

        let base = 66usize;
        let layer = inspect_l7(true, 54321, 443, &record, base).expect("tls client hello");
        assert_eq!(layer.protocol, L7Protocol::Tls);
        assert_eq!(layer.host_or_sni.as_deref(), Some("api.github.com"));
        assert_eq!(
            layer.summary,
            "TLS ClientHello · 客户端提供 TLS 1.3, TLS 1.2 · SNI api.github.com · ALPN h2, http/1.1 · TLS 记录：1 条完整，覆盖 104/104 B"
        );
        assert_spans_within_payload(&layer, base, record.len());

        for (name, value, relative, len) in [
            ("记录层版本 (Record Version)", "0x0301", 1, 2),
            ("Hello 兼容版本 (Legacy Version)", "0x0303", 9, 2),
            (
                "客户端提供 (Supported Versions)",
                "TLS 1.3, TLS 1.2",
                record.len() - sv_ext_data.len(),
                5,
            ),
        ] {
            let field = layer.fields.iter().find(|f| f.name == name).unwrap();
            assert_eq!(
                (field.value.as_str(), field.offset, field.len),
                (value, base + relative, len)
            );
        }
        assert!(!layer
            .fields
            .iter()
            .any(|f| f.name.contains("Selected Version")));
        assert_eq!(
            inspect_l7_summary(true, 54321, 443, &record)
                .unwrap()
                .summary,
            layer.summary
        );

        // Verify SNI byte span highlights exact hostname bytes!
        let sni_field = layer.fields.iter().find(|f| f.name == "TLS SNI").unwrap();
        let rel = sni_field.offset - base;
        assert_eq!(&record[rel..rel + sni_field.len], b"api.github.com");

        // Build TLS 1.3 ServerHello
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
        sh_body.extend_from_slice(&[0x22u8; 32]);
        sh_body.push(0); // session id len
        sh_body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
        sh_body.push(0); // compression
                         // Supported Versions ext (0x002b) -> 0x0304 (TLS 1.3)
        sh_body.extend_from_slice(&6u16.to_be_bytes());
        sh_body.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);

        let mut sh_rec = vec![0x16, 0x03, 0x03];
        let sh_hs_len = sh_body.len();
        sh_rec.extend_from_slice(&((sh_hs_len + 4) as u16).to_be_bytes());
        sh_rec.extend_from_slice(&[
            2,
            ((sh_hs_len >> 16) & 0xff) as u8,
            ((sh_hs_len >> 8) & 0xff) as u8,
            (sh_hs_len & 0xff) as u8,
        ]);
        sh_rec.extend_from_slice(&sh_body);
        let sh_layer = inspect_l7(true, 443, 54321, &sh_rec, 54).expect("tls server hello");
        assert_eq!(
            sh_layer.summary,
            "TLS 1.3 ServerHello · TLS_AES_128_GCM_SHA256 · TLS 记录：1 条完整，覆盖 55/55 B"
        );
        let selected = sh_layer
            .fields
            .iter()
            .find(|f| f.name == "服务端选择 (Selected Version)")
            .unwrap();
        assert_eq!(
            (selected.value.as_str(), selected.len),
            ("TLS 1.3 (0x0304)", 2)
        );

        assert_spans_within_payload(&sh_layer, 54, sh_rec.len());

        // TLS Fatal Alert: handshake_failure (40)
        let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40];
        let alert_layer = inspect_l7(true, 443, 54321, &alert, 54).expect("tls alert");
        assert_eq!(
            alert_layer.summary,
            "TLS Alert Fatal · handshake_failure (40) · TLS 记录：1 条完整，覆盖 7/7 B"
        );
        assert_spans_within_payload(&alert_layer, 54, alert.len());
    }

    #[test]
    fn http_request_and_response_decode_with_exact_spans() {
        let req = b"GET /v1/status HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test/1.0\r\n\r\n";
        let base = 54usize;
        let layer = inspect_l7(true, 51234, 80, req, base).expect("http req");
        assert_eq!(layer.protocol, L7Protocol::Http);
        assert_eq!(layer.host_or_sni.as_deref(), Some("example.com"));
        assert_eq!(layer.summary, "HTTP GET /v1/status · Host example.com");
        assert_spans_within_payload(&layer, base, req.len());

        let uri = layer.fields.iter().find(|f| f.name == "HTTP URI").unwrap();
        let rel = uri.offset - base;
        assert_eq!(&req[rel..rel + uri.len], b"/v1/status");

        let resp =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let resp_layer = inspect_l7(true, 80, 51234, resp, base).expect("http resp");
        assert_eq!(resp_layer.protocol, L7Protocol::Http);
        assert_eq!(resp_layer.summary, "HTTP 200 OK · application/json");
        assert_spans_within_payload(&resp_layer, base, resp.len());
        assert!(resp_layer.fields.iter().any(|f| f.name == "HTTP Body"));
    }

    #[test]
    fn quic_v1_initial_v2_and_short_header_decode() {
        // QUIC v1 Initial: first=0xc0 (Long, Fixed=1, Initial=00), ver=0x00000001, DCID=8B, SCID=8B, token_len=0, pkt_len=1200 (2B varint 0x44b0)
        let mut quic = vec![0xc0, 0x00, 0x00, 0x00, 0x01];
        quic.push(8); // DCID len
        quic.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        quic.push(8); // SCID len
        quic.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10, 0x20]);
        quic.push(0x00); // Token len = 0 (1-byte varint)
        quic.extend_from_slice(&[0x44, 0xb0]); // Packet length = 1200 (2-byte varint)
        quic.extend(std::iter::repeat_n(0xaa, 1200));

        let base = 42usize;
        let layer = inspect_l7(false, 51000, 443, &quic, base).expect("quic initial");
        assert_eq!(layer.protocol, L7Protocol::Quic);
        assert_eq!(layer.summary, "QUIC v1 Initial · DCID 8B · SCID 8B");
        assert_eq!(layer.len, quic.len());
        assert_spans_within_payload(&layer, base, quic.len());
        assert_eq!(
            layer
                .fields
                .iter()
                .find(|f| f.name == "QUIC Packet Length")
                .unwrap()
                .value,
            "1200 bytes"
        );

        // QUIC v2 Initial uses type bits 01 -> first byte 0xd0
        let mut quic_v2 = vec![0xd0, 0x6b, 0x33, 0x43, 0xcf, 4, 1, 2, 3, 4, 0, 0, 0x20];
        quic_v2.extend_from_slice(&[0u8; 32]);
        let v2_layer = inspect_l7(false, 51000, 443, &quic_v2, base).expect("quic v2");
        assert_eq!(v2_layer.summary, "QUIC v2 Initial · DCID 4B · SCID 0B");
        assert_eq!(v2_layer.len, quic_v2.len());

        // QUIC Short Header on 443
        let mut short = vec![0x60u8]; // Long=0, Fixed=1, Spin=1
        short.extend_from_slice(&[0x55u8; 24]);
        let short_layer = inspect_l7(false, 443, 51000, &short, base).expect("quic short");
        assert_eq!(short_layer.title, "疑似 QUIC");
        assert_eq!(short_layer.summary, "疑似 QUIC · 短首部（无握手上下文）");
        assert_eq!(short_layer.fields[2].name, "未解析载荷（疑似加密）");
        assert_eq!(short_layer.fields[2].offset, base + 1);
        assert_eq!(short_layer.fields[2].len, short.len() - 1);
    }

    #[test]
    fn dhcp_discover_and_ack_decode_with_exact_spans() {
        let mut ack = vec![0u8; 240];
        ack[0] = 2; // BOOTREPLY
        ack[1] = 1; // Ethernet
        ack[2] = 6; // HLEN
        ack[4..8].copy_from_slice(&0x3903f326u32.to_be_bytes());
        ack[16..20].copy_from_slice(&[192, 168, 1, 42]); // yiaddr
        ack[20..24].copy_from_slice(&[192, 168, 1, 1]); // siaddr
        ack[28..34].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        ack[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        // Options: 53=ACK(5), 51=86400s, 54=192.168.1.1, 1=255.255.255.0, 3=192.168.1.1, 6=8.8.8.8, 12="macbook", 255=End
        ack.extend_from_slice(&[53, 1, 5]);
        ack.extend_from_slice(&[51, 4, 0x00, 0x01, 0x51, 0x80]);
        ack.extend_from_slice(&[54, 4, 192, 168, 1, 1]);
        ack.extend_from_slice(&[1, 4, 255, 255, 255, 0]);
        ack.extend_from_slice(&[3, 4, 192, 168, 1, 1]);
        ack.extend_from_slice(&[6, 4, 8, 8, 8, 8]);
        ack.extend_from_slice(&[12, 7, b'm', b'a', b'c', b'b', b'o', b'o', b'k']);
        ack.push(255);

        let base = 42usize;
        let layer = inspect_l7(false, 67, 68, &ack, base).expect("dhcp ack");
        assert_eq!(layer.protocol, L7Protocol::Dhcp);
        assert_eq!(layer.summary, "DHCP ACK · 192.168.1.42 (lease 86400s)");
        assert_eq!(layer.host_or_sni.as_deref(), Some("macbook"));
        assert_spans_within_payload(&layer, base, ack.len());
        assert!(layer
            .fields
            .iter()
            .any(|f| f.name == "DHCP DNS Servers" && f.value == "8.8.8.8"));

        // Discover
        let mut disc = vec![0u8; 240];
        disc[0] = 1; // BOOTREQUEST
        disc[2] = 6;
        disc[28..34].copy_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
        disc[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        disc.extend_from_slice(&[53, 1, 1, 55, 3, 1, 3, 6, 255]);
        let disc_layer = inspect_l7(false, 68, 67, &disc, 0).expect("dhcp discover");
        assert_eq!(disc_layer.summary, "DHCP Discover · 10:20:30:40:50:60");
    }

    #[test]
    fn malformed_truncated_and_random_inputs_never_panic_or_false_positive() {
        // Empty
        assert!(inspect_l7(true, 443, 50000, &[], 0).is_none());
        assert!(inspect_l7(false, 53, 50000, &[], 0).is_none());

        // Random binary payloads on arbitrary ports must not false-positive
        let random_bin = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        assert!(inspect_l7(true, 12345, 54321, &random_bin, 0).is_none());
        assert!(inspect_l7(false, 12345, 54321, &random_bin, 0).is_none());

        // Truncated TLS ClientHello
        let trunc_tls = [
            0x16, 0x03, 0x01, 0x00, 0x80, 0x01, 0x00, 0x00, 0x7c, 0x03, 0x03,
        ];
        let _ = inspect_l7(true, 50000, 443, &trunc_tls, 54);

        // Bogus HTTP prefix without valid HTTP version
        assert!(inspect_l7(true, 50000, 80, b"GET /not-http\r\n\r\n", 0).is_none());
        assert!(inspect_l7(true, 80, 50000, b"HTTP/1.1 abc\r\n\r\n", 0).is_none());

        // Bogus DHCP (missing magic cookie)
        let mut bad_dhcp = vec![0u8; 250];
        bad_dhcp[0] = 1;
        assert!(inspect_l7(false, 68, 67, &bad_dhcp, 0).is_none());

        // Truncated QUIC Long Header with huge DCID/varint
        let bad_quic = [0xc0, 0x00, 0x00, 0x00, 0x01, 0xff, 0x01, 0x02];
        assert!(inspect_l7(false, 50000, 443, &bad_quic, 0).is_none());

        // Fuzz-like truncation sweep across every prefix of valid packets
        let tls_alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40];
        for len in 0..=tls_alert.len() {
            let _ = inspect_l7(true, 443, 50000, &tls_alert[..len], 54);
        }
        let http_req = b"POST /api HTTP/1.1\r\nHost: x\r\n\r\nbody";
        for len in 0..=http_req.len() {
            let _ = inspect_l7(true, 50000, 80, &http_req[..len], 54);
        }
    }

    #[test]
    fn tls_hello_record_bounds_strict_extensions_and_alert_handling() {
        // 1. Record 1 has rec_len=4 (only handshake header 01 00 00 30); Record 2 begins with 0x03 0x03.
        //    Must NOT read ClientHello version from Record 2!
        let cross_record = [
            0x16, 0x03, 0x01, 0x00, 0x04, // Record 1: Handshake, len=4
            0x01, 0x00, 0x00, 0x30, // ClientHello header, hs_len=48
            0x03, 0x03, 0x00, 0x00, // Record 2 bytes starting at offset 9
        ];
        assert!(inspect_l7(true, 50000, 443, &cross_record, 54).is_none());

        // 2. ClientHello inside a record with trailing bytes (a second handshake message in the same record):
        //    hs_len ends before the trailing extensions-like bytes, so parser must NOT read past 9 + hs_len.
        let mut ch_minimal = Vec::new();
        ch_minimal.extend_from_slice(&0x0303u16.to_be_bytes());
        ch_minimal.extend_from_slice(&[0x11u8; 32]);
        ch_minimal.push(0); // sid_len=0
        ch_minimal.extend_from_slice(&2u16.to_be_bytes());
        ch_minimal.extend_from_slice(&0x1301u16.to_be_bytes());
        ch_minimal.extend_from_slice(&[1, 0]); // compression
                                               // Fake trailing bytes that look like an extensions block with SNI "evil.test", outside hs_len!
        let trailing_fake_ext = [
            0x00, 0x12, // ext_total=18
            0x00, 0x00, 0x00, 0x0e, // SNI ext len=14
            0x00, 0x0c, 0x00, 0x00, 0x09, b'e', b'v', b'i', b'l', b'.', b't', b'e', b's', b't',
        ];
        let mut hs = vec![1u8, 0, 0, ch_minimal.len() as u8];
        hs.extend_from_slice(&ch_minimal);
        hs.extend_from_slice(&trailing_fake_ext);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        let layer = inspect_l7(true, 50000, 443, &rec, 0).expect("minimal ch");
        assert!(
            layer.host_or_sni.is_none(),
            "must not read extensions past hs_len"
        );

        // 3. Malformed SNI & ALPN extensions whose declared list lengths overflow extension payload
        //    must be rejected instead of silently clamped.
        let bad_sni_ext = [
            0x00, 0x00, // SNI
            0x00, 0x0c, // ext_len = 12
            0x00, 0xff, // list_len = 255 (overflows ext_len!)
            0x00, 0x00, 0x07, b'b', b'a', b'd', b'.', b'c', b'o', b'm',
        ];
        let bad_alpn_ext = [
            0x00, 0x10, // ALPN
            0x00, 0x05, // ext_len = 5
            0x00, 0x20, // list_len = 32 (overflows ext_len!)
            0x02, b'h', b'2',
        ];
        let mut bad_exts = Vec::new();
        bad_exts.extend_from_slice(&bad_sni_ext);
        bad_exts.extend_from_slice(&bad_alpn_ext);
        let mut bad_ch = ch_minimal.clone();
        bad_ch.extend_from_slice(&(bad_exts.len() as u16).to_be_bytes());
        bad_ch.extend_from_slice(&bad_exts);
        let mut bad_rec = vec![0x16, 0x03, 0x01];
        bad_rec.extend_from_slice(&((bad_ch.len() + 4) as u16).to_be_bytes());
        bad_rec.extend_from_slice(&[1, 0, 0, bad_ch.len() as u8]);
        bad_rec.extend_from_slice(&bad_ch);
        let bad_layer = inspect_l7(true, 50000, 443, &bad_rec, 0).expect("ch with bad exts");
        assert!(bad_layer.host_or_sni.is_none());
        assert!(!bad_layer.fields.iter().any(|f| f.name == "TLS SNI"));
        assert!(!bad_layer.fields.iter().any(|f| f.name == "TLS ALPN"));

        // 4. Coalesced plaintext TLS alerts (4 bytes: Warning close_notify + Fatal handshake_failure).
        let coalesced_alert = [0x15, 0x03, 0x03, 0x00, 0x04, 0x01, 0, 0x02, 40];
        let ca_layer = inspect_l7(true, 443, 50000, &coalesced_alert, 60).expect("coalesced alert");
        assert!(ca_layer.summary.contains("close_notify"));
        assert!(ca_layer.summary.contains("handshake_failure"));
        assert!(!ca_layer.summary.contains("Encrypted"));
        assert!(ca_layer
            .fields
            .iter()
            .any(|f| f.name == "TLS Alert #1" && f.offset == 65 && f.len == 2));
        assert!(ca_layer
            .fields
            .iter()
            .any(|f| f.name == "TLS Alert #2" && f.offset == 67 && f.len == 2));
        assert_spans_within_payload(&ca_layer, 60, coalesced_alert.len());

        // 5. Protected / >2B non-plaintext Alert record must be reported conservatively.
        let mut enc_alert = vec![0x15, 0x03, 0x03, 0x00, 0x1a];
        enc_alert.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        enc_alert.extend_from_slice(&[0xab; 22]);
        let ea_layer = inspect_l7(true, 443, 50000, &enc_alert, 54).expect("protected alert");
        assert!(ea_layer.summary.contains("可能为加密或合并告警"));
        assert!(!ea_layer.summary.contains("Encrypted Alert"));
        assert_spans_within_payload(&ea_layer, 54, enc_alert.len());
    }

    #[test]
    fn quic_packet_length_bounds_truncation_and_coalesced_packets() {
        let base = 42usize;

        // 1. Truncated QUIC Initial payload: declared length 1200, only 4 bytes captured.
        let mut trunc_body = vec![
            0xc0, 0x00, 0x00, 0x00, 0x01, 4, 1, 2, 3, 4, 0, 0, 0x44, 0xb0,
        ];
        trunc_body.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let tb_layer =
            inspect_l7(false, 51000, 443, &trunc_body, base).expect("truncated quic body");
        assert!(tb_layer.summary.contains("(truncated)"));
        assert!(tb_layer
            .fields
            .iter()
            .any(|f| f.name == "QUIC Packet Length" && f.value.contains("truncated, 4B captured")));
        assert_eq!(tb_layer.len, trunc_body.len());

        // 2. Incomplete QUIC Long Header (missing Length varint after token length).
        let trunc_hdr = [0xc0, 0x00, 0x00, 0x00, 0x01, 4, 1, 2, 3, 4, 0, 0];
        let th_layer = inspect_l7(false, 51000, 443, &trunc_hdr, base).expect("truncated quic hdr");
        assert!(th_layer.summary.contains("(truncated)"));
        assert!(th_layer
            .fields
            .iter()
            .any(|f| f.name == "QUIC Header Status"));

        // 3. Complete QUIC Initial followed by non-QUIC trailing bytes -> layer.len bounded to packet end.
        let mut bounded = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 4, 1, 2, 3, 4, 0, 0, 0x04];
        bounded.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // 4B declared packet payload
        let pkt_end = bounded.len();
        bounded.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00]); // trailing non-QUIC padding
        let b_layer = inspect_l7(false, 51000, 443, &bounded, base).expect("bounded quic");
        assert!(!b_layer.summary.contains("truncated"));
        assert_eq!(b_layer.len, pkt_end);
        assert_spans_within_payload(&b_layer, base, bounded.len());

        // 4. Coalesced QUIC v1 Initial + Handshake in one UDP datagram.
        let mut coalesced = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 4, 1, 2, 3, 4, 0, 0, 0x04];
        coalesced.extend_from_slice(&[0xaa; 4]);
        let hs_start = coalesced.len();
        // Handshake packet (type bits 10 -> 0xe0), DCID=4B, SCID=0B, pkt_len=6
        coalesced.extend_from_slice(&[0xe0, 0x00, 0x00, 0x00, 0x01, 4, 1, 2, 3, 4, 0, 0x06]);
        coalesced.extend_from_slice(&[0xbb; 6]);
        let c_layer = inspect_l7(false, 51000, 443, &coalesced, base).expect("coalesced quic");
        assert_eq!(
            c_layer.summary,
            "QUIC v1 Initial + Handshake · DCID 4B · SCID 0B"
        );
        assert_eq!(c_layer.len, coalesced.len());
        assert!(c_layer.fields.iter().any(|f| {
            f.name == "Packet #2 · QUIC Packet Type"
                && f.value == "Handshake"
                && f.offset == base + hs_start
        }));
        assert_spans_within_payload(&c_layer, base, coalesced.len());
    }

    #[test]
    fn http_non_utf8_obs_text_headers_and_message_boundaries() {
        let base = 54usize;

        // 1. Non-UTF-8 obs-text byte in header value must not abort parsing of subsequent headers.
        let mut req_obs =
            b"GET /caf HTTP/1.1\r\nX-Latin1: caf\xe9\r\nHost: example.com\r\nX-Next: ok\r\n\r\n"
                .to_vec();
        let obs_layer = inspect_l7(true, 50000, 80, &req_obs, base).expect("http obs-text");
        assert_eq!(obs_layer.host_or_sni.as_deref(), Some("example.com"));
        assert!(obs_layer
            .fields
            .iter()
            .any(|f| f.name == "HTTP Header: X-Latin1" && f.value.contains("caf")));
        assert!(obs_layer
            .fields
            .iter()
            .any(|f| f.name == "HTTP Header: X-Next" && f.value == "ok"));
        assert_spans_within_payload(&obs_layer, base, req_obs.len());

        // 2. Pipelined bodyless request: trailing second request must NOT be mislabeled as body.
        let first_len = req_obs.len();
        req_obs.extend_from_slice(b"GET /second HTTP/1.1\r\nHost: other.test\r\n\r\n");
        let pipe_req = inspect_l7(true, 50000, 80, &req_obs, base).expect("pipelined http req");
        assert!(!pipe_req.fields.iter().any(|f| f.name == "HTTP Body"));
        assert_eq!(pipe_req.len, first_len);

        // 3. Bodyless responses (100, 204, 304) must not mislabel pipelined bytes as body.
        for status_line in [
            b"HTTP/1.1 100 Continue\r\n\r\n".as_slice(),
            b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n".as_slice(),
            b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n".as_slice(),
        ] {
            let mut pipe_resp = status_line.to_vec();
            pipe_resp.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            let layer = inspect_l7(true, 80, 50000, &pipe_resp, base).expect("bodyless resp");
            assert!(!layer.fields.iter().any(|f| f.name == "HTTP Body"));
            assert_eq!(layer.len, status_line.len());
        }

        // 4. Content-Length bounds body span strictly to min(N, remaining), excluding pipelined tail.
        let cl_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloHTTP/1.1 200 OK\r\n\r\n";
        let cl_layer = inspect_l7(true, 80, 50000, cl_resp, base).expect("cl bounded resp");
        let body = cl_layer
            .fields
            .iter()
            .find(|f| f.name == "HTTP Body")
            .unwrap();
        assert_eq!(body.len, 5);
        assert_eq!(
            &cl_resp[body.offset - base..body.offset - base + body.len],
            b"hello"
        );
        assert_eq!(cl_layer.len, (body.offset - base) + 5);

        // 5. Truncated body with Content-Length > remaining bounds to remaining.
        let trunc_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nhello";
        let trunc_layer = inspect_l7(true, 80, 50000, trunc_resp, base).expect("cl trunc resp");
        let trunc_body = trunc_layer
            .fields
            .iter()
            .find(|f| f.name == "HTTP Body")
            .unwrap();
        assert_eq!(trunc_body.len, 5);
        assert_eq!(trunc_layer.len, trunc_resp.len());
    }

    #[test]
    fn dhcp_relayed_67_to_67_validated_and_invalid_rejected() {
        let mut relay = vec![0u8; 240];
        relay[0] = 1; // BOOTREQUEST
        relay[1] = 1; // Ethernet
        relay[2] = 6; // HLEN
        relay[24..28].copy_from_slice(&[10, 0, 0, 1]); // giaddr
        relay[28..34].copy_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
        relay[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        relay.extend_from_slice(&[53, 1, 1, 255]); // DHCP Discover + End

        let base = 42usize;
        let layer = inspect_l7(false, 67, 67, &relay, base).expect("relayed dhcp 67<->67");
        assert_eq!(layer.protocol, L7Protocol::Dhcp);
        assert_eq!(layer.summary, "DHCP Discover · 10:20:30:40:50:60");
        assert!(layer
            .fields
            .iter()
            .any(|f| f.name == "DHCP Relay Agent IP (giaddr)" && f.value == "10.0.0.1"));
        assert_spans_within_payload(&layer, base, relay.len());

        // UDP 67<->67 without valid DHCP Message Type option must be rejected.
        let mut no_msg_type = relay[..240].to_vec();
        no_msg_type.push(255);
        assert!(inspect_l7(false, 67, 67, &no_msg_type, base).is_none());

        let mut bad_msg_type = relay[..240].to_vec();
        bad_msg_type.extend_from_slice(&[53, 1, 99, 255]);
        assert!(inspect_l7(false, 67, 67, &bad_msg_type, base).is_none());
    }

    #[test]
    fn dns_over_tcp_decodes_coalesced_messages_with_exact_offsets() {
        let q1 = vec![
            0x11, 0x11, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 1, b'a', 7,
            b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let q2 = vec![
            0x22, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 1, b'b', 7,
            b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0x00, 0x1c, 0x00, 0x01,
        ];
        let mut tcp = Vec::new();
        tcp.extend_from_slice(&(q1.len() as u16).to_be_bytes());
        tcp.extend_from_slice(&q1);
        let msg2_prefix_rel = tcp.len();
        tcp.extend_from_slice(&(q2.len() as u16).to_be_bytes());
        tcp.extend_from_slice(&q2);
        let complete_end = tcp.len();
        // Append an incomplete 3rd message prefix (declares 40 bytes, only 4 bytes present).
        tcp.extend_from_slice(&[0x00, 0x28, 0x33, 0x33, 0x01, 0x00]);

        let base = 54usize;
        let layer = inspect_l7(true, 55000, 53, &tcp, base).expect("coalesced tcp dns");
        assert_eq!(layer.protocol, L7Protocol::Dns);
        assert_eq!(layer.len, complete_end);
        assert_eq!(layer.host_or_sni.as_deref(), Some("a.example"));
        assert!(layer.summary.contains("2 messages"));
        assert!(layer.summary.contains("a.example"));
        assert!(layer.summary.contains("b.example"));
        assert_spans_within_payload(&layer, base, tcp.len());
        assert_eq!(
            inspect_l7_summary(true, 55000, 53, &tcp).unwrap().summary,
            layer.summary
        );

        let m1_len = layer
            .fields
            .iter()
            .find(|f| f.name == "Message #1 · DNS TCP Length")
            .unwrap();
        assert_eq!((m1_len.offset, m1_len.len), (base, 2));
        let m1_txid = layer
            .fields
            .iter()
            .find(|f| f.name == "Message #1 · DNS Transaction ID")
            .unwrap();
        assert_eq!((m1_txid.offset, m1_txid.len), (base + 2, 2));
        assert!(m1_txid.value.contains("0x1111"));

        let m2_len = layer
            .fields
            .iter()
            .find(|f| f.name == "Message #2 · DNS TCP Length")
            .unwrap();
        assert_eq!((m2_len.offset, m2_len.len), (base + msg2_prefix_rel, 2));
        let m2_txid = layer
            .fields
            .iter()
            .find(|f| f.name == "Message #2 · DNS Transaction ID")
            .unwrap();
        assert_eq!(
            (m2_txid.offset, m2_txid.len),
            (base + msg2_prefix_rel + 2, 2)
        );
        assert!(m2_txid.value.contains("0x2222"));
        for (name, offset, bytes) in [
            ("QNAME", 12, &q2[12..23]),
            ("QTYPE", 23, &[0, 28][..]),
            ("QCLASS", 25, &[0, 1][..]),
        ] {
            let field = layer
                .fields
                .iter()
                .find(|f| f.name == format!("Message #2 · DNS {name}"))
                .unwrap();
            assert_eq!(field.offset, base + msg2_prefix_rel + 2 + offset);
            assert_eq!(field.len, bytes.len());
            assert_eq!(&tcp[field.offset - base..][..field.len], bytes);
        }

        let mut capped = tcp[..msg2_prefix_rel].repeat(32);
        capped.extend_from_slice(&tcp[msg2_prefix_rel..complete_end]);
        let detail = inspect_l7(true, 55000, 53, &capped, base).unwrap();
        assert_eq!(detail.len, 32 * msg2_prefix_rel);
        assert!(detail.summary.contains("32 messages"));
        assert!(!detail.summary.contains("b.example"));
        assert_eq!(
            inspect_l7_summary(true, 55000, 53, &capped)
                .unwrap()
                .summary,
            detail.summary
        );
    }

    #[test]
    fn hex_bytes_and_format_mac_lookup_table_formatting() {
        assert_eq!(hex_bytes(&[], 8), "");
        assert_eq!(hex_bytes(&[0x00, 0x09, 0x0a, 0xab, 0xff], 8), "00090aabff");
        assert_eq!(hex_bytes(&[0xde, 0xad, 0xbe, 0xef], 2), "dead...");
        assert_eq!(format_mac(&[]), "");
        assert_eq!(
            format_mac(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xef]),
            "01:23:45:67:89:ef"
        );
    }

    #[test]
    fn tls_record_coverage_walks_only_declared_boundaries() {
        let first = [23, 3, 3, 0, 6, 23, 3, 3, 0, 1, 0x99]; // Header-like bytes inside the body.
        let second = [20, 3, 3, 0, 1, 1];
        let third = [23, 3, 3, 0, 3, 0, 0, 0];
        let complete = [first.as_slice(), &second, &third].concat();
        let check = |payload: &[u8], coverage: &str, stop: Option<&str>| {
            let fast = inspect_l7_summary(true, 443, 50000, payload).unwrap();
            let detail = inspect_l7(true, 443, 50000, payload, 54).unwrap();
            for summary in [&fast.summary, &detail.summary] {
                assert!(summary.contains(coverage), "{summary}");
                if let Some(stop) = stop {
                    assert!(summary.contains(stop), "{summary}");
                }
            }
            assert_spans_within_payload(&detail, 54, payload.len());
        };
        check(&complete, "3 条完整，覆盖 25/25 B", None);
        check(
            &complete[..20],
            "2 条完整，覆盖 17/20 B",
            Some("第 3 条首部不完整（记录偏移 17，3/5 B）"),
        );
        check(
            &complete[..24],
            "2 条完整，覆盖 17/24 B",
            Some("第 3 条记录体不完整（记录偏移 17，2/3 B）"),
        );
        check(
            &complete[..8],
            "0 条完整，覆盖 0/8 B",
            Some("第 1 条记录体不完整（记录偏移 0，3/6 B）"),
        );
        check(
            &second.repeat(17),
            "16 条完整，覆盖 96/102 B",
            Some("达到记录扫描上限"),
        );

        let invalid_tail = [first.as_slice(), &[0xff; 5], &third].concat();
        check(
            &invalid_tail,
            "1 条完整，覆盖 11/24 B",
            Some("下一记录首部无效"),
        );
        let empty_record = [23, 3, 3, 0, 0];
        check(
            &[first.as_slice(), &empty_record, &third].concat(),
            "3 条完整，覆盖 24/24 B",
            None,
        );
    }

    #[test]
    fn tls_partial_server_hello_does_not_treat_legacy_version_as_selected() {
        let mut body = vec![3, 3];
        body.extend([0xa5; 32]);
        body.extend([0, 0x13, 1, 0]); // Session ID length, cipher suite, compression.
        let record = |body: &[u8]| {
            let mut record = vec![
                22,
                3,
                3,
                0,
                (4 + body.len()) as u8,
                2,
                0,
                0,
                body.len() as u8,
            ];
            record.extend_from_slice(body);
            record
        };
        let legacy = record(&body);
        let supported_versions_pos = 9 + body.len() + 6;
        body.extend([0, 10, 0, 0x2b, 0, 2, 3, 4, 0, 0x12, 0, 0]);
        let tls13 = record(&body);
        let check = |captured: &[u8], expected: Option<(&str, usize)>| {
            let detail = inspect_l7(true, 443, 51000, captured, 54).unwrap();
            let fast = inspect_l7_summary(true, 443, 51000, captured).unwrap();
            assert_eq!(fast.summary, detail.summary);
            let selected = detail
                .fields
                .iter()
                .find(|f| f.name == "服务端选择 (Selected Version)");
            if let Some((version, pos)) = expected {
                let selected = selected.unwrap();
                assert!(selected.value.starts_with(version));
                assert_eq!((selected.offset, selected.len), (54 + pos, 2));
                assert!(fast.summary.starts_with(version));
            } else {
                assert!(selected.is_none());
                assert!(fast.summary.contains("服务端选择未知"));
            }
        };
        for end in 11..supported_versions_pos + 2 {
            check(&tls13[..end], None);
        }
        check(
            &tls13[..supported_versions_pos + 2],
            Some(("TLS 1.3", supported_versions_pos)),
        );
        check(&tls13, Some(("TLS 1.3", supported_versions_pos)));
        check(&legacy, Some(("TLS 1.2", 9)));
        check(&legacy[..legacy.len() - 1], None);
        let mut malformed = tls13;
        malformed[supported_versions_pos - 5] = 9; // Extension vector falls short of the handshake.
        check(&malformed, None);
    }

    #[test]
    fn inspect_l7_summary_tls_fast_paths_and_error_flags() {
        // 1. TLS Application Data fast-path
        let mut app_data = vec![0x17, 0x03, 0x03, 0x00, 0x10];
        app_data.extend_from_slice(&[0xaa; 16]);
        let app = inspect_l7_summary(true, 443, 54321, &app_data).expect("tls app data");
        assert_eq!(
            app,
            L7QuickSummary {
                protocol: L7Protocol::Tls,
                summary: "Application Data · TLS 记录：1 条完整，覆盖 21/21 B".to_string(),
                host_or_sni: None,
                is_error: false,
            }
        );

        // Non-matching trailing garbage on non-TLS port must still be rejected
        let mut bogus_app = vec![0x17, 0x03, 0x03, 0x00, 0x04];
        bogus_app.extend_from_slice(&[1, 2, 3, 4, 0xff, 0xff]);
        assert!(inspect_l7_summary(true, 12345, 54321, &bogus_app).is_none());

        // 2. TLS Alerts: Fatal -> is_error=true, Warning -> is_error=false
        let fatal_alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40];
        let fatal = inspect_l7_summary(true, 443, 54321, &fatal_alert).expect("fatal alert");
        assert_eq!(fatal.protocol, L7Protocol::Tls);
        assert!(fatal.is_error);
        assert_eq!(
            fatal.summary,
            "TLS Alert Fatal · handshake_failure (40) · TLS 记录：1 条完整，覆盖 7/7 B"
        );

        let warn_alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0];
        let warn = inspect_l7_summary(true, 443, 54321, &warn_alert).expect("warn alert");
        assert_eq!(warn.protocol, L7Protocol::Tls);
        assert!(!warn.is_error);
        assert_eq!(
            warn.summary,
            "TLS Alert Warning · close_notify (0) · TLS 记录：1 条完整，覆盖 7/7 B"
        );

        // Coalesced plaintext alerts: Warning + Fatal -> is_error=true
        let coalesced = [0x15, 0x03, 0x03, 0x00, 0x04, 0x01, 0, 0x02, 40];
        let ca = inspect_l7_summary(true, 443, 50000, &coalesced).expect("coalesced alert");
        assert!(ca.is_error);
        assert!(ca.summary.contains("close_notify"));
        assert!(ca.summary.contains("handshake_failure"));

        // 3. TLS ClientHello with SNI, ALPN, and TLS 1.3 Supported Versions
        let sni = b"example.org";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni);
        let alpn_ext = [0x00, 0x03, 0x02, b'h', b'2'];
        let sv_ext = [0x02, 0x03, 0x04];
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&alpn_ext);
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&(sv_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sv_ext);
        let mut ch_body = vec![0x03, 0x03];
        ch_body.extend_from_slice(&[0x11; 32]);
        ch_body.push(0);
        ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&exts);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&((ch_body.len() + 4) as u16).to_be_bytes());
        rec.extend_from_slice(&[
            1,
            ((ch_body.len() >> 16) & 0xff) as u8,
            ((ch_body.len() >> 8) & 0xff) as u8,
            (ch_body.len() & 0xff) as u8,
        ]);
        rec.extend_from_slice(&ch_body);

        let full = inspect_l7(true, 54321, 443, &rec, 54).expect("full ch");
        let fast = inspect_l7_summary(true, 54321, 443, &rec).expect("fast ch");
        assert_eq!(fast.protocol, L7Protocol::Tls);
        assert_eq!(fast.summary, full.summary);
        assert_eq!(fast.host_or_sni, full.host_or_sni);
        assert!(!fast.is_error);
    }

    #[test]
    fn inspect_l7_summary_dns_http_quic_dhcp_and_error_flags() {
        // DNS Query & NXDOMAIN Response & mDNS
        let dns_query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let q = inspect_l7_summary(false, 51234, 53, &dns_query).expect("dns query");
        assert_eq!(q.protocol, L7Protocol::Dns);
        assert_eq!(q.summary, "DNS Query A example.com");
        assert_eq!(q.host_or_sni.as_deref(), Some("example.com"));
        assert!(!q.is_error);

        let mdns = inspect_l7_summary(false, 5353, 5353, &dns_query).expect("mdns");
        assert_eq!(mdns.protocol, L7Protocol::Mdns);
        assert!(!mdns.is_error);

        let dns_nx = vec![
            0x00, 0x42, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 3, b'b', b'a',
            b'd', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let nx = inspect_l7_summary(false, 53, 51234, &dns_nx).expect("nxdomain");
        assert!(nx.is_error);
        assert_eq!(nx.summary, "DNS Response NXDOMAIN bad.example");

        // DNS over TCP coalesced (query + NXDOMAIN -> is_error=true)
        let mut tcp_dns = Vec::new();
        tcp_dns.extend_from_slice(&(dns_query.len() as u16).to_be_bytes());
        tcp_dns.extend_from_slice(&dns_query);
        tcp_dns.extend_from_slice(&(dns_nx.len() as u16).to_be_bytes());
        tcp_dns.extend_from_slice(&dns_nx);
        let tcp_s = inspect_l7_summary(true, 53, 55000, &tcp_dns).expect("tcp dns");
        assert!(tcp_s.is_error);
        assert!(tcp_s.summary.contains("2 messages"));

        // HTTP/1.x: request, 200 OK, 404 (not server error), 500 & 503 (is_error=true)
        let http_req = b"GET /api/v1 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: x\r\n\r\n";
        let hr = inspect_l7_summary(true, 50000, 80, http_req).expect("http req");
        assert_eq!(hr.protocol, L7Protocol::Http);
        assert_eq!(hr.summary, "HTTP GET /api/v1 · Host api.example.com");
        assert_eq!(hr.host_or_sni.as_deref(), Some("api.example.com"));
        assert!(!hr.is_error);

        let http_200 = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhi";
        let h200 = inspect_l7_summary(true, 80, 50000, http_200).expect("http 200");
        assert_eq!(h200.summary, "HTTP 200 OK · text/plain");
        assert!(!h200.is_error);

        let http_404 = b"HTTP/1.1 404 Not Found\r\n\r\n";
        let h404 = inspect_l7_summary(true, 80, 50000, http_404).expect("http 404");
        assert_eq!(h404.summary, "HTTP 404 Not Found");
        assert!(!h404.is_error);

        let http_503 = b"HTTP/1.1 503 Service Unavailable\r\n\r\n";
        let h503 = inspect_l7_summary(true, 80, 50000, http_503).expect("http 503");
        assert_eq!(h503.summary, "HTTP 503 Service Unavailable");
        assert!(h503.is_error);

        // QUIC: coalesced Initial + Handshake & 1-RTT Short Header
        let mut quic = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 4, 1, 2, 3, 4, 0, 0, 0x04];
        quic.extend_from_slice(&[0xaa; 4]);
        quic.extend_from_slice(&[0xe0, 0x00, 0x00, 0x00, 0x01, 4, 1, 2, 3, 4, 0, 0x04]);
        quic.extend_from_slice(&[0xbb; 4]);
        let q_fast = inspect_l7_summary(false, 51000, 443, &quic).expect("quic coalesced");
        let q_full = inspect_l7(false, 51000, 443, &quic, 42).expect("quic full");
        assert_eq!(q_fast.protocol, L7Protocol::Quic);
        assert_eq!(q_fast.summary, q_full.summary);
        assert!(!q_fast.is_error);

        let mut short = vec![0x40u8];
        short.extend_from_slice(&[0x55; 20]);
        let s_fast = inspect_l7_summary(false, 443, 51000, &short).expect("quic short");
        let s_full = inspect_l7(false, 443, 51000, &short, 42).expect("quic short full");
        assert_eq!(s_fast.summary, s_full.summary);
        assert!(s_fast.summary.starts_with("疑似 QUIC"));
        assert!(!s_fast.is_error);

        // DHCP: ACK (is_error=false) & NAK (is_error=true)
        let mut dhcp = vec![0u8; 240];
        dhcp[0] = 2;
        dhcp[2] = 6;
        dhcp[16..20].copy_from_slice(&[192, 168, 1, 50]);
        dhcp[28..34].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        dhcp[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        let mut ack = dhcp.clone();
        ack.extend_from_slice(&[53, 1, 5, 51, 4, 0, 0, 0x0e, 0x10, 255]);
        let ack_s = inspect_l7_summary(false, 67, 68, &ack).expect("dhcp ack");
        assert_eq!(ack_s.protocol, L7Protocol::Dhcp);
        assert_eq!(ack_s.summary, "DHCP ACK · 192.168.1.50 (lease 3600s)");
        assert!(!ack_s.is_error);

        let mut nak = dhcp;
        nak[16..20].fill(0);
        nak.extend_from_slice(&[53, 1, 6, 255]);
        let nak_s = inspect_l7_summary(false, 67, 68, &nak).expect("dhcp nak");
        assert_eq!(nak_s.protocol, L7Protocol::Dhcp);
        assert!(nak_s.summary.starts_with("DHCP NAK"));
        assert!(nak_s.is_error);

        // Random / empty inputs return None
        assert!(inspect_l7_summary(true, 443, 50000, &[]).is_none());
        assert!(inspect_l7_summary(false, 12345, 54321, &[0xde, 0xad, 0xbe, 0xef]).is_none());
    }

    #[test]
    fn ntp_trims_trailing_nul_ascii_refid_and_dhcpv6_invalid_payload_falls_through() {
        for (raw_ref, expected) in [
            (*b"GPS\0", "GPS"),
            (*b"PPS\0", "PPS"),
            (*b"PTP\0", "PTP"),
            (*b"NIST", "NIST"),
            (*b"\0\0\0\0", "00000000"),
            (*b"A\0B\0", "41004200"),
        ] {
            let mut payload = [0u8; 48];
            payload[0] = 0x24; // LI=0, v4, server
            payload[1] = 1; // Stratum 1
            payload[12..16].copy_from_slice(&raw_ref);
            let layer = inspect_l7(false, 123, 50000, &payload, 42).expect("ntp layer");
            assert_eq!(layer.fields[4].value, expected);
        }

        // Stratum 2 keeps hex rendering even when the 4 IPv4 octets look like ASCII+NUL.
        let mut stratum2 = [0u8; 48];
        stratum2[0] = 0x24;
        stratum2[1] = 2;
        stratum2[12..16].copy_from_slice(b"GPS\0");
        let s2_layer = inspect_l7(false, 123, 50000, &stratum2, 42).expect("stratum2 ntp");
        assert_eq!(s2_layer.fields[4].value, "47505300");

        // Invalid DHCPv6 payload (QUIC v1 Long Header) on ports 546/547 must fall through to QUIC.
        let mut quic_long = vec![0xc3, 0x00, 0x00, 0x00, 0x01, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8, 0];
        quic_long.extend_from_slice(&[0x00; 16]);
        for (src, dst) in [(546, 547), (547, 546), (547, 547)] {
            assert_eq!(
                inspect_l7_summary(false, src, dst, &quic_long)
                    .expect("quic fallback summary")
                    .protocol,
                L7Protocol::Quic
            );
            assert_eq!(
                inspect_l7(false, src, dst, &quic_long, 42)
                    .expect("quic fallback layer")
                    .protocol,
                L7Protocol::Quic
            );
        }
    }
}
