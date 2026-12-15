//! Bounded matching of observed UDP/53 and TCP/53 DNS requests and responses.
use crate::{ObservedTransport, TransportData, VlanStack};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};

pub const DNS_WINDOW_NS: i128 = 10_000_000_000;

/// Iterate over at most 32 length-prefixed DNS messages fully captured in a
/// TCP payload. Each item contains the prefix offset, message offset, and
/// borrowed message bytes. Both offsets are relative to the TCP payload.
pub fn iter_tcp_dns_messages(payload: &[u8]) -> TcpDnsFrameIter<'_> {
    TcpDnsFrameIter {
        payload,
        offset: 0,
        messages_left: 32,
    }
}

pub struct TcpDnsFrameIter<'a> {
    payload: &'a [u8],
    offset: usize,
    messages_left: u8,
}

impl<'a> Iterator for TcpDnsFrameIter<'a> {
    type Item = (usize, usize, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.messages_left == 0 {
            return None;
        }
        let prefix_offset = self.offset;
        let rest = &self.payload[prefix_offset..];
        let len = u16::from_be_bytes(*rest.first_chunk::<2>()?) as usize;
        if len < 12 {
            return None;
        }
        let msg = rest[2..].get(..len)?;
        let msg_offset = prefix_offset + 2;
        self.offset = msg_offset + len;
        self.messages_left -= 1;
        Some((prefix_offset, msg_offset, msg))
    }
}

pub(crate) fn dns_elapsed_ns(request: i128, response: i128) -> Option<i128> {
    let delta = response.checked_sub(request)?;
    (0..=DNS_WINDOW_NS).contains(&delta).then_some(delta)
}

/// Human-readable DNS RR/Question type name.
pub fn qtype_name(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        41 => "OPT",
        43 => "DS",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        50 => "NSEC3",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        257 => "CAA",
        _ => "TYPE",
    }
}

/// Format a DNS type as a concise human-readable name (e.g. `"A"`, `"HTTPS"`, or `"TYPE99"`).
pub fn format_qtype(qtype: u16) -> String {
    let name = qtype_name(qtype);
    if name == "TYPE" {
        format!("TYPE{qtype}")
    } else {
        name.to_string()
    }
}

/// Human-readable DNS class name.
pub fn qclass_name(qclass: u16) -> &'static str {
    match qclass {
        1 => "IN",
        3 => "CH",
        4 => "HS",
        254 => "NONE",
        255 => "ANY",
        _ => "CLASS",
    }
}

/// Format a DNS class as a concise human-readable name (e.g. `"IN"` or `"CLASS99"`).
pub fn format_qclass(qclass: u16) -> String {
    let name = qclass_name(qclass);
    if name == "CLASS" {
        format!("CLASS{qclass}")
    } else {
        name.to_string()
    }
}

/// Human-readable DNS response code (RCODE) name.
pub fn rcode_name(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => "UNKNOWN",
    }
}

/// Human-readable DNS opcode name.
pub fn opcode_name(opcode: u8) -> &'static str {
    match opcode {
        0 => "QUERY",
        1 => "IQUERY",
        2 => "STATUS",
        4 => "NOTIFY",
        5 => "UPDATE",
        _ => "OPCODE",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsRecordSection {
    Answer,
    Authority,
    Additional,
}

impl DnsRecordSection {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Answer => "Answer",
            Self::Authority => "Authority",
            Self::Additional => "Additional",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsDecodedQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub offset: usize,
    pub len: usize,
    pub name_offset: usize,
    pub name_len: usize,
    pub qtype_offset: usize,
    pub qclass_offset: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsDecodedRecord {
    pub section: DnsRecordSection,
    pub name: String,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: String,
    pub offset: usize,
    pub len: usize,
    pub rdata_offset: usize,
    pub rdata_len: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsDecodedMessage {
    pub id: u16,
    pub flags: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub ad: bool,
    pub cd: bool,
    pub rcode: u8,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
    pub questions: Vec<DnsDecodedQuestion>,
    pub records: Vec<DnsDecodedRecord>,
    pub offset: usize,
    pub len: usize,
}

impl DnsDecodedMessage {
    pub fn rcode_name(&self) -> &'static str {
        rcode_name(self.rcode)
    }

    pub fn opcode_name(&self) -> &'static str {
        opcode_name(self.opcode)
    }

    pub fn primary_qname(&self) -> Option<&str> {
        self.questions
            .first()
            .map(|q| q.name.as_str())
            .or_else(|| self.records.first().map(|r| r.name.as_str()))
            .filter(|name| !name.is_empty() && *name != ".")
    }

    pub fn primary_qtype(&self) -> Option<u16> {
        self.questions.first().map(|q| q.qtype)
    }

    pub fn is_error(&self) -> bool {
        self.is_response && self.rcode != 0
    }

    pub fn answer_summaries(&self) -> Vec<String> {
        self.records
            .iter()
            .filter(|r| r.section == DnsRecordSection::Answer)
            .map(|r| r.rdata.clone())
            .collect()
    }

    pub fn summary(&self) -> String {
        if !self.is_response {
            if let Some(q) = self.questions.first() {
                return format!("DNS Query {} {}", format_qtype(q.qtype), q.name);
            }
            return format!("DNS Query (id=0x{:04x})", self.id);
        }

        let rcode = rcode_name(self.rcode);
        let qname = self
            .questions
            .first()
            .map(|q| q.name.as_str())
            .or_else(|| self.records.first().map(|r| r.name.as_str()));

        if self.rcode != 0 {
            return match qname {
                Some(name) => format!("DNS Response {rcode} {name}"),
                None => format!("DNS Response {rcode} (id=0x{:04x})", self.id),
            };
        }

        let answers: Vec<&DnsDecodedRecord> = self
            .records
            .iter()
            .filter(|r| r.section == DnsRecordSection::Answer)
            .collect();

        if let Some(first) = answers.first() {
            let extra = if answers.len() > 1 {
                format!(" (+{}, TTL {}s)", answers.len() - 1, first.ttl)
            } else {
                format!(" (TTL {}s)", first.ttl)
            };
            let subject = qname.unwrap_or(first.name.as_str());
            return format!("DNS Response {rcode} {subject} → {}{extra}", first.rdata);
        }

        match qname {
            Some(name) => format!("DNS Response {rcode} {name} (0 answers)"),
            None => format!("DNS Response {rcode} (0 answers)"),
        }
    }
}

fn read_be16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_be32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn append_sanitized_label(out: &mut String, raw: &[u8]) {
    for &b in raw {
        if b.is_ascii_graphic() || b == b' ' {
            out.push(b as char);
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
}

/// Safely decompress a DNS domain name with strict backward-only compression pointers,
/// RDATA/primary boundary enforcement (`primary_end`), and RFC 1035 255-byte wire length limit
/// (including the terminating root octet).
///
/// Returns `(decoded_name, wire_end_offset)` where `wire_end_offset` is the
/// offset in `msg` immediately following the encoded name (or its first pointer).
fn decode_dns_name_bounded(
    msg: &[u8],
    start: usize,
    primary_end: usize,
) -> Option<(String, usize)> {
    decode_dns_name_inner(msg, start, primary_end, true)
}

/// Decode an uncompressed DNS domain name strictly within `start..primary_end`
/// (rejecting any compression pointer or reserved label bits `(b & 0xc0) != 0`),
/// as required for SVCB/HTTPS `TargetName` by RFC 9460 §2.2.
fn decode_dns_name_uncompressed(
    msg: &[u8],
    start: usize,
    primary_end: usize,
) -> Option<(String, usize)> {
    decode_dns_name_inner(msg, start, primary_end, false)
}

fn decode_dns_name_inner(
    msg: &[u8],
    start: usize,
    primary_end: usize,
    allow_compression: bool,
) -> Option<(String, usize)> {
    const MAX_HOPS: usize = 16;
    const MAX_LABELS: usize = 128;
    const MAX_WIRE_LEN: usize = 255;

    let mut limit = primary_end.min(msg.len());
    let mut pos = start;
    let mut wire_end: Option<usize> = None;
    let mut hops = 0usize;
    let mut labels = 0usize;
    let mut wire_total = 0usize;
    let mut out = String::new();

    loop {
        if pos >= limit {
            return None;
        }
        let b = *msg.get(pos)?;
        if b & 0xc0 == 0xc0 {
            if !allow_compression {
                return None;
            }
            let next_pos = pos.checked_add(1)?;
            if next_pos >= limit {
                return None;
            }
            let next_byte = *msg.get(next_pos)?;
            let target = (usize::from(b & 0x3f) << 8) | usize::from(next_byte);
            // RFC 1035 §4.1.4: pointers must reference a prior occurrence in the message body
            // (after the 12-byte header and strictly before the current offset).
            if target < 12 || target >= pos || hops >= MAX_HOPS {
                return None;
            }
            hops += 1;
            wire_end.get_or_insert(pos.checked_add(2)?);
            limit = pos;
            pos = target;
        } else if b & 0xc0 != 0 {
            // Reserved/extended label types (01/10) are invalid in standard DNS names.
            return None;
        } else if b == 0 {
            wire_total = wire_total.checked_add(1)?;
            if wire_total > MAX_WIRE_LEN {
                return None;
            }
            let end = wire_end.unwrap_or(pos.checked_add(1)?);
            if out.is_empty() {
                out.push('.');
            }
            return Some((out, end));
        } else {
            let len = usize::from(b);
            labels += 1;
            wire_total = wire_total.checked_add(len.checked_add(1)?)?;
            if labels > MAX_LABELS || wire_total > MAX_WIRE_LEN {
                return None;
            }
            let label_start = pos.checked_add(1)?;
            let label_end = label_start.checked_add(len)?;
            if label_end > limit {
                return None;
            }
            let raw = msg.get(label_start..label_end)?;
            if !out.is_empty() {
                out.push('.');
            }
            append_sanitized_label(&mut out, raw);
            pos = label_end;
        }
    }
}

fn decode_dns_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    decode_dns_name_bounded(msg, start, msg.len())
}

fn hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    let shown = bytes.len().min(max_bytes);
    let mut s = String::with_capacity(shown * 2 + 3);
    for &b in &bytes[..shown] {
        s.push_str(&format!("{b:02x}"));
    }
    if bytes.len() > max_bytes {
        s.push_str("...");
    }
    s
}

pub(crate) fn split_dns_txt_string(rdata: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&len, rest) = rdata.split_first()?;
    rest.split_at_checked(usize::from(len))
}

pub(crate) fn decode_dns_srv_target(msg: &[u8], start: usize, end: usize) -> Option<String> {
    decode_dns_name_bounded(msg, start, end)
        .filter(|(_, name_end)| *name_end == end)
        .map(|(target, _)| target)
}

fn decode_txt_rdata(rdata: &[u8]) -> String {
    let mut remaining = rdata;
    let mut parts = Vec::new();
    let mut total_chars = 0usize;
    while let Some((chunk, rest)) = split_dns_txt_string(remaining) {
        remaining = rest;
        let text = String::from_utf8_lossy(chunk);
        let mut clean = String::with_capacity(text.len().min(120));
        for ch in text.chars() {
            if total_chars >= 120 {
                clean.push_str("...");
                break;
            }
            if ch.is_control() {
                clean.push('.');
            } else {
                clean.push(ch);
            }
            total_chars += 1;
        }
        parts.push(format!("\"{clean}\""));
        if total_chars >= 120 {
            break;
        }
    }
    if parts.is_empty() {
        format!("{}B", rdata.len())
    } else {
        parts.join(" ")
    }
}

fn decode_rdata(
    msg: &[u8],
    rtype: u16,
    rclass: u16,
    ttl: u32,
    rdata_start: usize,
    rdlen: usize,
) -> String {
    let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
        return format!("{rdlen}B (truncated)");
    };
    let Some(rdata) = msg.get(rdata_start..rdata_end) else {
        return format!("{rdlen}B (truncated)");
    };

    match rtype {
        // A
        1 if rdlen == 4 => Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string(),
        // AAAA
        28 if rdlen == 16 => {
            if let Ok(octets) = <[u8; 16]>::try_from(rdata) {
                Ipv6Addr::from(octets).to_string()
            } else {
                format!("16B ({})", hex_preview(rdata, 16))
            }
        }
        // NS, CNAME, PTR
        2 | 5 | 12 => decode_dns_name_bounded(msg, rdata_start, rdata_end)
            .filter(|(_, end)| *end == rdata_end)
            .map(|(name, _)| name)
            .unwrap_or_else(|| format!("{rdlen}B ({})", hex_preview(rdata, 16))),
        // MX
        15 if rdlen >= 3 => {
            let pref = read_be16(rdata, 0).unwrap_or(0);
            match decode_dns_name_bounded(msg, rdata_start + 2, rdata_end)
                .filter(|(_, end)| *end == rdata_end)
            {
                Some((exchange, _)) => format!("{pref} {exchange}"),
                None => format!("pref={pref} ({rdlen}B)"),
            }
        }
        // TXT
        16 => decode_txt_rdata(rdata),
        // SRV
        33 if rdlen >= 7 => {
            let prio = read_be16(rdata, 0).unwrap_or(0);
            let weight = read_be16(rdata, 2).unwrap_or(0);
            let port = read_be16(rdata, 4).unwrap_or(0);
            match decode_dns_srv_target(msg, rdata_start + 6, rdata_end) {
                Some(target) => format!("{prio} {weight} {port} {target}"),
                None => format!("{prio} {weight} {port} ({rdlen}B)"),
            }
        }
        // SOA (MNAME + RNAME + 20-byte fixed trailer strictly within RDLENGTH)
        6 => (|| -> Option<String> {
            let (mname, pos) = decode_dns_name_bounded(msg, rdata_start, rdata_end)?;
            let (rname, pos) = decode_dns_name_bounded(msg, pos, rdata_end)?;
            if pos.checked_add(20)? != rdata_end {
                return None;
            }
            let serial = read_be32(msg, pos)?;
            Some(format!("{mname} {rname} serial={serial}"))
        })()
        .unwrap_or_else(|| format!("{rdlen}B ({})", hex_preview(rdata, 16))),
        // OPT (EDNS0)
        41 => {
            let edns_ver = ((ttl >> 16) & 0xff) as u8;
            let do_bit = (ttl & 0x8000) != 0;
            if do_bit {
                format!("EDNS{edns_ver} udp={rclass} DO opts={rdlen}B")
            } else {
                format!("EDNS{edns_ver} udp={rclass} opts={rdlen}B")
            }
        }
        // SVCB / HTTPS (RFC 9460 §2.2: TargetName MUST NOT use DNS compression)
        64 | 65 if rdlen >= 3 => {
            let prio = read_be16(rdata, 0).unwrap_or(0);
            match decode_dns_name_uncompressed(msg, rdata_start + 2, rdata_end) {
                Some((target, _)) => format!("prio={prio} target={target}"),
                None => format!("prio={prio} ({rdlen}B)"),
            }
        }
        // CAA
        257 if rdlen >= 3 => {
            let flags = rdata[0];
            let tag_len = usize::from(rdata[1]);
            if let Some(tag_bytes) = rdata.get(2..2 + tag_len) {
                let tag = String::from_utf8_lossy(tag_bytes);
                let val_bytes = rdata.get(2 + tag_len..).unwrap_or(&[]);
                let val = String::from_utf8_lossy(val_bytes);
                format!("{flags} {tag} \"{val}\"")
            } else {
                format!("{rdlen}B ({})", hex_preview(rdata, 16))
            }
        }
        _ => {
            if rdlen == 0 {
                "empty".to_string()
            } else {
                format!("{rdlen}B ({})", hex_preview(rdata, 16))
            }
        }
    }
}

/// Decode a complete DNS message (header, questions, and Answer/Authority/Additional RRs)
/// with frame-absolute byte spans derived from `base_offset`.
pub fn decode_dns_message(payload: &[u8], base_offset: usize) -> Option<DnsDecodedMessage> {
    if payload.len() < 12 {
        return None;
    }

    let id = read_be16(payload, 0)?;
    let flags = read_be16(payload, 2)?;
    let qdcount = read_be16(payload, 4)?;
    let ancount = read_be16(payload, 6)?;
    let nscount = read_be16(payload, 8)?;
    let arcount = read_be16(payload, 10)?;

    let is_response = (flags & 0x8000) != 0;
    let opcode = ((flags >> 11) & 0x0f) as u8;
    let aa = (flags & 0x0400) != 0;
    let tc = (flags & 0x0200) != 0;
    let rd = (flags & 0x0100) != 0;
    let ra = (flags & 0x0080) != 0;
    let z = (flags & 0x0040) != 0;
    let ad = (flags & 0x0020) != 0;
    let cd = (flags & 0x0010) != 0;
    let rcode = (flags & 0x000f) as u8;

    // Strict structural checks to reject random non-DNS payloads.
    if z || opcode > 5 {
        return None;
    }
    let total_rr = usize::from(ancount)
        .checked_add(usize::from(nscount))?
        .checked_add(usize::from(arcount))?;
    if qdcount > 64 || total_rr > 256 {
        return None;
    }
    if qdcount == 0 && (!is_response || total_rr == 0) {
        return None;
    }

    let mut pos = 12usize;
    let mut questions = Vec::with_capacity(usize::from(qdcount).min(16));
    for _ in 0..qdcount {
        let q_start = pos;
        let Some((name, name_end)) = decode_dns_name(payload, pos) else {
            if tc && !questions.is_empty() {
                break;
            }
            return None;
        };
        let Some(qtype) = read_be16(payload, name_end) else {
            if tc && !questions.is_empty() {
                break;
            }
            return None;
        };
        let Some(qclass) = read_be16(payload, name_end.checked_add(2)?) else {
            if tc && !questions.is_empty() {
                break;
            }
            return None;
        };
        let q_end = name_end.checked_add(4)?;
        questions.push(DnsDecodedQuestion {
            name,
            qtype,
            qclass,
            offset: base_offset.checked_add(q_start)?,
            len: q_end - q_start,
            name_offset: base_offset.checked_add(q_start)?,
            name_len: name_end - q_start,
            qtype_offset: base_offset.checked_add(name_end)?,
            qclass_offset: base_offset.checked_add(name_end.checked_add(2)?)?,
        });
        pos = q_end;
    }

    let mut records = Vec::with_capacity(total_rr.min(32));
    let sections = [
        (DnsRecordSection::Answer, ancount),
        (DnsRecordSection::Authority, nscount),
        (DnsRecordSection::Additional, arcount),
    ];

    'sections: for (section, count) in sections {
        for _ in 0..count {
            let rr_start = pos;
            let Some((name, name_end)) = decode_dns_name(payload, pos) else {
                if tc {
                    break 'sections;
                }
                return None;
            };
            let Some(fixed) = payload.get(name_end..name_end.checked_add(10)?) else {
                if tc {
                    break 'sections;
                }
                return None;
            };
            let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
            let rclass = u16::from_be_bytes([fixed[2], fixed[3]]);
            let ttl = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
            let rdlen = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
            let rdata_start = name_end.checked_add(10)?;
            let rdata_end = rdata_start.checked_add(rdlen)?;
            if rdata_end > payload.len() {
                if tc {
                    break 'sections;
                }
                return None;
            }
            let rdata = decode_rdata(payload, rtype, rclass, ttl, rdata_start, rdlen);
            records.push(DnsDecodedRecord {
                section,
                name,
                rtype,
                rclass,
                ttl,
                rdata,
                offset: base_offset.checked_add(rr_start)?,
                len: rdata_end - rr_start,
                rdata_offset: base_offset.checked_add(rdata_start)?,
                rdata_len: rdlen,
            });
            pos = rdata_end;
        }
    }

    if !tc && pos != payload.len() {
        return None;
    }

    Some(DnsDecodedMessage {
        id,
        flags,
        is_response,
        opcode,
        aa,
        tc,
        rd,
        ra,
        ad,
        cd,
        rcode,
        qdcount,
        ancount,
        nscount,
        arcount,
        questions,
        records,
        offset: base_offset,
        len: payload.len(),
    })
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct DnsQuestion {
    pub id: u16,
    pub response: bool,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

fn be16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

// Validate a resource-record owner name, including backward-only compression pointers
// and RFC 1035 255-byte expanded-name limit (counting the terminating root octet).
fn rr_name_end(data: &[u8], start: usize) -> Option<usize> {
    let mut limit = data.len();
    let mut pos = start;
    let mut end = None;
    let mut hops = 0usize;
    let mut size = 0usize;
    loop {
        if pos >= limit {
            return None;
        }
        let b = *data.get(pos)?;
        if b & 0xc0 == 0xc0 {
            let next_pos = pos.checked_add(1)?;
            if next_pos >= limit {
                return None;
            }
            let target = (usize::from(b & 0x3f) << 8) | usize::from(*data.get(next_pos)?);
            if target < 12 || target >= pos || hops >= 16 {
                return None;
            }
            end.get_or_insert(pos.checked_add(2)?);
            limit = pos;
            pos = target;
            hops += 1;
        } else if b & 0xc0 != 0 {
            return None;
        } else if b == 0 {
            size = size.checked_add(1)?;
            if size > 255 {
                return None;
            }
            return Some(end.unwrap_or(pos + 1));
        } else {
            let n = usize::from(b);
            size = size.checked_add(n.checked_add(1)?)?;
            if size > 255 {
                return None;
            }
            let label_start = pos.checked_add(1)?;
            let label_end = label_start.checked_add(n)?;
            if label_end > limit {
                return None;
            }
            data.get(label_start..label_end)?;
            pos = label_end;
        }
    }
}
pub(crate) fn dns_question_from_decoded(
    dns: &DnsDecodedMessage,
    payload: &[u8],
) -> Option<DnsQuestion> {
    if dns.opcode != 0 || dns.tc || dns.qdcount != 1 {
        return None;
    }
    let rr_count =
        usize::from(dns.ancount) + usize::from(dns.nscount) + usize::from(dns.arcount);
    if rr_count > 128 {
        return None;
    }
    let q = dns.questions.first()?;
    let rel_start = q.name_offset.checked_sub(dns.offset)?;
    let rel_end = rel_start.checked_add(q.name_len)?;
    let raw_name = payload.get(rel_start..rel_end)?;
    let mut pos = 0usize;
    let mut name = Vec::with_capacity(raw_name.len());
    loop {
        let len = usize::from(*raw_name.get(pos)?);
        pos += 1;
        if len == 0 {
            if pos != raw_name.len() {
                return None;
            }
            break;
        }
        if len > 63 {
            return None;
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        for &b in raw_name.get(pos..pos.checked_add(len)?)? {
            if !b.is_ascii_alphanumeric() && b != b'-' && b != b'_' {
                return None;
            }
            name.push(b.to_ascii_lowercase());
        }
        pos += len;
    }
    Some(DnsQuestion {
        id: dns.id,
        response: dns.is_response,
        name: String::from_utf8(name).ok()?,
        qtype: q.qtype,
        qclass: q.qclass,
    })
}

pub fn inspect_dns(payload: &[u8]) -> Option<DnsQuestion> {
    if payload.len() < 12 {
        return None;
    }
    let flags = be16(&payload[2..4]);
    // Standard opcode, untruncated, exactly one uncompressed question.
    if flags & 0x7800 != 0 || flags & 0x0200 != 0 || be16(&payload[4..6]) != 1 {
        return None;
    }
    let mut pos = 12usize;
    let mut name = Vec::new();
    let mut wire_len = 0usize;
    loop {
        let len = usize::from(*payload.get(pos)?);
        pos += 1;
        if len == 0 {
            wire_len = wire_len.checked_add(1)?;
            if wire_len > 255 {
                return None;
            }
            break;
        }
        if len > 63 {
            return None;
        }
        wire_len = wire_len.checked_add(len + 1)?;
        if wire_len > 255 {
            return None;
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        for &b in payload.get(pos..pos + len)? {
            if !b.is_ascii_alphanumeric() && b != b'-' && b != b'_' {
                return None;
            }
            name.push(b.to_ascii_lowercase());
        }
        pos += len;
    }
    let tail = payload.get(pos..pos + 4)?;
    let qtype = be16(&tail[0..2]);
    let qclass = be16(&tail[2..4]);
    pos += 4;
    let rr_count = usize::from(be16(&payload[6..8]))
        + usize::from(be16(&payload[8..10]))
        + usize::from(be16(&payload[10..12]));
    if rr_count > 128 {
        return None;
    }
    for _ in 0..rr_count {
        pos = rr_name_end(payload, pos)?;
        let fixed = payload.get(pos..pos + 10)?;
        let rdlen = usize::from(be16(&fixed[8..10]));
        pos = pos.checked_add(10 + rdlen)?;
        if pos > payload.len() {
            return None;
        }
    }
    if pos != payload.len() {
        return None;
    }
    Some(DnsQuestion {
        id: be16(&payload[0..2]),
        response: flags & 0x8000 != 0,
        name: String::from_utf8(name).ok()?,
        qtype,
        qclass,
    })
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DnsTransport {
    Udp,
    Tcp,
}

impl DnsTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

impl fmt::Display for DnsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DnsKey {
    pub section: u32,
    pub interface: u32,
    pub vlan: VlanStack,
    pub transport: DnsTransport,
    pub client: SocketAddr,
    pub server: SocketAddr,
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsStatus {
    Unique,
    Ambiguous,
    Unmatched,
    MissingResponseTime,
    MissingRequestTime,
    PendingLimit,
}

impl DnsStatus {
    pub fn code(self) -> &'static str {
        match self {
            Self::Unique => "matched",
            Self::Ambiguous => "ambiguous",
            Self::Unmatched => "unmatched",
            Self::MissingResponseTime => "indeterminate_response_time",
            Self::MissingRequestTime => "indeterminate_request_time",
            Self::PendingLimit => "indeterminate_pending_limit",
        }
    }
}

pub struct DnsResponse {
    pub key: DnsKey,
    pub status: DnsStatus,
    pub response: usize,
    pub requests: Vec<usize>,
    pub rcode: u8,
    pub rtt_ns: Option<i128>,
    pub answers: Vec<String>,
}

#[derive(Clone, Copy)]
struct Pending {
    frame: usize,
    time: i128,
}

type DnsScope = (u32, u32, DnsTransport);

/// Observations must be supplied in capture arrival order. A unique result
/// describes these observed frames and this match window only.
pub struct DnsTracker {
    pending: BTreeMap<DnsKey, Vec<Pending>>,
    // A delayed duplicate reply can be indistinguishable from the answer
    // to a second identical question. Never publish its apparent RTT.
    answered: BTreeMap<DnsKey,i128>,
    limit: usize,
    count: usize,
    overflow: u64,
    unsupported: u64,
    overflowed_keys: BTreeMap<DnsKey, (i128, i128)>,
    untracked_overflow: BTreeMap<DnsScope, (i128, i128)>,
    missing_request_time_keys: BTreeSet<DnsKey>,
    missing_request_time_overflow: BTreeSet<DnsScope>,
    last_prune: BTreeMap<(u32, u32), i128>,
}

fn record_window(map: &mut BTreeMap<DnsScope, (i128, i128)>, scope: DnsScope, time: i128) {
    map.entry(scope)
        .and_modify(|(min_t, max_t)| {
            *min_t = (*min_t).min(time);
            *max_t = (*max_t).max(time);
        })
        .or_insert((time, time));
}

fn within_overflow_window(window: (i128, i128), response_time: i128) -> bool {
    let (min_t, max_t) = window;
    response_time >= min_t
        && response_time
            .checked_sub(max_t)
            .is_some_and(|dt| dt <= DNS_WINDOW_NS)
}

impl DnsTracker {
    pub fn new(limit: usize) -> Self {
        Self {
            pending: BTreeMap::new(),
            answered: BTreeMap::new(),
            limit,
            count: 0,
            overflow: 0,
            unsupported: 0,
            overflowed_keys: BTreeMap::new(),
            untracked_overflow: BTreeMap::new(),
            missing_request_time_keys: BTreeSet::new(),
            missing_request_time_overflow: BTreeSet::new(),
            last_prune: BTreeMap::new(),
        }
    }

    pub fn pending_overflow(&self) -> u64 {
        self.overflow
    }

    pub fn unsupported_or_unknown_time(&self) -> u64 {
        self.unsupported
    }

    pub fn pending_requests(&self) -> impl Iterator<Item = (&DnsKey, usize)> {
        self.pending
            .iter()
            .flat_map(|(key, frames)| frames.iter().map(move |p| (key, p.frame)))
    }

    /// A new TCP incarnation cannot complete outstanding DNS exchanges
    /// from the old one, even if the source port and transaction ID repeat.
    pub fn close_tcp(&mut self, section:u32,interface:u32,a:SocketAddr,b:SocketAddr) {
        let keep=|k:&DnsKey| k.section!=section||k.interface!=interface||k.transport!=DnsTransport::Tcp||
            !((k.client==a&&k.server==b)||(k.client==b&&k.server==a));
        let mut removed=0;
        self.pending.retain(|key,p|{
            if keep(key){return true}
            removed+=p.len();false
        });
        self.count-=removed;
        self.answered.retain(|key,_|keep(key));
        self.overflowed_keys.retain(|key,_|keep(key));
        self.missing_request_time_keys.retain(keep);
    }

    fn prune_expired(&mut self, section: u32, interface: u32, now: i128) {
        let mut removed = 0usize;
        self.pending.retain(|key, frames| {
            if key.section != section || key.interface != interface {
                return true;
            }
            let before = frames.len();
            frames.retain(|p| !now.checked_sub(p.time).is_some_and(|dt| dt > DNS_WINDOW_NS));
            removed += before - frames.len();
            !frames.is_empty()
        });
        self.count -= removed;
        self.answered.retain(|key,t|key.section!=section||key.interface!=interface||
            !now.checked_sub(*t).is_some_and(|dt|dt>DNS_WINDOW_NS));
        self.overflowed_keys.retain(|key, &mut (_, max_t)| {
            if key.section != section || key.interface != interface {
                return true;
            }
            !now.checked_sub(max_t).is_some_and(|dt| dt > DNS_WINDOW_NS)
        });
        // Both transports share the capture clock and pending capacity.
        for transport in [DnsTransport::Udp, DnsTransport::Tcp] {
            let scope = (section, interface, transport);
            if self
                .untracked_overflow
                .get(&scope)
                .is_some_and(|&(_, max_t)| {
                    now.checked_sub(max_t).is_some_and(|dt| dt > DNS_WINDOW_NS)
                })
            {
                self.untracked_overflow.remove(&scope);
            }
        }
        self.last_prune.insert((section, interface), now);
    }

    fn maybe_prune(&mut self, section: u32, interface: u32, now: i128) {
        let scope = (section, interface);
        match self.last_prune.get(&scope).copied() {
            None => {
                self.last_prune.insert(scope, now);
            }
            Some(last) if now.checked_sub(last).is_some_and(|dt| dt >= DNS_WINDOW_NS) => {
                self.prune_expired(section, interface, now);
            }
            Some(_) => {}
        }
    }

    /// Observe a UDP datagram and return its DNS response, if present.
    pub fn observe(
        &mut self,
        transport: ObservedTransport<'_>,
        frame: usize,
        section: u32,
        interface: u32,
        time: Option<i128>,
    ) -> Option<DnsResponse> {
        let TransportData::Udp { payload } = transport.data else {
            return None;
        };
        self.observe_message(
            transport,
            payload,
            frame,
            (section, interface, DnsTransport::Udp),
            time,
        )
    }

    /// Observe a UDP datagram or the complete length-prefixed DNS messages in
    /// one TCP segment. Pass the bounded payload from
    /// `inspect_transport_with_payload` or `inspect_transport_layers_with_payload`.
    /// UDP uses the payload already in `transport`. Responses are returned in
    /// wire order and each carries the supplied frame ID.
    pub fn observe_packet(
        &mut self,
        transport: ObservedTransport<'_>,
        payload: &[u8],
        frame: usize,
        section: u32,
        interface: u32,
        time: Option<i128>,
    ) -> Vec<DnsResponse> {
        if transport.source.port() != 53 && transport.destination.port() != 53 {
            return Vec::new();
        }
        match transport.data {
            TransportData::Udp { .. } => self
                .observe(transport, frame, section, interface, time)
                .into_iter()
                .collect(),
            TransportData::Tcp { .. } => iter_tcp_dns_messages(payload)
                .filter_map(|(_, _, message)| {
                    self.observe_message(
                        transport,
                        message,
                        frame,
                        (section, interface, DnsTransport::Tcp),
                        time,
                    )
                })
                .collect(),
        }
    }

    fn observe_message(
        &mut self,
        transport: ObservedTransport<'_>,
        payload: &[u8],
        frame: usize,
        scope: DnsScope,
        time: Option<i128>,
    ) -> Option<DnsResponse> {
        if transport.source.port() != 53 && transport.destination.port() != 53 {
            return None;
        }
        let Some(question) = inspect_dns(payload) else {
            self.unsupported += 1;
            return None;
        };
        let (client, server) = if question.response {
            (transport.destination, transport.source)
        } else {
            (transport.source, transport.destination)
        };
        if server.port() != 53 {
            self.unsupported += 1;
            return None;
        }
        let (section, interface, dns_transport) = scope;
        if let Some(now) = time {
            self.maybe_prune(section, interface, now);
        }
        let key = DnsKey {
            section,
            interface,
            vlan: transport.vlan,
            transport: dns_transport,
            client,
            server,
            id: question.id,
            name: question.name,
            qtype: question.qtype,
            qclass: question.qclass,
        };
        if !question.response {
            match time {
                Some(req_time) => {
                    if self.count >= self.limit {
                        self.prune_expired(section, interface, req_time);
                    }
                    if self.count < self.limit {
                        self.pending.entry(key).or_default().push(Pending {
                            frame,
                            time: req_time,
                        });
                        self.count += 1;
                    } else {
                        self.overflow += 1;
                        if let Some((min_t, max_t)) = self.overflowed_keys.get_mut(&key) {
                            *min_t = (*min_t).min(req_time);
                            *max_t = (*max_t).max(req_time);
                        } else if self.overflowed_keys.len() < self.limit {
                            self.overflowed_keys.insert(key, (req_time, req_time));
                        } else {
                            record_window(&mut self.untracked_overflow, scope, req_time);
                        }
                    }
                }
                None => {
                    self.unsupported += 1;
                    if !self.missing_request_time_keys.contains(&key) {
                        if self.missing_request_time_keys.len() < self.limit {
                            self.missing_request_time_keys.insert(key);
                        } else {
                            self.missing_request_time_overflow.insert(scope);
                        }
                    }
                }
            }
            return None;
        }
        let mut requests = Vec::new();
        let mut matched_times = Vec::new();
        if let Some((resp_time, pending)) = time.zip(self.pending.get_mut(&key)) {
            pending.retain(|p| {
                if dns_elapsed_ns(p.time, resp_time).is_some() {
                    requests.push(p.frame);
                    matched_times.push(p.time);
                    false
                } else {
                    true
                }
            });
            if pending.is_empty() {
                self.pending.remove(&key);
            }
            self.count -= requests.len();
        }
        let status = match time {
            None => DnsStatus::MissingResponseTime,
            Some(resp_time) => {
                let key_overflowed = self
                    .overflowed_keys
                    .get(&key)
                    .is_some_and(|&window| within_overflow_window(window, resp_time))
                    || self
                        .untracked_overflow
                        .get(&scope)
                        .is_some_and(|&window| within_overflow_window(window, resp_time));
                let key_missing_time = self.missing_request_time_keys.contains(&key)
                    || self.missing_request_time_overflow.contains(&scope);
                if key_overflowed {
                    DnsStatus::PendingLimit
                } else if key_missing_time {
                    DnsStatus::MissingRequestTime
                } else {
                    match requests.len() {
                        0 => DnsStatus::Unmatched,
                        1 if self.answered.get(&key).is_some_and(|&then|resp_time.saturating_sub(then)<=DNS_WINDOW_NS) => DnsStatus::Ambiguous,
                        1 => DnsStatus::Unique,
                        _ => DnsStatus::Ambiguous,
                    }
                }
            }
        };
        if let Some(now)=time.filter(|_|!requests.is_empty()) {
            if let Some(last)=self.answered.get_mut(&key){ *last=(*last).max(now); }
            else if self.answered.len()<self.limit {self.answered.insert(key.clone(),now);}
            else{
                // If we cannot remember a reply, subsequent reuse in its
                // scope must fail closed until the duplicate window expires.
                record_window(&mut self.untracked_overflow,scope,now);
                self.overflow=self.overflow.saturating_add(1);
            }
        }
        let rcode = payload.get(3).map_or(0, |b| b & 0x0f);
        let rtt_ns = match (status, time, matched_times.as_slice()) {
            (DnsStatus::Unique, Some(resp_time), [req_time]) => resp_time.checked_sub(*req_time),
            _ => None,
        };
        let answers = decode_dns_message(payload, 0)
            .map(|msg| msg.answer_summaries())
            .unwrap_or_default();
        Some(DnsResponse {
            key,
            status,
            response: frame,
            requests,
            rcode,
            rtt_ns,
            answers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn tcp_frame_iterator_borrows_messages_and_caps_each_segment_at_32() {
        let mut segment = Vec::new();
        for id in 0..33u16 {
            segment.extend(12u16.to_be_bytes());
            segment.extend(id.to_be_bytes());
            segment.extend([0; 10]);
        }
        let mut messages = iter_tcp_dns_messages(&segment);
        for id in 0..32u16 {
            let prefix = usize::from(id) * 14;
            let (prefix_offset, msg_offset, msg) = messages.next().unwrap();
            assert_eq!((prefix_offset, msg_offset), (prefix, prefix + 2));
            assert_eq!(&msg[..2], &id.to_be_bytes());
            assert_eq!(msg.len(), 12);
            assert_eq!(msg.as_ptr(), segment[msg_offset..].as_ptr());
        }
        assert!(messages.next().is_none());
    }

    #[test]
    fn tcp_frame_iterator_preserves_the_complete_prefix_on_invalid_tails() {
        let frame = [0, 12, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for tail in [
            &[0][..],
            &[0, 12, 1, 2],
            &[0, 11, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ] {
            let segment = [frame.as_slice(), frame.as_slice(), tail].concat();
            let mut messages = iter_tcp_dns_messages(&segment);
            assert_eq!(messages.next(), Some((0, 2, &frame[2..])));
            assert_eq!(messages.next(), Some((14, 16, &frame[2..])));
            assert!(messages.next().is_none());
            assert!(messages.next().is_none());
        }
    }

    fn dns_packet(id: u16, label: &[u8], response: bool) -> Vec<u8> {
        let mut d = vec![
            (id >> 8) as u8,
            id as u8,
            if response { 0x81 } else { 0x01 },
            if response { 0x80 } else { 0 },
            0,
            1,
            0,
            if response { 1 } else { 0 },
            0,
            0,
            0,
            0,
        ];
        d.push(label.len() as u8);
        d.extend_from_slice(label);
        d.extend_from_slice(&[3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        if response {
            d.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        }
        d
    }

    fn udp(client_port: u16, response: bool, payload: &[u8]) -> ObservedTransport<'_> {
        let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), client_port);
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)), 53);
        let (source, destination) = if response {
            (server, client)
        } else {
            (client, server)
        };
        ObservedTransport {
            vlan: Default::default(),
            source,
            destination,
            data: TransportData::Udp { payload },
        }
    }

    fn tcp_segment(messages: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
        let mut segment = Vec::new();
        for message in messages {
            segment.extend((message.len() as u16).to_be_bytes());
            segment.extend(message);
        }
        segment
    }

    fn observe_tcp(
        tracker: &mut DnsTracker,
        response: bool,
        segment: &[u8],
        frame: usize,
        time: Option<i128>,
    ) -> Vec<DnsResponse> {
        let tcp = ObservedTransport {
            data: TransportData::Tcp { flags: 0x18 },
            ..udp(53000, response, &[])
        };
        tracker.observe_packet(tcp, segment, frame, 0, 0, time)
    }

    #[test]
    fn a_late_duplicate_must_not_create_a_second_round_trip() {
        let mut tracker=DnsTracker::new(16);
        let q=dns_packet(17,b"abc",false);
        let r=dns_packet(17,b"abc",true);
        for (n,status) in [(1,DnsStatus::Unique),(3,DnsStatus::Ambiguous),(20,DnsStatus::Unique)] {
            let ns=n as i128*1_000_000_000;
            tracker.observe(udp(36005,false,&q),n,0,0,Some(ns));
            let answer=tracker.observe(udp(36005,true,&r),n+1,0,0,Some(ns+100)).unwrap();
            assert_eq!(answer.status,status);
            assert_eq!(answer.rtt_ns,(status==DnsStatus::Unique).then_some(100));
        }
    }

    #[test]
    fn tracker_isolates_udp_and_tcp_with_identical_endpoints_and_questions() {
        let mut tracker = DnsTracker::new(4);
        let q = dns_packet(1, b"Example", false);
        let r = dns_packet(1, b"EXAMPLE", true);
        let tcp_q = tcp_segment([q.clone()]);
        let tcp_r = tcp_segment([r.clone()]);

        tracker.observe(udp(53000, false, &q), 0, 0, 0, Some(0));
        let unsolicited = observe_tcp(&mut tracker, true, &tcp_r, 1, Some(1));
        assert_eq!(unsolicited.len(), 1);
        assert_eq!(unsolicited[0].status, DnsStatus::Unmatched);

        observe_tcp(&mut tracker, false, &tcp_q, 2, Some(2));
        assert_eq!(tracker.pending_requests().count(), 2);
        let udp = tracker
            .observe(udp(53000, true, &r), 3, 0, 0, Some(3))
            .unwrap();
        let tcp = observe_tcp(&mut tracker, true, &tcp_r, 4, Some(4));
        assert_eq!(udp.status, DnsStatus::Unique);
        assert_eq!(tcp[0].status, DnsStatus::Unique);
        assert_eq!(udp.requests, [0]);
        assert_eq!(tcp[0].requests, [2]);
        assert_eq!(udp.key.name, "example.com");
        assert_eq!(tcp[0].key.name, udp.key.name);
        assert_eq!(udp.key.transport.as_str(), "udp");
        assert_eq!(tcp[0].key.transport.as_str(), "tcp");
        assert_eq!(udp.key.transport.to_string(), "UDP");
        assert_eq!(tcp[0].key.transport.to_string(), "TCP");
        assert_eq!(tracker.pending_requests().count(), 0);
    }

    #[test]
    fn tcp_segment_pairs_each_response_before_a_truncated_tail() {
        let mut tracker = DnsTracker::new(4);
        let queries = tcp_segment((1..=3).map(|id| dns_packet(id, b"example", false)));
        let mut responses = tcp_segment((1..=3).map(|id| dns_packet(id, b"example", true)));
        responses.pop();

        assert!(observe_tcp(&mut tracker, false, &queries, 10, Some(100)).is_empty());
        let results = observe_tcp(&mut tracker, true, &responses, 11, Some(200));
        assert_eq!(results.len(), 2);
        for (result, id) in results.iter().zip([1, 2]) {
            assert_eq!(result.key.id, id);
            assert_eq!(result.key.transport, DnsTransport::Tcp);
            assert_eq!(result.response, 11);
            assert_eq!(result.requests, [10]);
            assert_eq!(result.status, DnsStatus::Unique);
            assert_eq!(result.rtt_ns, Some(100));
            assert_eq!(result.answers, ["192.0.2.1"]);
        }
        let remaining: Vec<_> = tracker
            .pending_requests()
            .map(|(key, id)| (key.id, id))
            .collect();
        assert_eq!(remaining, [(3, 10)]);
    }

    #[test]
    fn tracker_caps_both_tcp_requests_and_responses_at_32_per_segment() {
        for count in [32, 33] {
            let mut tracker = DnsTracker::new(64);
            let queries = tcp_segment((0..count).map(|id| dns_packet(id, b"example", false)));
            let responses = tcp_segment((0..count).map(|id| dns_packet(id, b"example", true)));

            observe_tcp(&mut tracker, false, &queries, 0, Some(0));
            assert_eq!(tracker.pending_requests().count(), 32);
            let results = observe_tcp(&mut tracker, true, &responses, 1, Some(1));
            assert_eq!(results.len(), 32);
            for (id, result) in (0..32).zip(&results) {
                assert_eq!(result.key.id, id);
                assert_eq!(result.response, 1);
                assert_eq!(result.status, DnsStatus::Unique);
                assert_eq!(result.requests, [0]);
            }
            assert_eq!(tracker.pending_requests().count(), 0);
            assert_eq!(tracker.pending_overflow(), 0);
        }
    }

    #[test]
    fn tracker_matches_only_nonnegative_elapsed_times_through_the_exact_window() {
        let q = dns_packet(1, b"example", false);
        let r = dns_packet(1, b"example", true);
        let tcp_q = tcp_segment([q.clone()]);
        let tcp_r = tcp_segment([r.clone()]);

        for (delta, expected) in [
            (-1, DnsStatus::Unmatched),
            (0, DnsStatus::Unique),
            (10_000_000_000, DnsStatus::Unique),
            (10_000_000_001, DnsStatus::Unmatched),
        ] {
            let mut tracker = DnsTracker::new(4);
            tracker.observe(udp(53000, false, &q), 0, 0, 0, Some(100));
            observe_tcp(&mut tracker, false, &tcp_q, 1, Some(100));
            let response_time = Some(100 + delta);
            let udp = tracker
                .observe(udp(53000, true, &r), 2, 0, 0, response_time)
                .unwrap();
            let tcp = observe_tcp(&mut tracker, true, &tcp_r, 3, response_time);
            assert_eq!(udp.status, expected, "UDP delta={delta}");
            assert_eq!(tcp[0].status, expected, "TCP delta={delta}");
            let rtt_ns = (expected == DnsStatus::Unique).then_some(delta);
            assert_eq!(udp.rtt_ns, rtt_ns);
            assert_eq!(tcp[0].rtt_ns, rtt_ns);
        }
    }

    #[test]
    fn tcp_candidates_match_question_type_and_class_and_preserve_ambiguity() {
        let mut tracker = DnsTracker::new(4);
        let q = dns_packet(1, b"Example", false);
        let mut other_type = q.clone();
        let mut other_class = q.clone();
        let qtype = q.len() - 4;
        let qclass = q.len() - 2;
        other_type[qtype..qclass].copy_from_slice(&28u16.to_be_bytes());
        other_class[qclass..].copy_from_slice(&3u16.to_be_bytes());
        let first = tcp_segment([other_type, q.clone(), other_class]);
        let second = tcp_segment([q]);
        let reply = tcp_segment([dns_packet(1, b"EXAMPLE", true)]);

        observe_tcp(&mut tracker, false, &first, 0, Some(0));
        observe_tcp(&mut tracker, false, &second, 1, Some(1));
        let results = observe_tcp(&mut tracker, true, &reply, 2, Some(2));
        assert_eq!(results[0].status, DnsStatus::Ambiguous);
        assert_eq!(results[0].requests, [0, 1]);
        assert_eq!(results[0].rtt_ns, None);
        let remaining: Vec<_> = tracker
            .pending_requests()
            .map(|(key, frame)| (key.qtype, key.qclass, frame))
            .collect();
        assert_eq!(remaining, [(1, 3, 0), (28, 1, 0)]);
    }

    #[test]
    fn keyed_and_fallback_limits_do_not_leak_across_transports() {
        let q = dns_packet(1, b"example", false);
        let r = dns_packet(1, b"example", true);
        let tcp_q = tcp_segment([q.clone()]);
        let tcp_r = tcp_segment([r.clone()]);
        let other_q = tcp_segment([dns_packet(2, b"other", false)]);
        let other_r = tcp_segment([dns_packet(3, b"other", true)]);

        for (query_time, expected) in [
            (Some(1), DnsStatus::PendingLimit),
            (None, DnsStatus::MissingRequestTime),
        ] {
            for fallback in [false, true] {
                let mut tracker = DnsTracker::new(1);
                tracker.observe(udp(53000, false, &q), 0, 0, 0, Some(0));
                if fallback {
                    observe_tcp(&mut tracker, false, &other_q, 1, query_time);
                }
                observe_tcp(&mut tracker, false, &tcp_q, 2, query_time);

                let other = observe_tcp(&mut tracker, true, &other_r, 3, Some(2));
                assert_eq!(
                    other[0].status,
                    if fallback {
                        expected
                    } else {
                        DnsStatus::Unmatched
                    }
                );
                let tcp = observe_tcp(&mut tracker, true, &tcp_r, 4, Some(2));
                assert_eq!(tcp[0].status, expected);
                let udp = tracker
                    .observe(udp(53000, true, &r), 5, 0, 0, Some(2))
                    .unwrap();
                assert_eq!(udp.status, DnsStatus::Unique);
                assert_eq!(udp.requests, [0]);
            }
        }
    }

    #[test]
    fn expired_pending_requests_are_pruned_and_do_not_exhaust_limit() {
        let mut tracker = DnsTracker::new(2);
        let q1 = dns_packet(1, b"one", false);
        let q2 = dns_packet(2, b"two", false);
        let q3 = dns_packet(3, b"three", false);
        let r3 = dns_packet(3, b"three", true);

        assert!(tracker
            .observe(udp(50001, false, &q1), 0, 0, 0, Some(0))
            .is_none());
        assert!(tracker
            .observe(udp(50002, false, &q2), 1, 0, 0, Some(1_000_000_000))
            .is_none());
        assert_eq!(tracker.pending_requests().count(), 2);

        // Advance past DNS_WINDOW_NS for q1 and q2: both expire and free capacity.
        let later = DNS_WINDOW_NS + 2_000_000_000;
        assert!(tracker
            .observe(udp(50003, false, &q3), 2, 0, 0, Some(later))
            .is_none());
        assert_eq!(tracker.pending_overflow(), 0);
        assert_eq!(tracker.pending_requests().count(), 1);

        let resp = tracker
            .observe(udp(50003, true, &r3), 3, 0, 0, Some(later + 1_000_000))
            .unwrap();
        assert_eq!(resp.status, DnsStatus::Unique);
        assert_eq!(resp.requests, vec![2]);
    }

    #[test]
    fn overflow_and_missing_request_time_do_not_poison_unrelated_keys() {
        let mut tracker = DnsTracker::new(1);
        let q_good = dns_packet(10, b"good", false);
        let r_good = dns_packet(10, b"good", true);
        let q_overflow = dns_packet(20, b"over", false);
        let r_overflow = dns_packet(20, b"over", true);
        let q_untimed = dns_packet(30, b"notime", false);
        let r_untimed = dns_packet(30, b"notime", true);

        // Fill pending table with q_good.
        tracker.observe(udp(51000, false, &q_good), 0, 0, 0, Some(1_000));
        // Second request overflows pending limit and is scoped to q_overflow.
        tracker.observe(udp(51001, false, &q_overflow), 1, 0, 0, Some(2_000));
        assert_eq!(tracker.pending_overflow(), 1);
        // Untimed request is scoped to q_untimed.
        tracker.observe(udp(51002, false, &q_untimed), 2, 0, 0, None);

        // Unrelated q_good still matches uniquely!
        let good = tracker
            .observe(udp(51000, true, &r_good), 3, 0, 0, Some(3_000))
            .unwrap();
        assert_eq!(good.status, DnsStatus::Unique);
        assert_eq!(good.requests, vec![0]);

        // Affected overflow key stays conservative PendingLimit.
        let over = tracker
            .observe(udp(51001, true, &r_overflow), 4, 0, 0, Some(4_000))
            .unwrap();
        assert_eq!(over.status, DnsStatus::PendingLimit);

        // Affected missing-time key stays conservative MissingRequestTime.
        let untimed = tracker
            .observe(udp(51002, true, &r_untimed), 5, 0, 0, Some(5_000))
            .unwrap();
        assert_eq!(untimed.status, DnsStatus::MissingRequestTime);
    }

    #[test]
    fn pruning_does_not_mix_section_clock_domains() {
        let mut tracker = DnsTracker::new(4);
        let q_s0 = dns_packet(1, b"sec0", false);
        let r_s0 = dns_packet(1, b"sec0", true);
        let q_s1 = dns_packet(2, b"sec1", false);

        // Section 0 at t = 1s
        tracker.observe(udp(52000, false, &q_s0), 0, 0, 0, Some(1_000_000_000));
        // Section 1 at t = 100s (different clock domain!) must NOT expire section 0's pending request.
        tracker.observe(udp(52001, false, &q_s1), 1, 1, 0, Some(100_000_000_000));

        let resp = tracker
            .observe(udp(52000, true, &r_s0), 2, 0, 0, Some(2_000_000_000))
            .unwrap();
        assert_eq!(resp.status, DnsStatus::Unique);
        assert_eq!(resp.requests, vec![0]);
        assert_eq!(resp.rcode, 0);
        assert_eq!(resp.rtt_ns, Some(1_000_000_000));
        assert_eq!(resp.answers, vec!["192.0.2.1".to_string()]);
    }

    #[test]
    fn decode_dns_message_parses_compressed_answers_and_rr_types() {
        // Query for api.github.com A, with CNAME -> A -> AAAA -> TXT -> MX -> SRV -> NS -> OPT
        let mut msg = vec![
            0x12, 0x34, // ID
            0x81, 0x80, // Response, RD, RA, NOERROR
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x05, // ANCOUNT = 5 (CNAME, A, AAAA, TXT, MX)
            0x00, 0x01, // NSCOUNT = 1 (NS)
            0x00, 0x02, // ARCOUNT = 2 (SRV, OPT)
        ];
        // Question at offset 12: api.github.com (QTYPE=A, QCLASS=IN)
        msg.extend_from_slice(&[
            3, b'a', b'p', b'i', 6, b'g', b'i', b't', b'h', b'u', b'b', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, // A
            0x00, 0x01, // IN
        ]);
        // Answer 1: CNAME api.github.com -> edge.github.com (using pointer to github.com at offset 16)
        let cname_rdata_start_in_rr = [4, b'e', b'd', b'g', b'e', 0xc0, 16];
        msg.extend_from_slice(&[
            0xc0,
            0x0c, // ptr -> api.github.com
            0x00,
            0x05, // CNAME
            0x00,
            0x01, // IN
            0x00,
            0x00,
            0x00,
            0x3c, // TTL = 60
            0x00,
            cname_rdata_start_in_rr.len() as u8,
        ]);
        msg.extend_from_slice(&cname_rdata_start_in_rr);
        // Answer 2: A 140.82.114.6
        msg.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 140, 82, 114, 6,
        ]);
        // Answer 3: AAAA 2001:db8::1
        msg.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x10, 0x20, 0x01,
            0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]);
        // Answer 4: TXT "v=spf1"
        msg.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1e, 0x00, 0x07, 6, b'v', b'=',
            b's', b'p', b'f', b'1',
        ]);
        // Answer 5: MX 10 mail.github.com
        msg.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x09, 0x00, 0x0a, 4,
            b'm', b'a', b'i', b'l', 0xc0, 16,
        ]);
        // Authority 1: NS ns1.github.com
        msg.extend_from_slice(&[
            0xc0, 16, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x06, 3, b'n', b's',
            b'1', 0xc0, 16,
        ]);
        // Additional 1: SRV 10 5 443 api.github.com
        msg.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x08, 0x00, 0x0a,
            0x00, 0x05, 0x01, 0xbb, 0xc0, 0x0c,
        ]);
        // Additional 2: OPT (EDNS0)
        msg.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
        ]);

        let base = 42usize;
        let decoded = decode_dns_message(&msg, base).expect("valid dns message");
        assert_eq!(decoded.id, 0x1234);
        assert!(decoded.is_response);
        assert!(decoded.rd && decoded.ra && !decoded.aa && !decoded.tc);
        assert_eq!(decoded.rcode, 0);
        assert_eq!(decoded.rcode_name(), "NOERROR");
        assert_eq!(decoded.offset, base);
        assert_eq!(decoded.len, msg.len());
        assert_eq!(decoded.questions.len(), 1);
        assert_eq!(decoded.questions[0].name, "api.github.com");
        assert_eq!(decoded.questions[0].offset, base + 12);
        assert_eq!(decoded.questions[0].qtype, 1);
        assert_eq!(decoded.questions[0].qclass, 1);

        assert_eq!(decoded.records.len(), 8);
        assert_eq!(decoded.records[0].section, DnsRecordSection::Answer);
        assert_eq!(decoded.records[0].rdata, "edge.github.com");
        assert_eq!(decoded.records[1].rdata, "140.82.114.6");
        assert_eq!(decoded.records[1].ttl, 60);
        assert_eq!(decoded.records[2].rdata, "2001:db8::1");
        assert_eq!(decoded.records[3].rdata, "\"v=spf1\"");
        assert_eq!(decoded.records[4].rdata, "10 mail.github.com");
        assert_eq!(decoded.records[5].section, DnsRecordSection::Authority);
        assert_eq!(decoded.records[5].rdata, "ns1.github.com");
        assert_eq!(decoded.records[6].section, DnsRecordSection::Additional);
        assert_eq!(decoded.records[6].rdata, "10 5 443 api.github.com");
        assert_eq!(decoded.records[7].rtype, 41);
        assert!(decoded.records[7].rdata.contains("EDNS0"));
        assert!(decoded
            .summary()
            .contains("DNS Response NOERROR api.github.com → edge.github.com"));
    }

    #[test]
    fn decode_dns_message_handles_nxdomain_and_rejects_compression_loops() {
        // NXDOMAIN response
        let nx = vec![
            0xab, 0xcd, 0x81, 0x83, // Response, RD, RA, NXDOMAIN (3)
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 3, b'b', b'a', b'd', 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let decoded = decode_dns_message(&nx, 100).unwrap();
        assert_eq!(decoded.rcode, 3);
        assert_eq!(decoded.rcode_name(), "NXDOMAIN");
        assert!(decoded.is_error());
        assert_eq!(decoded.summary(), "DNS Response NXDOMAIN bad.example");

        // Self-referential compression pointer loop at offset 12 -> 12
        let self_loop = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(decode_dns_message(&self_loop, 0).is_none());

        // Two-node mutual compression pointer cycle: 12 -> 14, 14 -> 12
        let cycle = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0e,
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
        ];
        assert!(decode_dns_message(&cycle, 0).is_none());

        // Empty, too short, all-zero, and truncated packets must never panic.
        assert!(decode_dns_message(&[], 0).is_none());
        assert!(decode_dns_message(&[0u8; 11], 0).is_none());
        assert!(decode_dns_message(&[0u8; 12], 0).is_none());
        assert!(decode_dns_message(&nx[..nx.len() - 2], 0).is_none());
    }

    #[test]
    fn dns_lookup_helpers_cover_standard_names() {
        assert_eq!(qtype_name(1), "A");
        assert_eq!(qtype_name(28), "AAAA");
        assert_eq!(qtype_name(65), "HTTPS");
        assert_eq!(format_qtype(999), "TYPE999");
        assert_eq!(qclass_name(1), "IN");
        assert_eq!(rcode_name(0), "NOERROR");
        assert_eq!(rcode_name(2), "SERVFAIL");
        assert_eq!(rcode_name(3), "NXDOMAIN");
        assert_eq!(rcode_name(5), "REFUSED");
    }

    #[test]
    fn dns_rdata_bounds_reject_overflow_into_next_record_and_short_soa_trailer() {
        // Response with 2 Answer records:
        // Answer 1: CNAME with rdlen=4 ("edge" without root or pointer inside RDLENGTH),
        // immediately followed by Answer 2 starting with 0xc0 0x0c.
        // The CNAME decoder MUST NOT read Answer 2's bytes past rdata_end!
        let mut cname_overflow = vec![
            0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        ];
        // Question at offset 12: a.com
        cname_overflow.extend_from_slice(&[1, b'a', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        // Answer 1: CNAME with rdlen=5 containing [4, 'e', 'd', 'g', 'e'] (unterminated inside RDLENGTH!)
        cname_overflow.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x05, 4, b'e', b'd', b'g', b'e',
        ]);
        // Answer 2: A record starting with 0x00 (root) or 0xc0 0x0c that would have terminated CNAME if unbounded!
        cname_overflow.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 1, 2, 3, 4,
        ]);

        let decoded = decode_dns_message(&cname_overflow, 0).expect("valid framing");
        assert_eq!(decoded.records.len(), 2);
        // Must fall back to raw hex preview rather than reading Answer 2's pointer as "edge.a.com"!
        assert!(!decoded.records[0].rdata.contains("edge"));
        assert!(decoded.records[0].rdata.starts_with("5B ("));
        assert_eq!(decoded.records[1].rdata, "1.2.3.4");

        // SOA record with truncated 4-byte trailer (needs full 20-byte fixed trailer) followed by another RR.
        let mut short_soa = vec![
            0x00, 0x02, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        ];
        short_soa.extend_from_slice(&[1, b'a', 3, b'c', b'o', b'm', 0, 0, 6, 0, 1]);
        // Answer 1: SOA with mname=ptr(12), rname=ptr(12), only 4 bytes serial (missing 16 bytes of trailer!)
        short_soa.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x06, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x08, // rdlen = 8 (2+2+4)
            0xc0, 0x0c, 0xc0, 0x0c, 0x00, 0x00, 0x00, 0x2a,
        ]);
        // Answer 2: A record with 16+ bytes that could fool an unbounded trailer check.
        short_soa.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 5, 6, 7, 8,
        ]);
        let decoded_short_soa = decode_dns_message(&short_soa, 0).expect("valid framing");
        assert!(
            !decoded_short_soa.records[0].rdata.contains("serial="),
            "SOA with < 20-byte fixed trailer must not decode as valid SOA"
        );

        // Valid SOA with backward compression pointers and full 20-byte fixed trailer succeeds!
        let mut valid_soa = vec![
            0x00, 0x03, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        valid_soa.extend_from_slice(&[1, b'a', 3, b'c', b'o', b'm', 0, 0, 6, 0, 1]);
        // mname: ns1.<ptr 14=com> (6B), rname: admin.<ptr 14=com> (8B), 20B trailer -> rdlen=34
        let mut soa_rdata = vec![
            3, b'n', b's', b'1', 0xc0, 14, 5, b'a', b'd', b'm', b'i', b'n', 0xc0, 14,
        ];
        soa_rdata.extend_from_slice(&42u32.to_be_bytes()); // serial=42
        soa_rdata.extend_from_slice(&[0u8; 16]); // refresh, retry, expire, minimum
        valid_soa.extend_from_slice(&[
            0xc0,
            0x0c,
            0x00,
            0x06,
            0x00,
            0x01,
            0,
            0,
            0,
            60,
            0x00,
            soa_rdata.len() as u8,
        ]);
        valid_soa.extend_from_slice(&soa_rdata);
        let decoded_valid_soa = decode_dns_message(&valid_soa, 0).expect("valid soa");
        assert_eq!(
            decoded_valid_soa.records[0].rdata,
            "ns1.com admin.com serial=42"
        );
    }

    #[test]
    fn dns_rejects_forward_self_header_pointers_and_256_byte_wire_names() {
        // 1. Header pointer (target = 4 < 12) in Answer owner name -> rejected by both decoders.
        let mut hdr_ptr = vec![
            0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        hdr_ptr.extend_from_slice(&[1, b'a', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        hdr_ptr.extend_from_slice(&[
            0xc0, 0x04, // pointer into header!
            0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 1, 2, 3, 4,
        ]);
        assert!(decode_dns_message(&hdr_ptr, 0).is_none());
        assert!(inspect_dns(&hdr_ptr).is_none());

        // 2. Forward pointer (Answer 1 owner at offset 23 points forward to Answer 2 owner at offset 39)
        //    -> rejected by both decode_dns_message and inspect_dns!
        let mut fwd_ptr = vec![
            0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        ];
        fwd_ptr.extend_from_slice(&[1, b'a', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        let ans2_offset = (fwd_ptr.len() + 16) as u8; // 23 + 16 = 39
        fwd_ptr.extend_from_slice(&[
            0xc0,
            ans2_offset, // forward pointer!
            0x00,
            0x01,
            0x00,
            0x01,
            0,
            0,
            0,
            60,
            0x00,
            0x04,
            1,
            2,
            3,
            4,
        ]);
        fwd_ptr.extend_from_slice(&[
            1, b'b', 0, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 5, 6, 7, 8,
        ]);
        assert!(decode_dns_message(&fwd_ptr, 0).is_none());
        assert!(inspect_dns(&fwd_ptr).is_none());

        // 3. Self pointer in Answer owner name -> rejected by both decoders.
        let mut self_ptr = vec![
            0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        self_ptr.extend_from_slice(&[1, b'a', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        let ans_off = self_ptr.len() as u8;
        self_ptr.extend_from_slice(&[
            0xc0, ans_off, // self pointer!
            0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 1, 2, 3, 4,
        ]);
        assert!(decode_dns_message(&self_ptr, 0).is_none());
        assert!(inspect_dns(&self_ptr).is_none());

        // 4. RFC 1035 255-byte expanded-name limit including terminating root octet:
        //    - 63 + 63 + 63 + 61 = 254 label wire bytes + 1 root octet = 255 bytes -> VALID!
        //    - 63 + 63 + 63 + 62 = 255 label wire bytes + 1 root octet = 256 bytes -> REJECTED!
        let build_q = |last_label_len: usize| -> Vec<u8> {
            let mut pkt = vec![
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            for _ in 0..3 {
                pkt.push(63);
                pkt.extend(std::iter::repeat_n(b'a', 63));
            }
            pkt.push(last_label_len as u8);
            pkt.extend(std::iter::repeat_n(b'b', last_label_len));
            pkt.push(0); // terminating root octet
            pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
            pkt
        };
        let max_valid_255 = build_q(61);
        assert!(decode_dns_message(&max_valid_255, 0).is_some());
        assert!(inspect_dns(&max_valid_255).is_some());

        let too_long_256 = build_q(62);
        assert!(decode_dns_message(&too_long_256, 0).is_none());
        assert!(inspect_dns(&too_long_256).is_none());

        // Also check 256-byte expanded RR owner name via compression pointer in rr_name_end / decode_dns_name:
        // Question has 192 bytes (3 * 64B labels) + root; RR owner adds 63-byte label (64B) + pointer to offset 12
        // -> expanded wire length = 64 + 192 + 1 (root) = 257 > 255 -> REJECTED by both!
        let mut expanded_257 = vec![
            0x12, 0x35, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        for _ in 0..3 {
            expanded_257.push(63);
            expanded_257.extend(std::iter::repeat_n(b'a', 63));
        }
        expanded_257.push(0);
        expanded_257.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        // Answer owner: 62-byte label (63B) + ptr->12 (192B + 1B root) = 256B -> REJECTED!
        expanded_257.push(62);
        expanded_257.extend(std::iter::repeat_n(b'c', 62));
        expanded_257.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 1, 2, 3, 4,
        ]);
        assert!(decode_dns_message(&expanded_257, 0).is_none());
        assert!(inspect_dns(&expanded_257).is_none());
    }

    #[test]
    fn dns_tracker_isolates_exchanges_by_vlan_stack() {
        let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 53000);
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)), 53);
        let query = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
        let mut reply = b"\xab\xcd\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01".to_vec();
        reply.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 93, 184, 216, 34,
        ]);

        let vlan10 = VlanStack::try_from(vec![10]).unwrap();
        let vlan20 = VlanStack::try_from(vec![20]).unwrap();

        let mut tracker = DnsTracker::new(64);
        let req = ObservedTransport {
            source: client,
            destination: server,
            data: TransportData::Udp { payload: query },
            vlan: vlan10,
        };
        assert!(tracker.observe(req, 0, 0, 0, Some(1_000)).is_none());

        // Response on a different VLAN must not match the VLAN 10 request.
        let wrong_vlan_resp = ObservedTransport {
            source: server,
            destination: client,
            data: TransportData::Udp { payload: &reply },
            vlan: vlan20,
        };
        let unmatched = tracker.observe(wrong_vlan_resp, 1, 0, 0, Some(2_000)).unwrap();
        assert_eq!(unmatched.status, DnsStatus::Unmatched);
        assert_eq!(unmatched.key.vlan, vlan20);

        // Response on the matching VLAN 10 pairs uniquely.
        let right_vlan_resp = ObservedTransport {
            source: server,
            destination: client,
            data: TransportData::Udp { payload: &reply },
            vlan: vlan10,
        };
        let matched = tracker.observe(right_vlan_resp, 2, 0, 0, Some(3_000)).unwrap();
        assert_eq!(matched.status, DnsStatus::Unique);
        assert_eq!(matched.key.vlan, vlan10);
        assert_eq!(matched.requests, vec![0]);
        assert_eq!(matched.rtt_ns, Some(2_000));
    }

    #[test]
    fn svcb_and_https_reject_compressed_target_name_per_rfc9460() {
        for rtype in [64u16, 65u16] {
            // Compressed TargetName (pointer 0xc0 0x0c) violates RFC 9460 §2.2.
            let mut compressed = vec![
                0x00, 0x10, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            ];
            compressed.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
            compressed.extend_from_slice(&rtype.to_be_bytes());
            compressed.extend_from_slice(&1u16.to_be_bytes());
            // Answer RR: owner=ptr 12, rdata = prio(1) + ptr(0xc0 0x0c) -> 4B
            compressed.extend_from_slice(&[0xc0, 0x0c]);
            compressed.extend_from_slice(&rtype.to_be_bytes());
            compressed.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, 4, 0, 1, 0xc0, 0x0c]);
            let decoded = decode_dns_message(&compressed, 0).expect("valid framing");
            assert_eq!(decoded.records[0].rdata, "prio=1 (4B)");

            // Uncompressed TargetName (e.g. "cdn.example.com" + trailing SvcParam) decodes cleanly.
            let mut uncompressed = vec![
                0x00, 0x11, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            ];
            uncompressed.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
            uncompressed.extend_from_slice(&rtype.to_be_bytes());
            uncompressed.extend_from_slice(&1u16.to_be_bytes());
            let rdata = [
                0, 1, // prio=1
                3, b'c', b'd', b'n', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
            ];
            uncompressed.extend_from_slice(&[0xc0, 0x0c]);
            uncompressed.extend_from_slice(&rtype.to_be_bytes());
            uncompressed.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, rdata.len() as u8]);
            uncompressed.extend_from_slice(&rdata);
            let decoded_ok = decode_dns_message(&uncompressed, 0).expect("valid uncompressed");
            assert_eq!(decoded_ok.records[0].rdata, "prio=1 target=cdn.example.com");
        }
    }
}
