//! A bounded preview of committed frames. Gaps in this preview never change
//! the frame numbers or the authoritative history in the recording.
use protocol_analyzer_core::{
    decode_summary_only, describe_icmp,
    l7::{inspect_l7_summary, L7Protocol, L7QuickSummary},
    locate_transport_payload, IcmpSeverity, Observation, ProtocolKind, TransportPayloadRef,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

pub const LIVE_TAIL_CAPACITY: usize = 8192;
pub const IPC_TAIL_BATCH_LIMIT: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveTailRow {
    pub packet_id: u64,
    pub time_ns: u64,
    pub linktype: u32,
    pub captured_len: u32,
    pub original_len: u32,
    pub protocol: String,
    pub summary: String,
    pub source_mac: Option<String>,
    pub destination_mac: Option<String>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub local_section: u32,
    pub l7_badge: Option<String>,
    /// Pre-cleaned summary tag free of duplicate endpoints, ports, and protocol names.
    #[serde(default)]
    pub smart_tag: Option<String>,
    /// 0 = normal, 1 = warning, 2 = error.
    pub severity: u8,
}

pub(crate) fn format_l7_smart_tag(s: &L7QuickSummary) -> String {
    let raw = s.summary.trim();
    let trimmed = match s.protocol {
        L7Protocol::Dns => raw
            .strip_prefix("DNS Query ")
            .or_else(|| raw.strip_prefix("DNS Response "))
            .or_else(|| raw.strip_prefix("DNS "))
            .unwrap_or(raw),
        L7Protocol::Mdns => raw
            .strip_prefix("mDNS Query ")
            .or_else(|| raw.strip_prefix("mDNS Response "))
            .or_else(|| raw.strip_prefix("mDNS "))
            .unwrap_or(raw),
        L7Protocol::Tls => raw.strip_prefix("TLS ").unwrap_or(raw),
        L7Protocol::Http => raw.strip_prefix("HTTP ").unwrap_or(raw),
        L7Protocol::Quic => raw.strip_prefix("QUIC ").unwrap_or(raw),
        L7Protocol::Dhcp => raw.strip_prefix("DHCP ").unwrap_or(raw),
        L7Protocol::Dhcpv6 => raw.strip_prefix("DHCPv6 ").unwrap_or(raw),
        L7Protocol::Ntp => raw
            .strip_prefix("NTPv4 ")
            .or_else(|| raw.strip_prefix("NTPv3 "))
            .or_else(|| raw.strip_prefix("NTP "))
            .unwrap_or(raw),
    };
    trimmed.to_owned()
}

pub(crate) fn format_tcp_flags(flags: u8) -> String {
    [
        (0x02, "SYN"),
        (0x01, "FIN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x10, "ACK"),
        (0x20, "URG"),
        (0x40, "ECE"),
        (0x80, "CWR"),
    ]
    .into_iter()
    .filter_map(|(bit, label)| (flags & bit != 0).then_some(label))
    .collect::<Vec<_>>()
    .join(", ")
}

/// Strip a leading `"src → dst · "` endpoint prefix, or return empty when the
/// entire summary is only `"src → dst"` with no extra semantics.
pub(crate) fn strip_endpoints_prefix(info: &str) -> &str {
    let trimmed = info.trim();
    if let Some((lhs, rhs)) = trimmed.split_once(" · ") {
        if lhs.contains(" → ") {
            return rhs.trim();
        }
    }
    if trimmed.contains(" → ") && !trimmed.contains('·') && !trimmed.contains('[') {
        let mut parts = trimmed.split(" → ");
        if let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) {
            if !a.contains(' ') && !b.contains(' ') {
                return "";
            }
        }
    }
    trimmed
}

/// Produce a clean non-empty semantic hint for rawless historical UDP rows
/// whose decoder summary only carried `"src → dst · UDP sp → dp"`.
pub(crate) fn udp_port_hint_from_info(info: &str, original_len: u32) -> String {
    udp_port_hint_from_info_localized(crate::theme::thread_language(), info, original_len)
}

pub(crate) fn udp_port_hint_from_info_localized(
    lang: crate::i18n::Language,
    info: &str,
    original_len: u32,
) -> String {
    let s = strip_endpoints_prefix(info);
    if let Some(rest) = s.strip_prefix("UDP ").map(str::trim_start) {
        if let Some((sp_str, after)) = rest.split_once(" → ") {
            let dp_str: String = after.chars().take_while(char::is_ascii_digit).collect();
            let sp = sp_str.parse::<u16>().ok();
            let dp = dp_str.parse::<u16>().ok();
            let has_port = |p: u16| sp == Some(p) || dp == Some(p);
            let kind = if has_port(53) {
                Some(crate::i18n::t(lang, "DNS datagram", "DNS 数据报"))
            } else if has_port(5353) {
                Some(crate::i18n::t(lang, "mDNS datagram", "mDNS 数据报"))
            } else if has_port(443) || has_port(8443) {
                Some(crate::i18n::t(
                    lang,
                    "QUIC / HTTP3 datagram",
                    "QUIC / HTTP3 数据报",
                ))
            } else if has_port(123) {
                Some(crate::i18n::t(lang, "NTP datagram", "NTP 数据报"))
            } else if has_port(67) || has_port(68) || has_port(546) || has_port(547) {
                Some(crate::i18n::t(lang, "DHCP datagram", "DHCP 数据报"))
            } else if has_port(1900) {
                Some(crate::i18n::t(lang, "SSDP discovery", "SSDP 发现"))
            } else if has_port(51820) || has_port(41641) {
                Some(crate::i18n::t(lang, "WireGuard tunnel", "WireGuard 隧道"))
            } else {
                None
            };
            if let Some(label) = kind {
                return format!("{label} · {original_len} B");
            }
        }
    }
    format!(
        "{} · {original_len} B",
        crate::i18n::t(lang, "UDP datagram", "UDP 数据报")
    )
}

/// Strip leading `"src → dst · "` and `"TCP/UDP sp → dp"` port boilerplate from
/// raw decoder summary strings when transport bytes are unavailable.
pub(crate) fn strip_transport_ports_prefix(info: &str) -> &str {
    let s = strip_endpoints_prefix(info);
    let rest = s
        .strip_prefix("TCP ")
        .or_else(|| s.strip_prefix("UDP "))
        .map(str::trim_start);
    let Some(rest) = rest else {
        return s;
    };
    let Some((sp, after_arrow)) = rest.split_once(" → ") else {
        return s;
    };
    if sp.is_empty() || !sp.chars().all(|c| c.is_ascii_digit()) {
        return s;
    }
    let dp_len = after_arrow
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    if dp_len == 0 {
        return s;
    }
    let tail = after_arrow[dp_len..].trim_start();
    tail.strip_prefix("·").map_or(tail, str::trim_start)
}

/// Convert raw ARP decoder summaries into concise localized semantics without
/// duplicating the IP endpoints already rendered in the endpoints column.
pub(crate) fn clean_arp_summary(info: &str) -> String {
    clean_arp_summary_localized(crate::theme::thread_language(), info)
}

pub(crate) fn clean_arp_summary_localized(lang: crate::i18n::Language, info: &str) -> String {
    let trimmed = info.trim();
    if trimmed.contains("[ARP Probe]") {
        return crate::i18n::t(lang, "ARP Probe", "ARP 地址探测").to_owned();
    }
    if trimmed.contains("[Gratuitous ARP]") {
        return crate::i18n::t(lang, "Gratuitous ARP", "免费 ARP 宣告").to_owned();
    }
    if trimmed.starts_with("ARP request") {
        return crate::i18n::t(lang, "ARP Request", "地址解析请求").to_owned();
    }
    if trimmed.starts_with("ARP reply") {
        if let Some((_, rhs)) = trimmed.split_once(" · ") {
            if let Some((sender, _)) = rhs.split_once(" → ") {
                if let Some(mac) = sender
                    .split_once('(')
                    .and_then(|(_, rest)| rest.strip_suffix(')'))
                    .map(str::trim)
                    .filter(|mac| mac.contains(':'))
                {
                    return format!(
                        "{} · {mac}",
                        crate::i18n::t(lang, "ARP Reply", "地址解析应答")
                    );
                }
            }
        }
        return crate::i18n::t(lang, "ARP Reply", "地址解析应答").to_owned();
    }
    if trimmed.starts_with("ARP operation") {
        return crate::i18n::t(lang, "ARP Operation", "ARP 操作").to_owned();
    }
    strip_endpoints_prefix(trimmed).to_owned()
}

pub(crate) fn build_transport_smart_tag(
    tp: &TransportPayloadRef<'_>,
    l7: Option<&L7QuickSummary>,
) -> String {
    build_transport_smart_tag_localized(crate::theme::thread_language(), tp, l7)
}

pub(crate) fn build_transport_smart_tag_localized(
    lang: crate::i18n::Language,
    tp: &TransportPayloadRef<'_>,
    l7: Option<&L7QuickSummary>,
) -> String {
    let mut parts = Vec::new();
    if tp.is_tcp {
        let flags = tp.tcp_flags.unwrap_or(0);
        let is_rst = (flags & 0x04) != 0;
        let is_fin = (flags & 0x01) != 0;
        let is_control = (flags & 0x07) != 0;
        let is_zero_win = tp.tcp_window == Some(0) && !is_rst && !is_fin;
        let names = format_tcp_flags(flags);
        if is_control {
            if !names.is_empty() {
                parts.push(format!("[{names}]"));
            }
        } else if !tp.payload.is_empty() {
            if !names.is_empty() {
                parts.push(names);
            }
        } else if !is_zero_win && !names.is_empty() {
            parts.push(format!("[{names}]"));
        }
        if is_zero_win {
            parts.push(crate::i18n::t(lang, "[Zero Window]", "[零窗口]").to_owned());
        }
        if let Some(s) = l7 {
            parts.push(format_l7_smart_tag(s));
        } else if !tp.payload.is_empty() {
            parts.push(format!(
                "{} {} B",
                crate::i18n::t(lang, "Payload", "载荷"),
                tp.payload.len()
            ));
        } else if parts.is_empty() {
            parts.push(crate::i18n::t(lang, "TCP control frame", "TCP 控制帧").to_owned());
        }
    } else if let Some(s) = l7 {
        parts.push(format_l7_smart_tag(s));
    } else if !tp.payload.is_empty() {
        parts.push(format!(
            "{} {} B",
            crate::i18n::t(lang, "Payload", "载荷"),
            tp.payload.len()
        ));
    } else {
        parts.push(crate::i18n::t(lang, "Empty datagram", "空数据报").to_owned());
    }
    parts.join(" · ")
}

pub(crate) fn icmp_summary_severity(protocol: &str, info: &str) -> IcmpSeverity {
    let is_v6 = match protocol {
        "ICMP" => false,
        "ICMPv6" => true,
        _ => return IcmpSeverity::Normal,
    };
    // Use the decoder's numeric suffix, which is also available in paged rows.
    let numbers = info.trim_end().strip_suffix('）').and_then(|s| {
        s.rsplit_once("（Type ")
            .and_then(|(_, s)| s.split_once(" / Code "))
    });
    if let Some((kind, code)) = numbers {
        if let (Ok(kind), Ok(code)) = (kind.parse(), code.parse()) {
            return describe_icmp(is_v6, kind, code).severity;
        }
    }
    IcmpSeverity::Normal
}

pub(crate) fn live_tail_hint<'a>(
    row: &'a LiveTailRow,
    jump_flash: f32,
) -> crate::packet_list::RowSummaryHint<'a> {
    use protocol_analyzer_core::l7::L7Protocol::*;
    let badge = row.l7_badge.as_deref().and_then(|label| {
        [Dns, Mdns, Tls, Http, Quic, Dhcp, Dhcpv6, Ntp]
            .into_iter()
            .find(|proto| proto.label() == label)
    });
    crate::packet_list::RowSummaryHint {
        smart_tag: row.smart_tag.as_deref(),
        l7_badge: badge.map(|proto| (proto.label(), crate::theme::l7_protocol_color(proto))),
        severity: match row.severity {
            1 => crate::packet_list::RowSeverity::Warn,
            2 => crate::packet_list::RowSeverity::Error,
            _ => crate::packet_list::RowSeverity::Normal,
        },
        jump_flash,
    }
}

/// Decode on the capture worker. Use the same absolute clock and checked
/// conversion as the paged row, even when capture timestamps go backwards.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn extract_live_tail_row(packet_id: u64, obs: &Observation) -> Option<LiveTailRow> {
    if packet_id == 0 {
        return None;
    }
    let time_ns = u64::try_from(obs.validated_timestamp_ns().ok()??).ok()?;
    let captured_len = u32::try_from(obs.data.len()).ok()?;
    let summary = decode_summary_only(obs.linktype, &obs.data);
    let mut severity = if summary.protocol_kind == ProtocolKind::Malformed
        || summary.tcp_flags.is_some_and(|flags| flags & 0x04 != 0)
    {
        2
    } else {
        u8::from(captured_len < obs.original_len)
    };
    let mut l7_badge = None;
    let smart_tag = match summary.protocol_kind {
        ProtocolKind::Tcp | ProtocolKind::Udp => {
            if let Some(tp) = locate_transport_payload(obs.linktype, &obs.data) {
                // FIN and RST commonly advertise zero during connection teardown.
                if tp.tcp_window == Some(0) && tp.tcp_flags.unwrap_or(0) & 0x05 == 0 {
                    severity = severity.max(1);
                }
                let l7 = if !tp.payload.is_empty() {
                    inspect_l7_summary(tp.is_tcp, tp.src_port, tp.dst_port, tp.payload)
                } else {
                    None
                };
                if let Some(ref info) = l7 {
                    l7_badge = Some(info.protocol.label().to_owned());
                    if info.is_error {
                        severity = 2;
                    }
                }
                Some(build_transport_smart_tag(&tp, l7.as_ref()))
            } else {
                Some(strip_transport_ports_prefix(&summary.summary).to_owned())
            }
        }
        ProtocolKind::Icmpv4 | ProtocolKind::Icmpv6 => {
            match icmp_summary_severity(&summary.protocol, &summary.summary) {
                IcmpSeverity::Error => severity = 2,
                IcmpSeverity::Warn => severity = severity.max(1),
                IcmpSeverity::Normal => {}
            }
            Some(strip_endpoints_prefix(&summary.summary).to_owned())
        }
        ProtocolKind::Arp => Some(clean_arp_summary(&summary.summary)),
        _ => {
            let cleaned = strip_endpoints_prefix(&summary.summary);
            (!cleaned.is_empty()).then(|| cleaned.to_owned())
        }
    };
    Some(LiveTailRow {
        packet_id,
        time_ns,
        linktype: obs.linktype,
        captured_len,
        original_len: obs.original_len,
        protocol: summary.protocol,
        summary: summary.summary,
        source_mac: summary.source_mac,
        destination_mac: summary.destination_mac,
        source_ip: summary.source_ip,
        destination_ip: summary.destination_ip,
        source_port: summary.source_port,
        destination_port: summary.destination_port,
        local_section: obs.section,
        l7_badge,
        smart_tag,
        severity,
    })
}

#[derive(Default, Debug)]
pub struct LiveTailBuffer {
    rows: VecDeque<LiveTailRow>,
}

impl LiveTailBuffer {
    pub fn push_batch(&mut self, rows: &[LiveTailRow]) {
        for row in rows {
            if row.packet_id == 0 {
                continue;
            }
            // The common case is a strictly increasing stream. Only look up
            // individual IDs when an overlapping or reordered batch arrives.
            let mut pos = self.len();
            if self
                .latest_packet_id()
                .is_some_and(|id| row.packet_id <= id)
            {
                match self
                    .rows
                    .binary_search_by_key(&row.packet_id, |r| r.packet_id)
                {
                    Ok(_) => continue,
                    Err(index) => pos = index,
                }
            }
            if self.len() == LIVE_TAIL_CAPACITY {
                if pos == 0 {
                    continue;
                }
                self.rows.pop_front();
                pos -= 1;
            }
            self.rows.insert(pos, row.clone());
        }
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn latest_packet_id(&self) -> Option<u64> {
        self.rows.back().map(|row| row.packet_id)
    }
}

// The consumer of these read-side methods is installed with the live timeline.
#[cfg_attr(not(test), allow(dead_code))]
impl LiveTailBuffer {
    pub fn clear(&mut self) {
        self.rows.clear();
    }

    pub fn newest_first_iter(
        &self,
    ) -> impl ExactSizeIterator<Item = &LiveTailRow> + DoubleEndedIterator {
        self.rows.iter().rev()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn oldest_packet_id(&self) -> Option<u64> {
        self.rows.front().map(|row| row.packet_id)
    }

    /// Add (packet count, wire bytes) to existing half-open bins. Scan by
    /// arrival, since timestamps can be out of order even within a section.
    pub fn accumulate_tail_buckets(
        &self,
        section: u32,
        start_ns: i128,
        width_ns: i128,
        bucket_count: usize,
        bins: &mut [(u64, u64)],
    ) {
        let count = bucket_count.min(bins.len());
        if count == 0 || width_ns <= 0 {
            return;
        }
        for row in &self.rows {
            if row.local_section != section {
                continue;
            }
            let Some(delta) = i128::from(row.time_ns).checked_sub(start_ns) else {
                continue;
            };
            if delta < 0 {
                continue;
            }
            let index = delta / width_ns;
            if index < count as i128 {
                let (packets, bytes) = &mut bins[index as usize];
                *packets = packets.saturating_add(1);
                *bytes = bytes.saturating_add(u64::from(row.original_len));
            }
        }
    }
}

/// Avoid cloning rows that will immediately be evicted on the ordered path.
/// Replayed or overlapping batches use the same ID rules as the workbench.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) fn merge_tail_rows(
    previous: &[LiveTailRow],
    incoming: &[LiveTailRow],
    limit: usize,
) -> Vec<LiveTailRow> {
    if std::iter::once(0)
        .chain(previous.iter().chain(incoming).map(|r| r.packet_id))
        .is_sorted_by(|a, b| a < b)
    {
        let incoming = &incoming[incoming.len().saturating_sub(limit)..];
        let keep = limit - incoming.len();
        let previous = &previous[previous.len().saturating_sub(keep)..];
        return previous.iter().chain(incoming).cloned().collect();
    }
    let mut merged = LiveTailBuffer::default();
    merged.push_batch(previous);
    merged.push_batch(incoming);
    merged.rows.drain(..merged.len().saturating_sub(limit));
    merged.rows.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp(payload: &[u8]) -> Observation {
        let mut data = vec![0; 54];
        data[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        data[14] = 0x45;
        data[16..18].copy_from_slice(&(40 + payload.len() as u16).to_be_bytes());
        data[22] = 64;
        data[23] = 6;
        data[26..30].copy_from_slice(&[192, 0, 2, 1]);
        data[30..34].copy_from_slice(&[192, 0, 2, 2]);
        data[34..36].copy_from_slice(&80u16.to_be_bytes());
        data[36..38].copy_from_slice(&12345u16.to_be_bytes());
        data[46] = 0x50;
        data[47] = 0x10;
        data[48] = 1;
        data.extend_from_slice(payload);
        Observation {
            timestamp_ticks: Some(1_234_567),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(2),
            interface_id: 0,
            section: 3,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        }
    }

    fn row(packet_id: u64) -> LiveTailRow {
        let mut row = extract_live_tail_row(packet_id, &tcp(&[])).unwrap();
        row.time_ns = packet_id;
        row
    }

    #[test]
    fn extract_matches_paged_clock_and_endpoints_and_rejects_invalid_rows() {
        let mut obs = tcp(b"HTTP/1.1 200 OK\r\n\r\n");
        let r = extract_live_tail_row(12, &obs).unwrap();
        assert_eq!(
            (r.packet_id, r.time_ns, r.local_section),
            (12, 3_234_567_000, 3)
        );
        assert_eq!(r.protocol, "TCP");
        assert_eq!(r.source_ip.as_deref(), Some("192.0.2.1"));
        assert_eq!(r.destination_ip.as_deref(), Some("192.0.2.2"));
        assert_eq!((r.source_port, r.destination_port), (Some(80), Some(12345)));
        assert_eq!(r.l7_badge.as_deref(), Some("HTTP"));
        assert_eq!(r.severity, 0);
        assert!(extract_live_tail_row(0, &obs).is_none());
        obs.timestamp_offset_seconds = Some(-2);
        assert!(extract_live_tail_row(1, &obs).is_none());
        obs.timestamp_ticks = None;
        assert!(extract_live_tail_row(1, &obs).is_none());
    }

    #[test]
    fn severity_distinguishes_truncation_zero_window_reset_malformed_and_l7_error() {
        let severity = |obs: &Observation| extract_live_tail_row(1, obs).unwrap().severity;
        let mut obs = tcp(&[]);
        obs.data[48] = 0;
        assert_eq!(severity(&obs), 1);
        obs.data[47] = 0x11;
        assert_eq!(severity(&obs), 0);
        obs.original_len += 1;
        assert_eq!(severity(&obs), 1);
        obs.data[47] = 0x14;
        assert_eq!(severity(&obs), 2);
        obs.data.truncate(10);
        assert_eq!(severity(&obs), 2);
        assert_eq!(severity(&tcp(b"HTTP/1.1 503 Unavailable\r\n\r\n")), 2);
    }

    #[test]
    fn capacity_evicts_oldest_even_when_late_rows_arrive() {
        let mut buffer = LiveTailBuffer::default();
        let n = LIVE_TAIL_CAPACITY as u64;
        let mut packet = row(1);
        for id in 1..=n + 8 {
            packet.packet_id = id;
            buffer.push_batch(std::slice::from_ref(&packet));
        }
        buffer.push_batch(&[row(1), row(10), row(n + 8)]);
        assert_eq!(buffer.len(), LIVE_TAIL_CAPACITY);
        assert_eq!(buffer.oldest_packet_id(), Some(9));
        assert_eq!(buffer.latest_packet_id(), Some(n + 8));
        buffer.clear();
        assert!(buffer.is_empty());
        assert_eq!(
            (buffer.oldest_packet_id(), buffer.latest_packet_id()),
            (None, None)
        );
    }

    #[test]
    fn reordered_batches_are_unique_and_iterate_newest_first() {
        let mut buffer = LiveTailBuffer::default();
        buffer.push_batch(&[row(5), row(2), row(5), row(3)]);
        buffer.push_batch(&[row(4), row(2), row(1), row(6)]);
        assert_eq!(
            buffer
                .newest_first_iter()
                .map(|r| r.packet_id)
                .collect::<Vec<_>>(),
            [6, 5, 4, 3, 2, 1]
        );
        assert_eq!(
            merge_tail_rows(&[row(1), row(3)], &[row(2), row(3), row(4)], 3),
            [row(2), row(3), row(4)]
        );
    }

    #[test]
    fn publication_keeps_only_the_latest_unique_ipc_batch() {
        let rows: Vec<_> = (1..=300).map(row).collect();
        let expected = &rows[300 - IPC_TAIL_BATCH_LIMIT..];
        assert_eq!(
            merge_tail_rows(&rows[..44], &rows[44..], IPC_TAIL_BATCH_LIMIT),
            expected
        );
        let mut retry = rows[210..].to_vec();
        retry.reverse();
        retry.push(row(298));
        assert_eq!(
            merge_tail_rows(&rows[128..245], &retry, IPC_TAIL_BATCH_LIMIT),
            expected
        );
        assert_eq!(
            merge_tail_rows(expected, &[], IPC_TAIL_BATCH_LIMIT),
            expected
        );
    }

    #[test]
    fn buckets_add_wire_bytes_and_counts_for_half_open_section_only() {
        let mut buffer = LiveTailBuffer::default();
        let mut other = row(12);
        other.local_section = 4;
        let mut late = row(40);
        late.time_ns = 15;
        late.original_len = 120;
        buffer.push_batch(&[row(9), row(10), other, row(19), row(20), row(30), late]);
        let mut bins = [(1, 1); 3];
        buffer.accumulate_tail_buckets(3, 10, 10, 2, &mut bins);
        buffer.accumulate_tail_buckets(3, 10, 0, 3, &mut bins);
        assert_eq!(bins, [(4, 229), (2, 55), (1, 1)]);
        let mut one = [(0, 0)];
        buffer.accumulate_tail_buckets(3, -1, 11, 5, &mut one);
        assert_eq!(one, [(1, 54)]);
    }

    #[test]
    fn extract_generates_clean_smart_tags_without_duplicate_ips_or_ports() {
        // TCP pure ACK
        let ack = extract_live_tail_row(1, &tcp(&[])).unwrap();
        assert_eq!(ack.smart_tag.as_deref(), Some("[ACK]"));
        assert!(!ack.smart_tag.as_deref().unwrap().contains("192.0.2."));
        assert!(!ack.smart_tag.as_deref().unwrap().contains("12345"));

        // TCP control frames and zero window
        let mut syn = tcp(&[]);
        syn.data[47] = 0x02;
        assert_eq!(
            extract_live_tail_row(2, &syn).unwrap().smart_tag.as_deref(),
            Some("[SYN]")
        );
        let mut fin_ack = tcp(&[]);
        fin_ack.data[47] = 0x11;
        assert_eq!(
            extract_live_tail_row(3, &fin_ack)
                .unwrap()
                .smart_tag
                .as_deref(),
            Some("[FIN, ACK]")
        );
        let mut rst = tcp(&[]);
        rst.data[47] = 0x04;
        assert_eq!(
            extract_live_tail_row(4, &rst).unwrap().smart_tag.as_deref(),
            Some("[RST]")
        );
        let mut zero_win = tcp(&[]);
        zero_win.data[48] = 0;
        assert_eq!(
            extract_live_tail_row(5, &zero_win)
                .unwrap()
                .smart_tag
                .as_deref(),
            Some("[零窗口]")
        );

        // TCP L7 and raw payload
        let http = extract_live_tail_row(6, &tcp(b"HTTP/1.1 200 OK\r\n\r\n")).unwrap();
        assert!(http
            .smart_tag
            .as_deref()
            .unwrap()
            .contains("200 OK"));
        assert!(!http.smart_tag.as_deref().unwrap().contains("192.0.2.1"));
        let raw_tcp = extract_live_tail_row(7, &tcp(b"xyz")).unwrap();
        assert_eq!(raw_tcp.smart_tag.as_deref(), Some("ACK · 载荷 3 B"));

        // UDP payload and empty datagram
        let udp_obs = |payload: &[u8]| {
            let mut data = vec![0; 42];
            data[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            data[14] = 0x45;
            data[16..18].copy_from_slice(&(28 + payload.len() as u16).to_be_bytes());
            data[22] = 64;
            data[23] = 17;
            data[26..30].copy_from_slice(&[192, 0, 2, 1]);
            data[30..34].copy_from_slice(&[192, 0, 2, 2]);
            data[34..36].copy_from_slice(&50000u16.to_be_bytes());
            data[36..38].copy_from_slice(&9999u16.to_be_bytes());
            data[38..40].copy_from_slice(&(8 + payload.len() as u16).to_be_bytes());
            data.extend_from_slice(payload);
            Observation {
                timestamp_ticks: Some(10),
                ticks_per_second: Some(1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32,
                data,
            }
        };
        assert_eq!(
            extract_live_tail_row(8, &udp_obs(b"hello"))
                .unwrap()
                .smart_tag
                .as_deref(),
            Some("载荷 5 B")
        );
        assert_eq!(
            extract_live_tail_row(9, &udp_obs(&[]))
                .unwrap()
                .smart_tag
                .as_deref(),
            Some("空数据报")
        );

        // ICMP strips "src → dst · "
        assert_eq!(
            strip_endpoints_prefix("192.0.2.1 → 192.0.2.2 · 回显请求（Type 8 / Code 0）"),
            "回显请求（Type 8 / Code 0）"
        );
        // ARP concise Chinese semantics
        assert_eq!(
            clean_arp_summary(
                "ARP request (1) · 192.0.2.1 (aa:bb:cc:dd:ee:ff) → 192.0.2.2 (00:00:00:00:00:00)"
            ),
            "地址解析请求"
        );
        assert_eq!(
            clean_arp_summary(
                "ARP reply (2) · 192.0.2.2 (11:22:33:44:55:66) → 192.0.2.1 (aa:bb:cc:dd:ee:ff)"
            ),
            "地址解析应答 · 11:22:33:44:55:66"
        );
        assert_eq!(
            clean_arp_summary(
                "ARP request (1) · 0.0.0.0 (aa:bb:cc:dd:ee:ff) → 192.0.2.2 (00:00:00:00:00:00) [ARP Probe]"
            ),
            "ARP 地址探测"
        );
        assert_eq!(
            clean_arp_summary(
                "ARP request (1) · 192.0.2.1 (aa:bb:cc:dd:ee:ff) → 192.0.2.1 (00:00:00:00:00:00) [Gratuitous ARP]"
            ),
            "免费 ARP 宣告"
        );
        // Transport fallback strips IP and port boilerplate
        assert_eq!(
            strip_transport_ports_prefix("192.0.2.1 → 192.0.2.2 · TCP 54321 → 443"),
            ""
        );
        assert_eq!(
            strip_transport_ports_prefix("192.0.2.1 → 192.0.2.2 · UDP 5353 → 5353"),
            ""
        );
        assert_eq!(
            strip_transport_ports_prefix("192.0.2.1 → 192.0.2.2 · TCP 54321 → 443 [RST]"),
            "[RST]"
        );

        // ICMP error/warn/normal severity matches RowSummaryCache in live_tail rows.
        let icmp_obs = |icmp_type: u8, icmp_code: u8| {
            let mut data = vec![0; 42];
            data[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            data[14] = 0x45;
            data[16..18].copy_from_slice(&28u16.to_be_bytes());
            data[22] = 64;
            data[23] = 1; // ICMP
            data[26..30].copy_from_slice(&[192, 0, 2, 1]);
            data[30..34].copy_from_slice(&[192, 0, 2, 2]);
            data[34] = icmp_type;
            data[35] = icmp_code;
            Observation {
                timestamp_ticks: Some(10),
                ticks_per_second: Some(1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32,
                data,
            }
        };
        let icmp_err = extract_live_tail_row(10, &icmp_obs(3, 3)).unwrap();
        assert_eq!(icmp_err.severity, 2);
        assert_eq!(
            live_tail_hint(&icmp_err, 0.0).severity,
            crate::packet_list::RowSeverity::Error
        );
        let icmp_warn = extract_live_tail_row(11, &icmp_obs(11, 0)).unwrap();
        assert_eq!(icmp_warn.severity, 1);
        assert_eq!(
            live_tail_hint(&icmp_warn, 0.0).severity,
            crate::packet_list::RowSeverity::Warn
        );
        let icmp_ok = extract_live_tail_row(12, &icmp_obs(8, 0)).unwrap();
        assert_eq!(icmp_ok.severity, 0);
        assert_eq!(
            live_tail_hint(&icmp_ok, 0.0).severity,
            crate::packet_list::RowSeverity::Normal
        );
    }

    #[test]
    fn localized_live_tail_summaries_render_english_and_chinese_cleanly() {
        use crate::i18n::Language;

        assert_eq!(
            udp_port_hint_from_info_localized(
                Language::En,
                "192.0.2.1 → 192.0.2.2 · UDP 51234 → 53",
                74
            ),
            "DNS datagram · 74 B"
        );
        assert_eq!(
            udp_port_hint_from_info_localized(
                Language::ZhCn,
                "192.0.2.1 → 192.0.2.2 · UDP 51234 → 53",
                74
            ),
            "DNS 数据报 · 74 B"
        );
        assert_eq!(
            clean_arp_summary_localized(
                Language::En,
                "ARP request (1) · 0.0.0.0 (aa:bb:cc:dd:ee:ff) → 192.0.2.2 (00:00:00:00:00:00) [ARP Probe]"
            ),
            "ARP Probe"
        );
        assert_eq!(
            clean_arp_summary_localized(
                Language::En,
                "ARP reply (2) · 192.0.2.2 (11:22:33:44:55:66) → 192.0.2.1 (aa:bb:cc:dd:ee:ff)"
            ),
            "ARP Reply · 11:22:33:44:55:66"
        );

        let zero_win_obs = {
            let mut obs = tcp(&[]);
            obs.data[48] = 0;
            obs
        };
        let tp_zero = locate_transport_payload(1, &zero_win_obs.data).unwrap();
        assert_eq!(
            build_transport_smart_tag_localized(Language::En, &tp_zero, None),
            "[Zero Window]"
        );
        let payload_obs = tcp(b"abc");
        let tp_payload = locate_transport_payload(1, &payload_obs.data).unwrap();
        assert_eq!(
            build_transport_smart_tag_localized(Language::En, &tp_payload, None),
            "ACK · Payload 3 B"
        );
    }
}
