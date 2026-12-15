use super::*;
use protocol_analyzer_core::{
    inspect_frame_layers, inspect_tcp_header, inspect_transport_layers,
    l7::{inspect_l7, L7Protocol},
    TransportFlowKey, TransportProtocol,
};
use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash, Hasher},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

const HEX_LUT: &[u8; 16] = b"0123456789ABCDEF";

/// Strict upper bound on reconstructed bidirectional stream payload bytes (256 KiB).
pub(super) const STREAM_PAYLOAD_CAP: usize = 256 * 1024;
const MAX_COLLECTED_RAW_BYTES: usize = 4 * 1024 * 1024;
const MAX_SINGLE_FRAME_READ: usize = 128 * 1024;
const TCP_FLAG_SYN: u8 = 0x02;
const SEQ_UNWRAP_BASE: u64 = 1u64 << 32;
const FORWARD_CARD_FILL: Color32 = Color32::from_rgb(236, 244, 253);
const FORWARD_CARD_BORDER: Color32 = Color32::from_rgb(186, 212, 240);
const REVERSE_CARD_FILL: Color32 = Color32::from_rgb(233, 247, 245);
const REVERSE_CARD_BORDER: Color32 = Color32::from_rgb(176, 221, 216);
static NEXT_STREAM_REVISION: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StreamDirection {
    Forward,
    Reverse,
}

impl StreamDirection {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Forward => "A → B",
            Self::Reverse => "B → A",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) enum StreamViewMode {
    #[default]
    Utf8Text,
    HexDump,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum StreamDirFilter {
    #[default]
    All,
    ForwardOnly,
    ReverseOnly,
}

impl StreamDirFilter {
    fn matches(self, dir: StreamDirection) -> bool {
        match self {
            Self::All => true,
            Self::ForwardOnly => dir == StreamDirection::Forward,
            Self::ReverseOnly => dir == StreamDirection::Reverse,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum StreamPart {
    Data(Vec<u8>),
    Gap { missing_bytes: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StreamTurn {
    pub direction: StreamDirection,
    pub frame_ids: Vec<usize>,
    pub bytes: Vec<u8>,
    pub parts: Vec<StreamPart>,
    pub original_bytes: usize,
    pub missing_bytes: u64,
}

#[derive(Clone, Debug)]
pub(super) struct ReconstructedStream {
    revision: u64,
    pub key: TransportFlowKey,
    pub turns: Vec<StreamTurn>,
    pub total_bytes: usize,
    pub forward_bytes: usize,
    pub reverse_bytes: usize,
    pub host_or_sni: Option<String>,
    pub l7_protocol: Option<L7Protocol>,
    pub truncated: bool,
    pub examined_frames: usize,
    pub missing_bytes: u64,
    pub gap_count: usize,
}

struct TcpSegment {
    frame_id: usize,
    start_seq: u64,
    payload: Vec<u8>,
}

#[derive(Default)]
struct TcpDirCollector {
    isn_next: Option<u64>,
    anchor: Option<u64>,
    segments: Vec<TcpSegment>,
}

impl TcpDirCollector {
    fn note_syn(&mut self, seq: u32) {
        if self.anchor.is_none() && self.segments.is_empty() {
            let next = SEQ_UNWRAP_BASE + u64::from(seq.wrapping_add(1));
            self.isn_next = Some(next);
            self.anchor = Some(next);
        }
    }

    fn push(&mut self, frame_id: usize, seq: u32, payload: Vec<u8>) {
        let start_seq = match self.anchor {
            Some(anchor) => {
                let delta = seq.wrapping_sub(anchor as u32) as i32;
                (i128::from(anchor) + i128::from(delta)) as u64
            }
            None => SEQ_UNWRAP_BASE + u64::from(seq),
        };
        let end_seq = start_seq.saturating_add(payload.len() as u64);
        if self.anchor.is_none_or(|anchor| end_seq > anchor) {
            self.anchor = Some(end_seq);
        }
        self.segments.push(TcpSegment {
            frame_id,
            start_seq,
            payload,
        });
    }

    fn reassemble(mut self, direction: StreamDirection) -> Vec<ReassembledItem> {
        self.segments
            .sort_by_key(|seg| (seg.start_seq, seg.frame_id));
        let mut items = Vec::new();
        let mut next_seq: Option<u64> = None;
        if let (Some(isn_next), Some(first)) = (self.isn_next, self.segments.first()) {
            if first.start_seq > isn_next && first.start_seq - isn_next < (1u64 << 28) {
                items.push(ReassembledItem::Gap {
                    direction,
                    order_frame_id: first.frame_id,
                    missing_bytes: first.start_seq - isn_next,
                });
                next_seq = Some(first.start_seq);
            } else if first.start_seq == isn_next {
                next_seq = Some(isn_next);
            }
        }
        for seg in self.segments {
            let seg_end = seg.start_seq.saturating_add(seg.payload.len() as u64);
            match next_seq {
                Some(expected) => {
                    if seg_end <= expected {
                        // Complete duplicate or subset retransmission.
                        continue;
                    }
                    if seg.start_seq < expected {
                        // Partially overlapping retransmission: trim already-assembled prefix.
                        let trim = (expected - seg.start_seq) as usize;
                        if trim < seg.payload.len() {
                            items.push(ReassembledItem::Data {
                                direction,
                                frame_id: seg.frame_id,
                                order_frame_id: seg.frame_id,
                                bytes: seg.payload[trim..].to_vec(),
                            });
                        }
                        next_seq = Some(seg_end);
                    } else {
                        if seg.start_seq > expected {
                            items.push(ReassembledItem::Gap {
                                direction,
                                order_frame_id: seg.frame_id,
                                missing_bytes: seg.start_seq - expected,
                            });
                        }
                        items.push(ReassembledItem::Data {
                            direction,
                            frame_id: seg.frame_id,
                            order_frame_id: seg.frame_id,
                            bytes: seg.payload,
                        });
                        next_seq = Some(seg_end);
                    }
                }
                None => {
                    items.push(ReassembledItem::Data {
                        direction,
                        frame_id: seg.frame_id,
                        order_frame_id: seg.frame_id,
                        bytes: seg.payload,
                    });
                    next_seq = Some(seg_end);
                }
            }
        }
        // Propagate suffix-minimum arrival frame_id backward so out-of-order TCP
        // segments remain grouped ahead of later reverse-direction replies.
        let mut suffix_min = usize::MAX;
        for item in items.iter_mut().rev() {
            suffix_min = suffix_min.min(item.order_frame_id());
            item.set_order_frame_id(suffix_min);
        }
        items
    }
}

enum ReassembledItem {
    Data {
        direction: StreamDirection,
        frame_id: usize,
        order_frame_id: usize,
        bytes: Vec<u8>,
    },
    Gap {
        direction: StreamDirection,
        order_frame_id: usize,
        missing_bytes: u64,
    },
}

impl ReassembledItem {
    fn order_frame_id(&self) -> usize {
        match self {
            Self::Data { order_frame_id, .. } | Self::Gap { order_frame_id, .. } => *order_frame_id,
        }
    }

    fn set_order_frame_id(&mut self, value: usize) {
        match self {
            Self::Data { order_frame_id, .. } | Self::Gap { order_frame_id, .. } => {
                *order_frame_id = value;
            }
        }
    }
}

fn merge_directional_items(
    fwd: Vec<ReassembledItem>,
    rev: Vec<ReassembledItem>,
) -> Vec<ReassembledItem> {
    let mut merged = Vec::with_capacity(fwd.len() + rev.len());
    let mut fwd_iter = fwd.into_iter().peekable();
    let mut rev_iter = rev.into_iter().peekable();
    loop {
        match (fwd_iter.peek(), rev_iter.peek()) {
            (Some(f), Some(r)) => {
                if f.order_frame_id() <= r.order_frame_id() {
                    merged.push(fwd_iter.next().unwrap());
                } else {
                    merged.push(rev_iter.next().unwrap());
                }
            }
            (Some(_), None) => merged.push(fwd_iter.next().unwrap()),
            (None, Some(_)) => merged.push(rev_iter.next().unwrap()),
            (None, None) => break,
        }
    }
    merged
}

/// Reconstruct a bidirectional TCP/UDP payload stream from candidate frame IDs.
///
/// TCP streams are reassembled per direction in unwrapped 64-bit sequence space
/// (handling 32-bit wraparound, reordering out-of-order segments, trimming
/// partially overlapping retransmissions, and emitting explicit gap markers),
/// then merged into conversational turns while strictly capping retained payload
/// at [`STREAM_PAYLOAD_CAP`] (256 KiB).
pub(super) fn reconstruct_stream(
    session: &Session,
    key: TransportFlowKey,
    candidate_ids: &[usize],
) -> ReconstructedStream {
    let mut ids: Vec<usize> = candidate_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();

    let is_tcp = key.protocol == TransportProtocol::Tcp;
    let mut tcp_fwd = TcpDirCollector::default();
    let mut tcp_rev = TcpDirCollector::default();
    let mut udp_items: Vec<ReassembledItem> = Vec::new();
    let mut host_or_sni: Option<String> = None;
    let mut l7_protocol: Option<L7Protocol> = None;
    let mut examined_frames = 0usize;
    let mut collected_raw_bytes = 0usize;
    let mut raw_input_truncated = false;

    for id in ids {
        let Some(packet) = session.packets.get(id) else {
            continue;
        };
        if packet.section != key.section
            || session.packet_interface(id) != Some(key.interface)
            || packet.protocol != key.protocol.label()
        {
            continue;
        }
        let (Some(len), Some(linktype)) = (session.captured_len(id), session.packet_linktype(id))
        else {
            continue;
        };
        if len > MAX_SINGLE_FRAME_READ {
            continue;
        }
        let Ok(raw) = session.raw(id) else {
            continue;
        };
        let layers = inspect_frame_layers(linktype, &raw, &[]);
        let Some(transport) = inspect_transport_layers(&raw, &layers) else {
            continue;
        };
        if transport.flow_key(packet.section, key.interface) != key {
            continue;
        }
        examined_frames += 1;

        let direction = if transport.source == key.a {
            StreamDirection::Forward
        } else {
            StreamDirection::Reverse
        };

        let tcp_hdr = if is_tcp {
            inspect_tcp_header(linktype, &raw)
        } else {
            None
        };
        if let Some(hdr) = tcp_hdr {
            if (hdr.flags & TCP_FLAG_SYN) != 0 {
                match direction {
                    StreamDirection::Forward => tcp_fwd.note_syn(hdr.seq),
                    StreamDirection::Reverse => tcp_rev.note_syn(hdr.seq),
                }
            }
        }

        let Some(tp) = extract_transport_payload(&raw, &layers) else {
            continue;
        };
        if tp.payload.is_empty() {
            continue;
        }

        if host_or_sni.is_none() || l7_protocol.is_none() {
            if let Some(l7) = inspect_l7(
                tp.is_tcp,
                tp.src_port,
                tp.dst_port,
                tp.payload,
                tp.payload_offset,
            ) {
                if l7_protocol.is_none() {
                    l7_protocol = Some(l7.protocol);
                }
                if host_or_sni.is_none() {
                    host_or_sni = l7.host_or_sni;
                }
            }
        }

        if collected_raw_bytes >= MAX_COLLECTED_RAW_BYTES {
            raw_input_truncated = true;
            continue;
        }
        collected_raw_bytes = collected_raw_bytes.saturating_add(tp.payload.len());

        if is_tcp {
            let Some(hdr) = tcp_hdr else {
                continue;
            };
            match direction {
                StreamDirection::Forward => tcp_fwd.push(id, hdr.seq, tp.payload.to_vec()),
                StreamDirection::Reverse => tcp_rev.push(id, hdr.seq, tp.payload.to_vec()),
            }
        } else {
            udp_items.push(ReassembledItem::Data {
                direction,
                frame_id: id,
                order_frame_id: id,
                bytes: tp.payload.to_vec(),
            });
        }
    }

    let items = if is_tcp {
        let fwd = tcp_fwd.reassemble(StreamDirection::Forward);
        let rev = tcp_rev.reassemble(StreamDirection::Reverse);
        merge_directional_items(fwd, rev)
    } else {
        udp_items
    };

    // Merge consecutive same-direction pieces while enforcing the 256 KiB cap on
    // the reassembled payload.
    let mut turns: Vec<StreamTurn> = Vec::new();
    let mut total_bytes = 0usize;
    let mut forward_bytes = 0usize;
    let mut reverse_bytes = 0usize;
    let mut truncated = raw_input_truncated;
    let mut missing_bytes = 0u64;
    let mut gap_count = 0usize;

    for item in items {
        match item {
            ReassembledItem::Gap {
                direction,
                missing_bytes: gap,
                ..
            } => {
                if total_bytes >= STREAM_PAYLOAD_CAP {
                    truncated = true;
                    break;
                }
                missing_bytes = missing_bytes.saturating_add(gap);
                gap_count += 1;
                if let Some(last) = turns.last_mut().filter(|t| t.direction == direction) {
                    last.parts.push(StreamPart::Gap { missing_bytes: gap });
                    last.missing_bytes = last.missing_bytes.saturating_add(gap);
                } else {
                    turns.push(StreamTurn {
                        direction,
                        frame_ids: Vec::new(),
                        bytes: Vec::new(),
                        parts: vec![StreamPart::Gap { missing_bytes: gap }],
                        original_bytes: 0,
                        missing_bytes: gap,
                    });
                }
            }
            ReassembledItem::Data {
                direction,
                frame_id,
                bytes,
                ..
            } => {
                let seg_len = bytes.len();
                let remaining = STREAM_PAYLOAD_CAP.saturating_sub(total_bytes);
                if remaining == 0 {
                    truncated = true;
                    break;
                }
                let take = seg_len.min(remaining);
                if take < seg_len {
                    truncated = true;
                }
                total_bytes += take;
                match direction {
                    StreamDirection::Forward => forward_bytes += take,
                    StreamDirection::Reverse => reverse_bytes += take,
                }

                if let Some(last) = turns.last_mut().filter(|t| t.direction == direction) {
                    if last.frame_ids.last().copied() != Some(frame_id) {
                        last.frame_ids.push(frame_id);
                    }
                    last.bytes.extend_from_slice(&bytes[..take]);
                    if let Some(StreamPart::Data(prev)) = last.parts.last_mut() {
                        prev.extend_from_slice(&bytes[..take]);
                    } else {
                        last.parts.push(StreamPart::Data(bytes[..take].to_vec()));
                    }
                    last.original_bytes += seg_len;
                } else {
                    turns.push(StreamTurn {
                        direction,
                        frame_ids: vec![frame_id],
                        bytes: bytes[..take].to_vec(),
                        parts: vec![StreamPart::Data(bytes[..take].to_vec())],
                        original_bytes: seg_len,
                        missing_bytes: 0,
                    });
                }
            }
        }
    }

    ReconstructedStream {
        revision: NEXT_STREAM_REVISION.fetch_add(1, Ordering::Relaxed),
        key,
        turns,
        total_bytes,
        forward_bytes,
        reverse_bytes,
        host_or_sni,
        l7_protocol,
        truncated,
        examined_frames,
        missing_bytes,
        gap_count,
    }
}

/// Build a single-frame preview stream for local SQLite paged mode where only
/// the selected packet's captured bytes are loaded into memory.
pub(super) fn reconstruct_single_frame_stream(
    packet: &DetailSnapshot,
) -> Option<ReconstructedStream> {
    let raw = packet.raw.as_ref().ok()?;
    let transport = inspect_transport_layers(raw, &packet.layers)?;
    let key = transport.flow_key(packet.section, 0);
    let direction = if transport.source == key.a {
        StreamDirection::Forward
    } else {
        StreamDirection::Reverse
    };
    let mut turns = Vec::new();
    let mut total_bytes = 0usize;
    let mut forward_bytes = 0usize;
    let mut reverse_bytes = 0usize;
    let mut truncated = false;
    if let Some(tp) = extract_transport_payload(raw, &packet.layers) {
        if !tp.payload.is_empty() {
            let take = tp.payload.len().min(STREAM_PAYLOAD_CAP);
            truncated = take < tp.payload.len();
            total_bytes = take;
            match direction {
                StreamDirection::Forward => forward_bytes = take,
                StreamDirection::Reverse => reverse_bytes = take,
            }
            turns.push(StreamTurn {
                direction,
                frame_ids: vec![packet.index],
                bytes: tp.payload[..take].to_vec(),
                parts: vec![StreamPart::Data(tp.payload[..take].to_vec())],
                original_bytes: tp.payload.len(),
                missing_bytes: 0,
            });
        }
    }
    // The single-frame viewer reconstructs on each paint from the same snapshot.
    let mut revision = DefaultHasher::new();
    raw.hash(&mut revision);
    Some(ReconstructedStream {
        revision: revision.finish(),
        key,
        turns,
        total_bytes,
        forward_bytes,
        reverse_bytes,
        host_or_sni: packet.l7.as_ref().and_then(|l7| l7.host_or_sni.clone()),
        l7_protocol: packet.l7.as_ref().map(|l7| l7.protocol),
        truncated,
        examined_frames: 1,
        missing_bytes: 0,
        gap_count: 0,
    })
}

pub(super) fn format_utf8_text(bytes: &[u8]) -> String {
    let decoded = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(decoded.len());
    for ch in decoded.chars() {
        match ch {
            '\n' | '\t' => out.push(ch),
            '\r' => {}
            c if c.is_control() => out.push('.'),
            c => out.push(c),
        }
    }
    out
}

fn hex_offset_digits(offset: usize) -> usize {
    let mut n = offset;
    let mut digits = 0usize;
    while n > 0 || digits < 4 {
        n >>= 4;
        digits += 1;
    }
    digits
}

fn push_hex_offset(out: &mut String, offset: usize) {
    let mut buf = [b'0'; 16];
    let mut n = offset;
    let mut len = 0usize;
    while n > 0 || len < 4 {
        buf[len] = HEX_LUT[n & 0x0f];
        n >>= 4;
        len += 1;
    }
    for &b in buf[..len].iter().rev() {
        out.push(b as char);
    }
}

fn append_hex_row(out: &mut String, offset: usize, chunk: &[u8]) -> usize {
    push_hex_offset(out, offset);
    out.push_str("  ");
    let hex_start = out.len();
    for i in 0..16 {
        if i == 8 {
            out.push(' ');
        }
        if let Some(&b) = chunk.get(i) {
            out.push(HEX_LUT[(b >> 4) as usize] as char);
            out.push(HEX_LUT[(b & 0x0f) as usize] as char);
            out.push(' ');
        } else {
            out.push_str("   ");
        }
    }
    out.push_str(" |");
    for &b in chunk {
        if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        } else {
            out.push('.');
        }
    }
    out.push('|');
    hex_start
}

fn append_hex_dump(out: &mut String, bytes: &[u8], mut row: impl FnMut(&str, Range<usize>, usize)) {
    out.reserve(bytes.len().div_ceil(16).saturating_mul(78));
    for (row_idx, chunk) in bytes.chunks(16).enumerate() {
        if row_idx > 0 {
            out.push('\n');
        }
        let offset = row_idx * 16;
        let hex_start = append_hex_row(out, offset, chunk);
        row(out, offset..offset + chunk.len(), hex_start);
    }
}

#[cfg(test)]
pub(super) fn format_turn_body(turn: &StreamTurn, mode: StreamViewMode) -> String {
    format_turn_body_localized(crate::i18n::Language::ZhCn, turn, mode)
}

fn format_turn_body_localized(
    lang: crate::i18n::Language,
    turn: &StreamTurn,
    mode: StreamViewMode,
) -> String {
    format_turn_body_with_payload(lang, turn, |out, bytes| match mode {
        StreamViewMode::Utf8Text => out.push_str(&format_utf8_text(bytes)),
        StreamViewMode::HexDump => append_hex_dump(out, bytes, |_, _, _| {}),
    })
}

fn format_turn_body_with_payload(
    lang: crate::i18n::Language,
    turn: &StreamTurn,
    mut payload: impl FnMut(&mut String, &[u8]),
) -> String {
    let mut out = String::new();
    for (idx, part) in turn.parts.iter().enumerate() {
        match part {
            StreamPart::Data(bytes) => payload(&mut out, bytes),
            StreamPart::Gap { missing_bytes } => {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                if lang.is_en() {
                    out.push_str(&format!("[Missing {missing_bytes} bytes]"));
                } else {
                    out.push_str(&format!("[缺失 {missing_bytes} 字节]"));
                }
                if idx + 1 < turn.parts.len() {
                    out.push('\n');
                }
            }
        }
    }
    out
}

#[cfg(test)]
pub(super) fn format_stream_copy(
    stream: &ReconstructedStream,
    mode: StreamViewMode,
    filter: StreamDirFilter,
) -> String {
    format_stream_copy_with_offset(crate::i18n::Language::ZhCn, stream, mode, filter, 0)
}

fn format_stream_copy_with_offset(
    lang: crate::i18n::Language,
    stream: &ReconstructedStream,
    mode: StreamViewMode,
    filter: StreamDirFilter,
    id_offset: usize,
) -> String {
    let mut out = String::new();
    if lang.is_en() {
        out.push_str(&format!(
            "# {} Stream: {} ↔ {}",
            stream.key.protocol.label(),
            stream.key.a,
            stream.key.b
        ));
    } else {
        out.push_str(&format!(
            "# {} 流追踪: {} ↔ {}",
            stream.key.protocol.label(),
            stream.key.a,
            stream.key.b
        ));
    }
    if let Some(host) = &stream.host_or_sni {
        out.push_str(&format!(" ({host})"));
    }
    out.push('\n');
    let mut notes = Vec::new();
    if stream.missing_bytes > 0 {
        if lang.is_en() {
            notes.push(format!(
                "{} sequence gaps detected ({} bytes missing)",
                stream.gap_count, stream.missing_bytes
            ));
        } else {
            notes.push(format!(
                "检测到 {} 处序列缺口（共缺失 {} 字节）",
                stream.gap_count, stream.missing_bytes
            ));
        }
    }
    if stream.truncated {
        notes.push(
            crate::i18n::t(
                lang,
                "256 KiB limit reached; remaining payload truncated",
                "已达 256 KiB 上限，后续载荷已截断",
            )
            .to_owned(),
        );
    }
    if !notes.is_empty() {
        if lang.is_en() {
            out.push_str(&format!("# Note: {}\n", notes.join("; ")));
        } else {
            out.push_str(&format!("# 注意：{}\n", notes.join("；")));
        }
    }
    for turn in stream.turns.iter().filter(|t| filter.matches(t.direction)) {
        let gap_note = if turn.missing_bytes > 0 {
            if lang.is_en() {
                format!(" · {} bytes missing", turn.missing_bytes)
            } else {
                format!(" · 缺失 {} 字节", turn.missing_bytes)
            }
        } else {
            String::new()
        };
        out.push_str(&format!(
            "\n--- {} · {} · {} B{gap_note} ---\n",
            turn.direction.label(),
            format_frame_ids_with_offset(lang, &turn.frame_ids, id_offset),
            turn.bytes.len()
        ));
        out.push_str(&format_turn_body_localized(lang, turn, mode));
        out.push('\n');
    }
    if stream.truncated {
        out.push_str(crate::i18n::t(
            lang,
            "\n[256 KiB limit reached; remaining payload truncated]\n",
            "\n[已达 256 KiB 上限，后续载荷已截断]\n",
        ));
    }
    out
}

fn format_frame_ids_with_offset(
    lang: crate::i18n::Language,
    ids: &[usize],
    offset: usize,
) -> String {
    match ids {
        [] => "#?".to_owned(),
        [only] => format!("#{}", only + offset + 1),
        [first, .., last] if ids.len() <= 3 => ids
            .iter()
            .map(|id| format!("#{}", id + offset + 1))
            .collect::<Vec<_>>()
            .join(", ")
            .replace("", "")
            .if_empty_else(|| format!("#{}..#{}", first + offset + 1, last + offset + 1)),
        [first, .., last] => {
            if lang.is_en() {
                format!(
                    "#{}..#{} ({} frames)",
                    first + offset + 1,
                    last + offset + 1,
                    ids.len()
                )
            } else {
                format!(
                    "#{}..#{} ({} 帧)",
                    first + offset + 1,
                    last + offset + 1,
                    ids.len()
                )
            }
        }
    }
}

trait StrExt {
    fn if_empty_else(self, fallback: impl FnOnce() -> String) -> String;
}

impl StrExt for String {
    fn if_empty_else(self, fallback: impl FnOnce() -> String) -> String {
        if self.is_empty() {
            fallback()
        } else {
            self
        }
    }
}

pub(super) fn format_byte_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

#[derive(Clone, Default)]
struct StreamUiState {
    anchor: Option<Id>,
    mode: StreamViewMode,
    filter: StreamDirFilter,
    query: String,
}

#[derive(Clone, Default)]
struct StreamSearch {
    key: Option<(
        u64,
        StreamViewMode,
        StreamDirFilter,
        crate::i18n::Language,
        String,
    )>,
    hits: Vec<StreamMatch>,
    active: usize,
    invalid_hex: bool,
}

#[derive(Clone)]
struct StreamMatch {
    turn: usize,
    // Displayed UTF-8 byte offsets in text mode, payload byte offsets in Hex.
    bytes: Range<usize>,
}

#[derive(Clone, Copy, Default)]
struct StreamFindOpen(u64);

fn stream_view_state_id(viewport_id: egui::ViewportId) -> Id {
    Id::new(("stream-view-state", viewport_id))
}

impl Analyzer {
    /// Inspect the bar's visibility independently of text input focus.
    pub fn stream_find_is_open(ctx: &egui::Context, viewport_id: egui::ViewportId) -> bool {
        ctx.data(|data| {
            data.get_temp::<StreamFindOpen>(stream_view_state_id(viewport_id))
                .is_some()
        })
    }

    /// Close the bar, release its matches, and return whether it was visible.
    pub fn close_stream_find(ctx: &egui::Context, viewport_id: egui::ViewportId) -> bool {
        let state_id = stream_view_state_id(viewport_id);
        let was_open = ctx.data_mut(|data| {
            data.remove::<StreamSearch>(state_id);
            data.remove_temp::<StreamFindOpen>(state_id).is_some()
        });
        if was_open {
            if viewport_id == ctx.viewport_id() {
                ctx.memory_mut(|memory| memory.surrender_focus(state_id.with("find-input")));
            }
            ctx.request_repaint_of(viewport_id);
        }
        was_open
    }
}

fn mark_stream_find_visible(ctx: &egui::Context, state_id: Id, search: StreamSearch) {
    let pass = ctx.cumulative_pass_nr();
    let registered = ctx.data_mut(|data| {
        data.insert_temp(state_id, StreamFindOpen(pass));
        data.insert_temp(state_id, search);
        let hook_id = Id::new("stream-find-visibility-hook");
        let registered = data.get_temp::<bool>(hook_id).unwrap_or(false);
        data.insert_temp(hook_id, true);
        registered
    });
    if !registered {
        // The inspector can leave the stream for a frame with no stream viewer.
        ctx.on_end_pass(
            "stream-find-visibility",
            std::sync::Arc::new(|ctx| {
                let viewport_id = ctx.viewport_id();
                let last_seen = ctx.data(|data| {
                    data.get_temp::<StreamFindOpen>(stream_view_state_id(viewport_id))
                });
                if last_seen.is_some_and(|open| open.0 != ctx.cumulative_pass_nr()) {
                    Analyzer::close_stream_find(ctx, viewport_id);
                }
            }),
        );
    }
}

fn parse_hex_query(query: &str) -> Option<Vec<u8>> {
    let mut digits = query
        .bytes()
        .filter(|&b| !b.is_ascii_whitespace() && b != b'\x0b');
    let mut bytes = Vec::new();
    while let Some(high) = digits.next() {
        let high = char::from(high).to_digit(16)? as u8;
        let low = char::from(digits.next()?).to_digit(16)? as u8;
        bytes.push(high << 4 | low);
    }
    Some(bytes)
}

impl StreamSearch {
    #[cfg(test)]
    fn update(
        &mut self,
        stream: &ReconstructedStream,
        mode: StreamViewMode,
        filter: StreamDirFilter,
        query: &str,
    ) -> bool {
        self.update_localized(crate::i18n::Language::ZhCn, stream, mode, filter, query)
    }

    /// Returns whether the new result should be revealed in the viewport.
    fn update_localized(
        &mut self,
        lang: crate::i18n::Language,
        stream: &ReconstructedStream,
        mode: StreamViewMode,
        filter: StreamDirFilter,
        query: &str,
    ) -> bool {
        if self.key.as_ref().is_some_and(
            |(revision, view_mode, direction, cached_lang, cached)| {
                *revision == stream.revision
                    && *view_mode == mode
                    && *direction == filter
                    && *cached_lang == lang
                    && cached == query
            },
        ) {
            return false;
        }
        self.key = Some((stream.revision, mode, filter, lang, query.to_owned()));
        self.hits.clear();
        self.active = 0;
        self.invalid_hex = false;
        if query.is_empty() {
            return false;
        }
        let hex = if mode == StreamViewMode::HexDump {
            match parse_hex_query(query) {
                Some(bytes) if bytes.is_empty() => return false,
                Some(bytes) => Some(bytes),
                None => {
                    self.invalid_hex = true;
                    return false;
                }
            }
        } else {
            None
        };
        for (turn, data) in stream.turns.iter().enumerate() {
            if !filter.matches(data.direction) {
                continue;
            }
            if let Some(needle) = &hex {
                let mut offset = 0;
                for part in &data.parts {
                    if let StreamPart::Data(bytes) = part {
                        let mut cursor = 0;
                        while let Some(skip) = bytes[cursor..]
                            .windows(needle.len())
                            .position(|window| window == needle)
                        {
                            let start = cursor + skip;
                            cursor = start + needle.len();
                            self.hits.push(StreamMatch {
                                turn,
                                bytes: offset + start..offset + cursor,
                            });
                        }
                        offset += bytes.len();
                    }
                }
            } else {
                format_turn_body_with_payload(lang, data, |out, bytes| {
                    let start = out.len();
                    let text = format_utf8_text(bytes);
                    self.hits
                        .extend(
                            text.match_indices(query)
                                .map(|(offset, value)| StreamMatch {
                                    turn,
                                    bytes: start + offset..start + offset + value.len(),
                                }),
                        );
                    out.push_str(&text);
                });
            }
        }
        !self.hits.is_empty()
    }

    fn show_bar(
        &mut self,
        ui: &mut Ui,
        stream: &ReconstructedStream,
        state: &mut StreamUiState,
        id: egui::Id,
        just_opened: bool,
    ) -> (bool, bool) {
        let focused = ui.memory(|memory| memory.has_focus(id));
        let ime_active = crate::theme::ime_composition_active(ui.ctx(), id);
        // The command palette renders after the embedded inspector.
        let allow_escape = !workspace_popup_open(ui.ctx()) && !ime_active;
        let (close, mut previous, mut next) = ui.input_mut(|input| {
            (
                allow_escape && input.consume_key(egui::Modifiers::NONE, egui::Key::Escape),
                focused
                    && !ime_active
                    && input.consume_key(egui::Modifiers::SHIFT, egui::Key::Enter),
                focused
                    && !ime_active
                    && input.consume_key(egui::Modifiers::NONE, egui::Key::Enter),
            )
        });
        if close {
            return (false, false);
        }
        let lang = crate::i18n::current(ui.ctx());
        let mut reveal = just_opened;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let input = ui.add(
                crate::theme::metrics::Size::Compact
                    .field(&mut state.query)
                    .id(id)
                    .hint_text(match state.mode {
                        StreamViewMode::Utf8Text => {
                            crate::i18n::t(lang, "Find payload text", "搜索载荷文本")
                        }
                        StreamViewMode::HexDump => {
                            crate::i18n::t(lang, "Find hex bytes", "搜索十六进制字节")
                        }
                    })
                    .desired_width((ui.available_width() * 0.36).clamp(72.0, 180.0)),
            );
            if just_opened || (ime_active && input.lost_focus()) {
                input.request_focus();
            }
            reveal |= self.update_localized(lang, stream, state.mode, state.filter, &state.query);
            let count = self.hits.len();
            previous |= ui
                .add_enabled(
                    count > 0,
                    theme::compact_button(crate::i18n::t(lang, "Prev", "上一个")),
                )
                .clicked();
            next |= ui
                .add_enabled(
                    count > 0,
                    theme::compact_button(crate::i18n::t(lang, "Next", "下一个")),
                )
                .clicked();
            if count > 0 && (previous || next) {
                self.active = if previous {
                    (self.active + count - 1) % count
                } else {
                    (self.active + 1) % count
                };
                input.request_focus();
                reveal = true;
            }
            ui.label(
                egui::RichText::new(format!(
                    "{} / {count}",
                    if count == 0 { 0 } else { self.active + 1 }
                ))
                .font(theme::numeric(11.0))
                .color(theme::MUTED),
            );
            if self.invalid_hex {
                ui.small(crate::i18n::t(
                    lang,
                    "Enter an even number of hex digits, e.g. 47 45 54",
                    "请输入偶数位十六进制字节，如 47 45 54",
                ));
            }
        });
        (true, reveal)
    }
}

fn turn_matches(
    search: Option<&StreamSearch>,
    turn: usize,
) -> impl Iterator<Item = (&Range<usize>, bool)> {
    search.into_iter().flat_map(move |search| {
        let first = search.hits.partition_point(|hit| hit.turn < turn);
        search.hits[first..]
            .iter()
            .take_while(move |hit| hit.turn == turn)
            .enumerate()
            .map(move |(i, hit)| (&hit.bytes, first + i == search.active))
    })
}

struct StreamTextLayout {
    job: egui::text::LayoutJob,
    format: egui::TextFormat,
    end: usize,
    target: Option<usize>,
}

impl StreamTextLayout {
    fn new(font_size: f32) -> Self {
        Self {
            job: egui::text::LayoutJob::default(),
            format: egui::TextFormat::simple(FontId::monospace(font_size), theme::INK),
            end: 0,
            target: None,
        }
    }

    fn highlight(&mut self, body: &str, bytes: Range<usize>, active: bool, reveal: bool) {
        if active && reveal && self.target.is_none() {
            self.target = Some(body[..bytes.start].chars().count());
        }
        if self.end < bytes.start {
            self.job
                .append(&body[self.end..bytes.start], 0.0, self.format.clone());
        }
        let mut highlighted = self.format.clone();
        highlighted.background = if active {
            Color32::from_rgb(255, 196, 92)
        } else {
            Color32::from_rgb(255, 231, 165)
        };
        self.end = bytes.end;
        self.job.append(&body[bytes], 0.0, highlighted);
    }

    fn finish(mut self, body: &str, wrap_width: f32) -> (egui::text::LayoutJob, Option<usize>) {
        if self.end < body.len() {
            self.job.append(&body[self.end..], 0.0, self.format);
        }
        self.job.wrap.max_width = wrap_width;
        (self.job, self.target)
    }

    #[cfg(test)]
    fn show(self, ui: &mut Ui, body: &str, wrap_width: f32) -> Option<Rect> {
        let (job, target) = self.finish(body, wrap_width);
        let galley = ui.fonts(|fonts| fonts.layout_job(job));
        show_cached_galley(ui, &galley, target)
    }
}

fn show_cached_galley(ui: &mut Ui, galley: &Arc<egui::Galley>, target: Option<usize>) -> Option<Rect> {
    let response = ui.add(egui::Label::new(Arc::clone(galley)).selectable(true));
    target.map(|index| {
        let cursor = galley.from_ccursor(egui::text::CCursor {
            index,
            prefer_next_row: true,
        });
        galley
            .pos_from_cursor(&cursor)
            .translate(response.rect.min.to_vec2())
    })
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct TurnRenderCacheKey {
    stream_revision: u64,
    turn_index: usize,
    mode: StreamViewMode,
    lang: crate::i18n::Language,
    wrap_width_bits: u32,
    row_start: usize,
    row_end: usize,
    search_query: String,
    active_hit: Option<(usize, usize)>,
    pixels_per_point_bits: u32,
    font_image_size: [usize; 2],
}

#[derive(Clone)]
struct CachedTurnRender {
    galley: Arc<egui::Galley>,
    target_ccursor: Option<usize>,
}

#[derive(Default)]
struct StreamRenderCache {
    revision: u64,
    last_ppp_bits: u32,
    last_font_image_size: [usize; 2],
    entries: HashMap<TurnRenderCacheKey, CachedTurnRender>,
}

impl StreamRenderCache {
    fn get_or_build(
        ctx: &egui::Context,
        cache_id: Id,
        mut key: TurnRenderCacheKey,
        build: impl FnOnce() -> (egui::text::LayoutJob, Option<usize>),
    ) -> CachedTurnRender {
        let handle = ctx.data_mut(|data| {
            data.get_temp_mut_or_default::<Arc<Mutex<StreamRenderCache>>>(cache_id)
                .clone()
        });
        {
            let mut cache = handle.lock().unwrap_or_else(|p| p.into_inner());
            if cache.revision != key.stream_revision
                || cache.last_ppp_bits != key.pixels_per_point_bits
                || cache.last_font_image_size != key.font_image_size
            {
                cache.entries.clear();
                cache.revision = key.stream_revision;
                cache.last_ppp_bits = key.pixels_per_point_bits;
                cache.last_font_image_size = key.font_image_size;
            } else if let Some(hit) = cache.entries.get(&key) {
                return hit.clone();
            }
        }
        let (job, target_ccursor) = build();
        let (galley, actual_font_image_size) = ctx.fonts(|fonts| {
            let galley = fonts.layout_job(job);
            (galley, fonts.font_image_size())
        });
        key.font_image_size = actual_font_image_size;
        let entry = CachedTurnRender {
            galley,
            target_ccursor,
        };
        let mut cache = handle.lock().unwrap_or_else(|p| p.into_inner());
        if cache.revision != key.stream_revision
            || cache.last_ppp_bits != key.pixels_per_point_bits
            || cache.last_font_image_size != key.font_image_size
        {
            cache.entries.clear();
            cache.revision = key.stream_revision;
            cache.last_ppp_bits = key.pixels_per_point_bits;
            cache.last_font_image_size = key.font_image_size;
        } else if cache.entries.len() >= 64 {
            cache.entries.clear();
        }
        cache.entries.insert(key, entry.clone());
        entry
    }

    fn clear(ctx: &egui::Context, cache_id: Id) {
        if let Some(handle) =
            ctx.data(|data| data.get_temp::<Arc<Mutex<StreamRenderCache>>>(cache_id))
        {
            let mut cache = handle.lock().unwrap_or_else(|p| p.into_inner());
            cache.entries.clear();
            cache.revision = 0;
            cache.last_ppp_bits = 0;
            cache.last_font_image_size = [0, 0];
        }
    }
}

fn turn_hex_metrics(turn: &StreamTurn) -> (usize, usize) {
    let mut lines = 0usize;
    let mut max_part_bytes = 0usize;
    for part in &turn.parts {
        match part {
            StreamPart::Data(bytes) => {
                lines += bytes.len().div_ceil(16);
                max_part_bytes = max_part_bytes.max(bytes.len());
            }
            StreamPart::Gap { .. } => {
                lines += 1;
            }
        }
    }
    (lines, max_part_bytes)
}

fn active_hex_hit_position(turn: &StreamTurn, active_byte: usize) -> Option<(usize, usize)> {
    let mut line_idx = 0usize;
    let mut payload_offset = 0usize;
    for part in &turn.parts {
        match part {
            StreamPart::Data(bytes) => {
                if active_byte < payload_offset + bytes.len() {
                    let local = active_byte - payload_offset;
                    let row = local / 16;
                    let col = local % 16;
                    let hex_char_col =
                        hex_offset_digits(row * 16) + 2 + 3 * col + usize::from(col >= 8);
                    return Some((line_idx + row, hex_char_col));
                }
                payload_offset += bytes.len();
                line_idx += bytes.len().div_ceil(16);
            }
            StreamPart::Gap { .. } => {
                line_idx += 1;
            }
        }
    }
    None
}

fn build_hex_slice_layout<'a>(
    lang: crate::i18n::Language,
    turn: &StreamTurn,
    row_range: Range<usize>,
    hits: impl Iterator<Item = (&'a Range<usize>, bool)>,
    record_target: bool,
) -> (egui::text::LayoutJob, Option<usize>) {
    let mut layout = StreamTextLayout::new(11.0);
    let mut hits = hits.peekable();
    let mut out = String::with_capacity(row_range.len().saturating_mul(78));
    let mut line_idx = 0usize;
    let mut payload_offset = 0usize;
    let mut emitted = false;

    for part in &turn.parts {
        if line_idx >= row_range.end {
            break;
        }
        match part {
            StreamPart::Data(bytes) => {
                let part_lines = bytes.len().div_ceil(16);
                let part_end_line = line_idx + part_lines;
                if part_end_line > row_range.start {
                    let first_r = row_range.start.saturating_sub(line_idx);
                    let last_r = (row_range.end - line_idx).min(part_lines);
                    let first_payload = payload_offset + first_r * 16;
                    while hits
                        .peek()
                        .is_some_and(|(hit, _)| hit.end <= first_payload)
                    {
                        hits.next();
                    }
                    for r in first_r..last_r {
                        if emitted {
                            out.push('\n');
                        }
                        emitted = true;
                        let local_start = r * 16;
                        let local_end = (local_start + 16).min(bytes.len());
                        let chunk = &bytes[local_start..local_end];
                        let hex_start = append_hex_row(&mut out, local_start, chunk);
                        let row_start = payload_offset + local_start;
                        let row_end = payload_offset + local_end;
                        while let Some(&(hit, active)) =
                            hits.peek().filter(|(hit, _)| hit.start < row_end)
                        {
                            let first = hit.start.max(row_start) - row_start;
                            let last = hit.end.min(row_end) - row_start - 1;
                            let cell = |i| hex_start + 3 * i + usize::from(i >= 8);
                            layout.highlight(
                                &out,
                                cell(first)..cell(last) + 2,
                                active,
                                record_target,
                            );
                            if hit.end > row_end {
                                break;
                            }
                            hits.next();
                        }
                    }
                }
                payload_offset += bytes.len();
                line_idx = part_end_line;
            }
            StreamPart::Gap { missing_bytes } => {
                if line_idx >= row_range.start && line_idx < row_range.end {
                    if emitted {
                        out.push('\n');
                    }
                    emitted = true;
                    if lang.is_en() {
                        out.push_str(&format!("[Missing {missing_bytes} bytes]"));
                    } else {
                        out.push_str(&format!("[缺失 {missing_bytes} 字节]"));
                    }
                }
                line_idx += 1;
            }
        }
    }

    layout.finish(&out, f32::INFINITY)
}

#[cfg(test)]
fn render_stream_hex(
    ui: &mut Ui,
    turn: &StreamTurn,
    hits: impl Iterator<Item = (Range<usize>, bool)>,
    reveal: bool,
) -> Option<Rect> {
    let mut layout = StreamTextLayout::new(11.0);
    let mut hits = hits.peekable();
    let mut offset = 0;
    let body = format_turn_body_with_payload(crate::i18n::Language::ZhCn, turn, |out, bytes| {
        append_hex_dump(out, bytes, |body, row, hex_start| {
            let row_start = offset + row.start;
            let row_end = offset + row.end;
            while let Some((hit, active)) = hits.peek().filter(|(hit, _)| hit.start < row_end) {
                let first = hit.start.max(row_start) - row_start;
                let last = hit.end.min(row_end) - row_start - 1;
                let cell = |i| hex_start + 3 * i + usize::from(i >= 8);
                layout.highlight(body, cell(first)..cell(last) + 2, *active, reveal);
                if hit.end > row_end {
                    break;
                }
                hits.next();
            }
        });
        offset += bytes.len();
    });
    layout.show(ui, &body, f32::INFINITY)
}

pub(super) fn stream_scroll_max_height(max_height: f32) -> f32 {
    max_height.max(80.0).floor()
}

/// Render the Follow TCP/UDP Stream viewer.
/// Returns `Some(frame_id)` if the user clicks a turn's frame link.
pub(super) fn render_stream_view(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash,
    stream: &ReconstructedStream,
    max_height: f32,
) -> Option<usize> {
    render_stream_view_with_offset(ui, id_salt, stream, max_height, 0)
}

pub(super) fn render_stream_view_with_offset(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash,
    stream: &ReconstructedStream,
    max_height: f32,
    display_id_offset: u64,
) -> Option<usize> {
    let lang = crate::i18n::current(ui.ctx());
    let id_offset = if display_id_offset == 0 {
        0usize
    } else {
        let Some(offset) = usize::try_from(display_id_offset).ok().filter(|&offset| {
            stream
                .turns
                .iter()
                .flat_map(|turn| &turn.frame_ids)
                .all(|&id| id < usize::MAX - offset)
        }) else {
            ui.label(
                egui::RichText::new(crate::i18n::t(
                    lang,
                    "Stream frame numbers exceed the displayable range on this platform",
                    "流追踪的帧号超出当前平台可显示范围",
                ))
                .small()
                .color(theme::MUTED),
            );
            return None;
        };
        offset
    };

    let viewport_id = ui.ctx().viewport_id();
    let state_id = stream_view_state_id(viewport_id);
    let cache_id = state_id.with("render-cache");
    let anchor = Id::new(&id_salt);
    let mut state = ui
        .data_mut(|d| d.remove_temp::<StreamUiState>(state_id))
        .unwrap_or_default();
    if state.anchor != Some(anchor) {
        Analyzer::close_stream_find(ui.ctx(), viewport_id);
        StreamRenderCache::clear(ui.ctx(), cache_id);
        state = StreamUiState {
            anchor: Some(anchor),
            ..Default::default()
        };
    }
    if !ui.is_enabled() {
        Analyzer::close_stream_find(ui.ctx(), viewport_id);
    }
    let mut find_open = Analyzer::stream_find_is_open(ui.ctx(), viewport_id);
    let mut search = ui.data_mut(|data| data.remove_temp::<StreamSearch>(state_id));

    let mut jump_frame = None;
    let mut reveal_match = false;

    // Header summary
    egui::Frame::new()
        .fill(theme::PANEL)
        .stroke(Stroke::new(1.0_f32, theme::HAIRLINE))
        .corner_radius(5.0)
        .inner_margin(egui::Margin::symmetric(8, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                for (label, endpoint) in [("A", stream.key.a), ("B", stream.key.b)] {
                    let text = format!("{label}  {endpoint}");
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(&text)
                                .font(FontId::monospace(12.0))
                                .strong()
                                .color(theme::INK),
                        )
                        .truncate(),
                    )
                    .on_hover_text(text);
                }
                if let Some(host) = &stream.host_or_sni {
                    let color = stream.l7_protocol.map_or(theme::ACCENT, l7_protocol_color);
                    egui::Frame::new()
                        .fill(theme::protocol_pill_fill(color, false))
                        .stroke(Stroke::new(0.75_f32, theme::with_alpha(color, 95)))
                        .corner_radius(8.0)
                        .inner_margin(egui::Margin::symmetric(6, 1))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(host).size(11.0).strong().color(color),
                                )
                                .truncate(),
                            )
                            .on_hover_text(host);
                        });
                }
            });

            let lang = crate::i18n::current(ui.ctx());
            let mut stats = if lang.is_en() {
                format!(
                    "{} turns · {} frames · {} total (A→B {} · B→A {})",
                    stream.turns.len(),
                    stream.examined_frames,
                    format_byte_size(stream.total_bytes as u64),
                    format_byte_size(stream.forward_bytes as u64),
                    format_byte_size(stream.reverse_bytes as u64),
                )
            } else {
                format!(
                    "{} 轮对话 · {} 帧 · 共 {}（A→B {} · B→A {}）",
                    stream.turns.len(),
                    stream.examined_frames,
                    format_byte_size(stream.total_bytes as u64),
                    format_byte_size(stream.forward_bytes as u64),
                    format_byte_size(stream.reverse_bytes as u64),
                )
            };
            if stream.missing_bytes > 0 {
                if lang.is_en() {
                    stats.push_str(&format!(
                        " · {} bytes missing ({} gaps)",
                        stream.missing_bytes, stream.gap_count
                    ));
                } else {
                    stats.push_str(&format!(
                        " · 缺失 {} 字节（{} 处缺口）",
                        stream.missing_bytes, stream.gap_count
                    ));
                }
            }
            if stream.truncated {
                stats.push_str(crate::i18n::t(
                    lang,
                    " · 256 KiB limit reached",
                    " · 已达 256 KiB 上限",
                ));
            }
            ui.add(egui::Label::new(tabular_text_job(&stats, 11.5, theme::MUTED)).truncate())
                .on_hover_text(&stats);

            ui.add_space(3.0);
            let find_id = state_id.with("find-input");
            let mut just_opened = false;
            let wide_toolbar = ui.available_width() >= 460.0;
            let render_direction_and_copy = |ui: &mut Ui, state: &mut StreamUiState| {
                for (filter, label) in [
                    (StreamDirFilter::All, crate::i18n::t(lang, "All", "全部")),
                    (
                        StreamDirFilter::ForwardOnly,
                        crate::i18n::t(lang, "A→B Only", "仅 A→B"),
                    ),
                    (
                        StreamDirFilter::ReverseOnly,
                        crate::i18n::t(lang, "B→A Only", "仅 B→A"),
                    ),
                ] {
                    if theme::segmented_tab(ui, label, state.filter == filter).clicked() {
                        state.filter = filter;
                    }
                }
                let bytes = match state.filter {
                    StreamDirFilter::All => stream.total_bytes,
                    StreamDirFilter::ForwardOnly => stream.forward_bytes,
                    StreamDirFilter::ReverseOnly => stream.reverse_bytes,
                };
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            bytes > 0,
                            theme::compact_button(crate::i18n::t(lang, "Copy Stream", "复制流内容")),
                        )
                        .on_hover_text(crate::i18n::t(
                            lang,
                            "Copy the stream conversation in current view to clipboard",
                            "将当前视图下的流对话复制到剪贴板",
                        ))
                        .on_disabled_hover_text(crate::i18n::t(
                            lang,
                            "No payload data in the selected direction",
                            "当前方向没有载荷数据",
                        ))
                        .clicked()
                    {
                        ui.ctx().copy_text(format_stream_copy_with_offset(
                            lang,
                            stream,
                            state.mode,
                            state.filter,
                            id_offset,
                        ));
                    }
                });
            };
            ui.horizontal(|ui| {
                theme::controls::compact_row(ui);
                ui.spacing_mut().item_spacing.x = 4.0;
                for (mode, label) in [
                    (
                        StreamViewMode::Utf8Text,
                        crate::i18n::t(lang, "UTF-8 Text", "UTF-8 文本"),
                    ),
                    (
                        StreamViewMode::HexDump,
                        crate::i18n::t(lang, "Hex Dump", "Hex 转储"),
                    ),
                ] {
                    if theme::segmented_tab(ui, label, state.mode == mode).clicked() {
                        state.mode = mode;
                    }
                }
                if theme::segmented_tab(ui, crate::i18n::t(lang, "Find", "查找"), find_open)
                    .clicked()
                {
                    find_open = !find_open;
                    just_opened = find_open;
                }
                if wide_toolbar {
                    ui.separator();
                    render_direction_and_copy(ui, &mut state);
                }
            });
            if !wide_toolbar {
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    theme::controls::compact_row(ui);
                    ui.spacing_mut().item_spacing.x = 4.0;
                    render_direction_and_copy(ui, &mut state);
                });
            }

            if find_open {
                (find_open, reveal_match) = search
                    .get_or_insert_with(StreamSearch::default)
                    .show_bar(ui, stream, &mut state, find_id, just_opened);
            }
        });
    if !find_open {
        search = None;
        Analyzer::close_stream_find(ui.ctx(), viewport_id);
    }

    ui.add_space(4.0);

    let visible_turns = stream
        .turns
        .iter()
        .enumerate()
        .filter(|(_, turn)| state.filter.matches(turn.direction));
    if visible_turns.clone().next().is_none() {
        let lang = crate::i18n::current(ui.ctx());
        let empty_msg = if stream.turns.is_empty() {
            crate::i18n::t(
                lang,
                "No application payload in examined frames (handshake or control frames only).",
                "此流在已检查的报文中没有应用层载荷（可能仅有握手或控制帧）。",
            )
        } else {
            crate::i18n::t(
                lang,
                "No payload data for the selected direction filter.",
                "当前方向筛选下没有载荷数据。",
            )
        };
        ui.label(egui::RichText::new(empty_msg).small().color(theme::MUTED));
        ui.data_mut(|data| data.insert_temp(state_id, state));
        if let Some(search) = search {
            mark_stream_find_visible(ui.ctx(), state_id, search);
        }
        return None;
    }

    let ppp_bits = ui.ctx().pixels_per_point().to_bits();
    let hex_font = FontId::monospace(11.0);
    let (hex_row_h, hex_glyph_w) = ui.fonts(|fonts| {
        (
            fonts.row_height(&hex_font).max(1.0),
            fonts.glyph_width(&hex_font, '0').max(1.0),
        )
    });

    let scroll_output = egui::ScrollArea::vertical()
        .id_salt(("stream-turns-scroll", &id_salt))
        .max_height(stream_scroll_max_height(max_height))
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            for (turn_index, turn) in visible_turns {
                let (fill, border, accent) = match turn.direction {
                    StreamDirection::Forward => {
                        (FORWARD_CARD_FILL, FORWARD_CARD_BORDER, theme::ACCENT_STRONG)
                    }
                    StreamDirection::Reverse => (REVERSE_CARD_FILL, REVERSE_CARD_BORDER, TEAL),
                };
                egui::Frame::new()
                    .fill(fill)
                    .stroke(Stroke::new(1.0_f32, border))
                    .corner_radius(5.0)
                    .inner_margin(egui::Margin::symmetric(8, 5))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(turn.direction.label())
                                    .size(11.5)
                                    .strong()
                                    .color(accent),
                            );
                            if let Some(&first_id) = turn.frame_ids.first() {
                                let label =
                                    format_frame_ids_with_offset(lang, &turn.frame_ids, id_offset);
                                if ui
                                    .link(tabular_text_job(&label, 11.5, theme::ACCENT))
                                    .on_hover_text(crate::i18n::t(
                                        lang,
                                        "Jump to this frame",
                                        "跳转到该帧详情",
                                    ))
                                    .clicked()
                                {
                                    jump_frame = Some(first_id);
                                }
                            }
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    egui::RichText::new(format_byte_size(turn.bytes.len() as u64))
                                        .font(theme::numeric(11.0))
                                        .color(theme::MUTED),
                                );
                            });
                        });
                        ui.add_space(2.0);
                        let mut has_turn_hits = false;
                        let mut active_hit = None;
                        for (bytes, active) in turn_matches(search.as_ref(), turn_index) {
                            has_turn_hits = true;
                            if active {
                                active_hit = Some((bytes.start, bytes.end));
                            }
                        }
                        let cache_query = if has_turn_hits {
                            state.query.clone()
                        } else {
                            String::new()
                        };
                        if state.mode == StreamViewMode::HexDump {
                            let (total_lines, max_part_bytes) = turn_hex_metrics(turn);
                            let est_line_w =
                                (hex_offset_digits(max_part_bytes.saturating_sub(1)) + 71) as f32
                                    * hex_glyph_w;
                            let target = egui::ScrollArea::horizontal()
                                .id_salt((
                                    "stream-turn-hex",
                                    turn_index,
                                    turn.frame_ids.first().copied().unwrap_or(0),
                                    turn.bytes.len(),
                                ))
                                .show(ui, |ui| {
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    if total_lines == 0 {
                                        return None;
                                    }
                                    let start_pos = ui.cursor().min;
                                    let min_y = (ui.clip_rect().top() - start_pos.y).max(0.0);
                                    let max_y = (ui.clip_rect().bottom() - start_pos.y).max(0.0);
                                    let row_start = ((min_y / hex_row_h).floor() as usize)
                                        .saturating_sub(2)
                                        .min(total_lines);
                                    let row_end = (((max_y / hex_row_h).ceil() as usize) + 2)
                                        .min(total_lines);

                                    if row_start >= row_end {
                                        ui.allocate_space(Vec2::new(
                                            est_line_w,
                                            total_lines as f32 * hex_row_h,
                                        ));
                                    } else {
                                        if row_start > 0 {
                                            ui.allocate_space(Vec2::new(
                                                est_line_w,
                                                row_start as f32 * hex_row_h,
                                            ));
                                        }
                                        let font_image_size =
                                            ui.ctx().fonts(|f| f.font_image_size());
                                        let key = TurnRenderCacheKey {
                                            stream_revision: stream.revision,
                                            turn_index,
                                            mode: StreamViewMode::HexDump,
                                            lang,
                                            wrap_width_bits: f32::INFINITY.to_bits(),
                                            row_start,
                                            row_end,
                                            search_query: cache_query,
                                            active_hit,
                                            pixels_per_point_bits: ppp_bits,
                                            font_image_size,
                                        };
                                        let cached = StreamRenderCache::get_or_build(
                                            ui.ctx(),
                                            cache_id,
                                            key,
                                            || {
                                                build_hex_slice_layout(
                                                    lang,
                                                    turn,
                                                    row_start..row_end,
                                                    turn_matches(search.as_ref(), turn_index),
                                                    active_hit.is_some(),
                                                )
                                            },
                                        );
                                        let _ = show_cached_galley(ui, &cached.galley, None);
                                        if row_end < total_lines {
                                            ui.allocate_space(Vec2::new(
                                                est_line_w,
                                                (total_lines - row_end) as f32 * hex_row_h,
                                            ));
                                        }
                                    }

                                    let target = if reveal_match {
                                        active_hit.and_then(|(start, _)| {
                                            let (line, col) = active_hex_hit_position(turn, start)?;
                                            Some(Rect::from_min_size(
                                                Pos2::new(
                                                    start_pos.x + col as f32 * hex_glyph_w,
                                                    start_pos.y + line as f32 * hex_row_h,
                                                ),
                                                Vec2::new(hex_glyph_w * 2.0, hex_row_h),
                                            ))
                                        })
                                    } else {
                                        None
                                    };
                                    if let Some(rect) = target {
                                        ui.scroll_to_rect(rect, Some(Align::Center));
                                    }
                                    target
                                })
                                .inner;
                            if let Some(rect) = target {
                                ui.scroll_to_rect(rect, Some(Align::Center));
                            }
                        } else {
                            let wrap_width = ui.available_width();
                            let font_image_size = ui.ctx().fonts(|f| f.font_image_size());
                            let key = TurnRenderCacheKey {
                                stream_revision: stream.revision,
                                turn_index,
                                mode: StreamViewMode::Utf8Text,
                                lang,
                                wrap_width_bits: wrap_width.to_bits(),
                                row_start: 0,
                                row_end: 0,
                                search_query: cache_query,
                                active_hit,
                                pixels_per_point_bits: ppp_bits,
                                font_image_size,
                            };
                            let cached =
                                StreamRenderCache::get_or_build(ui.ctx(), cache_id, key, || {
                                    let body = format_turn_body_localized(
                                        lang,
                                        turn,
                                        StreamViewMode::Utf8Text,
                                    );
                                    let mut layout = StreamTextLayout::new(11.5);
                                    for (bytes, active) in
                                        turn_matches(search.as_ref(), turn_index)
                                    {
                                        layout.highlight(
                                            &body,
                                            bytes.clone(),
                                            active,
                                            active_hit.is_some(),
                                        );
                                    }
                                    layout.finish(&body, wrap_width)
                                });
                            if let Some(rect) = show_cached_galley(
                                ui,
                                &cached.galley,
                                reveal_match.then_some(cached.target_ccursor).flatten(),
                            ) {
                                ui.scroll_to_rect(rect, Some(Align::Center));
                            }
                        }
                    });
            }
        });

    ui.data_mut(|data| data.insert_temp(state_id, state));
    if let Some(search) = search {
        mark_stream_find_visible(ui.ctx(), state_id, search);
    }

    #[cfg(test)]
    ui.ctx().data_mut(|data| {
        data.insert_temp(Id::new("test-stream-turns-scroll-id"), scroll_output.id);
    });
    let _ = scroll_output.id;
    jump_frame
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_analyzer_core::{inspect_transport, Observation, SourceMetadata};

    fn tcp_packet(reverse: bool, flags: u8, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        let ip_total = (20 + 20 + payload.len()) as u16;
        let mut frame = Vec::with_capacity(14 + ip_total as usize);
        frame.extend([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend([0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        frame.extend(0x0800u16.to_be_bytes());
        frame.push(0x45);
        frame.push(0x00);
        frame.extend(ip_total.to_be_bytes());
        frame.extend(0x0001u16.to_be_bytes());
        frame.extend(0x4000u16.to_be_bytes());
        frame.push(64);
        frame.push(6);
        frame.extend([0, 0]);
        let (src_ip, src_port, dst_ip, dst_port) = if reverse {
            ([203, 0, 113, 24], 80u16, [192, 0, 2, 10], 50100u16)
        } else {
            ([192, 0, 2, 10], 50100u16, [203, 0, 113, 24], 80u16)
        };
        frame.extend(src_ip);
        frame.extend(dst_ip);
        frame.extend(src_port.to_be_bytes());
        frame.extend(dst_port.to_be_bytes());
        frame.extend(seq.to_be_bytes());
        frame.extend(ack.to_be_bytes());
        frame.push(0x50);
        frame.push(flags);
        frame.extend(65535u16.to_be_bytes());
        frame.extend([0, 0]);
        frame.extend([0, 0]);
        frame.extend(payload);
        frame
    }

    fn make_obs(t: u64, data: Vec<u8>) -> Observation {
        Observation {
            timestamp_ticks: Some(t),
            ticks_per_second: Some(1000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        }
    }

    #[test]
    fn follow_tcp_stream_merges_turns_dedups_retransmits_reorders_ooo_and_caps_256kib() {
        let part1 = b"GET /hello HTTP/1.1\r\n";
        let part2 = b"Host: api.example.com\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";

        let f_syn = tcp_packet(false, 0x02, 100, 0, &[]);
        let f_sa = tcp_packet(true, 0x12, 500, 101, &[]);
        let f_ack = tcp_packet(false, 0x10, 101, 501, &[]);
        // Out-of-order: part2 arrives before part1, plus a retransmit of part1!
        let f_p2 = tcp_packet(false, 0x18, 101 + part1.len() as u32, 501, part2);
        let f_p1 = tcp_packet(false, 0x18, 101, 501, part1);
        let f_p1_dup = tcp_packet(false, 0x18, 101, 501, part1);
        let f_resp = tcp_packet(
            true,
            0x18,
            501,
            101 + (part1.len() + part2.len()) as u32,
            resp,
        );

        let key = inspect_transport(1, &f_syn).unwrap().flow_key(0, 0);
        let mut session = Session::new_live(SourceMetadata {
            backend: "stream test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![
                make_obs(1, f_syn),
                make_obs(2, f_sa),
                make_obs(3, f_ack),
                make_obs(4, f_p2),
                make_obs(5, f_p1),
                make_obs(6, f_p1_dup),
                make_obs(7, f_resp),
            ])
            .unwrap();

        let ids: Vec<usize> = (0..7).collect();
        let stream = reconstruct_stream(&session, key, &ids);
        assert!(!stream.truncated);
        assert_eq!(stream.turns.len(), 2);
        assert_eq!(stream.turns[0].direction, StreamDirection::Forward);
        assert_eq!(
            String::from_utf8_lossy(&stream.turns[0].bytes),
            "GET /hello HTTP/1.1\r\nHost: api.example.com\r\n\r\n"
        );
        assert_eq!(stream.turns[1].direction, StreamDirection::Reverse);
        assert_eq!(
            String::from_utf8_lossy(&stream.turns[1].bytes),
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
        );
        assert_eq!(stream.forward_bytes, part1.len() + part2.len());
        assert_eq!(stream.reverse_bytes, resp.len());
        assert_eq!(
            stream.total_bytes,
            stream.forward_bytes + stream.reverse_bytes
        );

        let mut hex = String::new();
        append_hex_dump(&mut hex, b"GET /", |_, _, _| {});
        assert!(hex.contains("47 45 54 20 2F"));
        assert!(hex.contains("|GET /|"));

        // Verify 256 KiB strict payload cap
        let mut big_session = Session::new_live(SourceMetadata {
            backend: "cap test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        let chunk = vec![b'A'; 1024];
        let mut seq = 1u32;
        let obs: Vec<Observation> = (0..300)
            .map(|i| {
                let pkt = tcp_packet(false, 0x18, seq, 1, &chunk);
                seq = seq.wrapping_add(chunk.len() as u32);
                make_obs(i + 1, pkt)
            })
            .collect();
        big_session.append_live(obs).unwrap();
        let big_ids: Vec<usize> = (0..300).collect();
        let capped = reconstruct_stream(&big_session, key, &big_ids);
        assert!(capped.truncated);
        assert_eq!(capped.total_bytes, STREAM_PAYLOAD_CAP);
    }

    #[test]
    fn follow_stream_ui_renders_turns_and_copies_to_clipboard() {
        let req = b"GET /ping HTTP/1.1\r\nHost: demo.local\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\n\r\npong";
        let f1 = tcp_packet(false, 0x18, 10, 1, req);
        let f2 = tcp_packet(true, 0x18, 1, 10 + req.len() as u32, resp);
        let key = inspect_transport(1, &f1).unwrap().flow_key(0, 0);

        let mut session = Session::new_live(SourceMetadata {
            backend: "stream ui".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![make_obs(1, f1), make_obs(2, f2)])
            .unwrap();
        let stream = reconstruct_stream(&session, key, &[0, 1]);
        assert_eq!(stream.host_or_sni.as_deref(), Some("demo.local"));

        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let run = |events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(420.0, 480.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let _ = render_stream_view(ui, "test-stream-ui", &stream, 240.0);
                    });
                },
            )
        };
        let out = run(Vec::new());
        let copy_pos = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "复制流内容" => {
                    Some(t.galley.rect.translate(t.pos.to_vec2()).center())
                }
                _ => None,
            })
            .expect("copy stream button rendered");
        let click = |pressed| egui::Event::PointerButton {
            pos: copy_pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        run(vec![egui::Event::PointerMoved(copy_pos), click(true)]);
        let copied = run(vec![click(false)]);
        assert!(copied.platform_output.commands.iter().any(|cmd| {
            matches!(cmd, egui::OutputCommand::CopyText(text)
                if text.contains("GET /ping HTTP/1.1") && text.contains("pong"))
        }));
    }

    #[test]
    fn utf8_search_respects_payload_gaps_direction_and_stream_revision() {
        let leading = "标记end".as_bytes();
        let frames = [
            tcp_packet(false, 0x18, 10, 1, leading),
            tcp_packet(false, 0x18, 70, 1, "start标记".as_bytes()),
            tcp_packet(true, 0x18, 1, 10, "标记".as_bytes()),
        ];
        let key = inspect_transport(1, &frames[0]).unwrap().flow_key(0, 0);
        let mut session = Session::new_live(SourceMetadata {
            backend: "stream search".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                frames
                    .into_iter()
                    .enumerate()
                    .map(|(i, frame)| make_obs(i as u64 + 1, frame))
                    .collect(),
            )
            .unwrap();
        let stream = reconstruct_stream(&session, key, &[0, 1, 2]);
        assert_eq!(stream.gap_count, 1);
        let mut search = StreamSearch::default();
        let mode = StreamViewMode::Utf8Text;
        for query in ["缺失", "endstart", "#1", "轮对话"] {
            assert!(!search.update(&stream, mode, StreamDirFilter::All, query));
            assert!(search.hits.is_empty());
        }
        assert!(search.update(&stream, mode, StreamDirFilter::All, "标记"));
        assert_eq!(search.hits.len(), 3);
        for hit in &search.hits {
            let text = format_turn_body(&stream.turns[hit.turn], StreamViewMode::Utf8Text);
            assert_eq!(&text[hit.bytes.clone()], "标记");
        }
        search.active = 2;
        assert!(!search.update(&stream, mode, StreamDirFilter::All, "标记"));
        assert_eq!(search.active, 2);
        assert!(search.update(&stream, mode, StreamDirFilter::ReverseOnly, "标记"));
        assert_eq!(search.hits.len(), 1);
        assert_eq!(search.active, 0);
        let revised = reconstruct_stream(&session, key, &[0, 1]);
        assert!(!search.update(&revised, mode, StreamDirFilter::ReverseOnly, "标记"));
        assert!(search.hits.is_empty());
    }

    #[test]
    fn hex_search_wraps_display_rows_but_respects_gaps_and_turns() {
        let forward = [vec![0; 15], b"GETZ".to_vec()].concat();
        let frames = [
            tcp_packet(false, 0x18, 10, 1, &forward),
            tcp_packet(false, 0x18, 80, 1, b"GETX"),
            tcp_packet(true, 0x18, 1, 84, b"YGET"),
        ];
        let key = inspect_transport(1, &frames[0]).unwrap().flow_key(0, 0);
        let mut session = Session::new_live(SourceMetadata {
            backend: "hex search".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                frames
                    .into_iter()
                    .enumerate()
                    .map(|(i, frame)| make_obs(i as u64 + 1, frame))
                    .collect(),
            )
            .unwrap();
        let stream = reconstruct_stream(&session, key, &[0, 1, 2]);
        assert_eq!(stream.gap_count, 1);
        let mut search = StreamSearch::default();
        let mode = StreamViewMode::HexDump;
        let all = StreamDirFilter::All;
        assert!(search.update(&stream, mode, all, "47 45\t54"));
        assert_eq!(search.hits.len(), 3);
        assert_eq!(search.hits[0].bytes, 15..18);

        let ctx = egui::Context::default();
        let rendered = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let target = render_stream_hex(
                    ui,
                    &stream.turns[0],
                    turn_matches(Some(&search), 0).map(|(bytes, active)| (bytes.clone(), active)),
                    true,
                );
                assert!(target.is_some());
            });
        });
        let highlighted: Vec<_> = rendered
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some(&text.galley.job),
                _ => None,
            })
            .flat_map(|job| {
                job.sections
                    .iter()
                    .filter(|section| section.format.background == Color32::from_rgb(255, 196, 92))
                    .map(|section| &job.text[section.byte_range.clone()])
            })
            .collect();
        assert_eq!(highlighted, ["47", "45 54"]);
        assert!(search.update(&stream, mode, all, "474554"));
        assert_eq!(search.hits.len(), 3);
        assert!(search.update(&stream, mode, StreamDirFilter::ReverseOnly, "474554"));
        assert_eq!(search.hits.len(), 1);
        assert_eq!(search.hits[0].bytes, 1..4);
        assert!(!search.update(&stream, StreamViewMode::Utf8Text, all, "474554"));
        assert!(search.hits.is_empty());
        for query in ["5a47", "5859", "", "\r\n\x0b"] {
            assert!(!search.update(&stream, mode, all, query));
            assert!(search.hits.is_empty());
            assert!(!search.invalid_hex);
        }
        for query in ["4", "47 4G", "47　45"] {
            assert!(search.update(&stream, mode, all, "474554"));
            assert!(!search.update(&stream, mode, all, query));
            assert!(search.hits.is_empty());
            assert!(search.invalid_hex);
        }
        assert_eq!(parse_hex_query("fF \t aB"), Some(vec![0xff, 0xab]));
    }

    #[test]
    fn follow_stream_keeps_one_find_cache_per_viewport_and_releases_it_on_close() {
        let mut payload = vec![0; 1024];
        payload[..95].fill(b'G');
        payload[1023] = b'G';
        let frame = tcp_packet(false, 0x18, 10, 1, &payload);
        let key = inspect_transport(1, &frame).unwrap().flow_key(0, 0);
        let mut session = Session::new_live(SourceMetadata {
            backend: "find cache".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session.append_live(vec![make_obs(1, frame)]).unwrap();
        let stream = reconstruct_stream(&session, key, &[0]);
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        ctx.style_mut(|style| style.scroll_animation = egui::style::ScrollAnimation::none());
        let viewport = egui::ViewportId::ROOT;
        let state_id = stream_view_state_id(viewport);
        let render = |anchor: usize, events, modifiers| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(640.0, 480.0))),
                    events,
                    modifiers,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        render_stream_view(ui, ("flow-stream", 1, anchor), &stream, 200.0);
                    });
                },
            )
        };
        let click = |anchor, label| {
            let pos = render(anchor, vec![], egui::Modifiers::NONE)
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.galley.text() == label => {
                        Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                    }
                    _ => None,
                })
                .expect("visible stream control");
            let event = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            render(
                anchor,
                vec![egui::Event::PointerMoved(pos), event(true)],
                egui::Modifiers::NONE,
            );
            render(anchor, vec![event(false)], egui::Modifiers::NONE);
        };
        let cache = || ctx.data(|data| data.get_temp::<StreamSearch>(state_id));
        let assert_closed = || {
            assert!(!Analyzer::stream_find_is_open(&ctx, viewport));
            assert_eq!(ctx.data(|data| data.count::<StreamSearch>()), 0);
            assert_eq!(
                cache().map_or(0, |search| search.hits.capacity()
                    * std::mem::size_of::<StreamMatch>()),
                0
            );
        };
        for anchor in 0..8 {
            render(anchor, vec![], egui::Modifiers::NONE);
            assert_closed();
            click(anchor, "Hex 转储");
            click(anchor, "查找");
            render(
                anchor,
                vec![egui::Event::Text("47".into())],
                egui::Modifiers::NONE,
            );
            assert!(Analyzer::stream_find_is_open(&ctx, viewport));
            assert_eq!(ctx.data(|data| data.count::<StreamSearch>()), 1);
            assert_eq!(cache().unwrap().hits.len(), 96);
        }

        for (modifiers, active) in [(egui::Modifiers::SHIFT, 95), (egui::Modifiers::NONE, 0)] {
            render(
                7,
                vec![egui::Event::Key {
                    key: egui::Key::Enter,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers,
                }],
                modifiers,
            );
            render(7, vec![], egui::Modifiers::NONE);
            assert_eq!(cache().unwrap().active, active);
            let scroll_id = ctx
                .data(|data| data.get_temp(Id::new("test-stream-turns-scroll-id")))
                .unwrap();
            let offset = egui::scroll_area::State::load(&ctx, scroll_id)
                .unwrap()
                .offset;
            assert_eq!(offset.y > 0.0, active > 0);
        }
        ctx.memory_mut(|memory| memory.surrender_focus(state_id.with("find-input")));
        assert!(Analyzer::close_stream_find(&ctx, viewport));
        assert_closed();
        assert!(!Analyzer::close_stream_find(&ctx, viewport));
        click(7, "查找");
        click(7, "查找");
        assert_closed();
        click(7, "查找");
        let _ = ctx.run(egui::RawInput::default(), |_| {});
        assert_closed();
    }

    #[test]
    fn tcp_reassembly_trims_partial_overlaps_and_subsets_without_duplication() {
        // Segment 1: [100..110) "0123456789"
        // Segment 2 (subset dup): [102..108) "234567" -> dropped
        // Segment 3 (partial overlap): [105..115) "56789ABCDE" -> trims "56789", appends "ABCDE"
        // Segment 4 (exact dup of end): [110..115) "ABCDE" -> dropped
        let f1 = tcp_packet(false, 0x18, 100, 1, b"0123456789");
        let f2 = tcp_packet(false, 0x18, 102, 1, b"234567");
        let f3 = tcp_packet(false, 0x18, 105, 1, b"56789ABCDE");
        let f4 = tcp_packet(false, 0x18, 110, 1, b"ABCDE");
        let key = inspect_transport(1, &f1).unwrap().flow_key(0, 0);

        let mut session = Session::new_live(SourceMetadata {
            backend: "overlap test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![
                make_obs(1, f1),
                make_obs(2, f2),
                make_obs(3, f3),
                make_obs(4, f4),
            ])
            .unwrap();

        let stream = reconstruct_stream(&session, key, &[0, 1, 2, 3]);
        assert!(!stream.truncated);
        assert_eq!(stream.missing_bytes, 0);
        assert_eq!(stream.gap_count, 0);
        assert_eq!(stream.turns.len(), 1);
        assert_eq!(stream.turns[0].bytes, b"0123456789ABCDE");
        assert_eq!(stream.forward_bytes, 15);
        assert_eq!(stream.total_bytes, 15);
    }

    #[test]
    fn tcp_reassembly_reorders_out_of_order_across_32bit_wraparound_and_reverse_interleave() {
        // Wrap around u32::MAX:
        // seg_a: seq = 0xFFFF_FFFC ("HEAD", 4 bytes -> wraps to 0x0000_0000)
        // seg_b: seq = 0x0000_0000 ("-MID", 4 bytes -> 0x0000_0004)
        // seg_c: seq = 0x0000_0004 ("-TAIL", 5 bytes -> 0x0000_0009)
        // Arrival order: seg_c arrives first, then reverse reply, then seg_b, then seg_a!
        let f_c = tcp_packet(false, 0x18, 0x0000_0004, 500, b"-TAIL");
        let f_rev = tcp_packet(true, 0x18, 500, 0x0000_0009, b"ACK-OK");
        let f_b = tcp_packet(false, 0x18, 0x0000_0000, 500, b"-MID");
        let f_a = tcp_packet(false, 0x18, 0xFFFF_FFFC, 500, b"HEAD");
        let key = inspect_transport(1, &f_a).unwrap().flow_key(0, 0);

        let mut session = Session::new_live(SourceMetadata {
            backend: "wrap ooo test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![
                make_obs(1, f_c),
                make_obs(2, f_rev),
                make_obs(3, f_b),
                make_obs(4, f_a),
            ])
            .unwrap();

        let stream = reconstruct_stream(&session, key, &[0, 1, 2, 3]);
        assert_eq!(stream.missing_bytes, 0);
        assert_eq!(stream.gap_count, 0);
        assert_eq!(stream.turns.len(), 2);
        assert_eq!(stream.turns[0].direction, StreamDirection::Forward);
        assert_eq!(stream.turns[0].bytes, b"HEAD-MID-TAIL");
        assert_eq!(stream.turns[1].direction, StreamDirection::Reverse);
        assert_eq!(stream.turns[1].bytes, b"ACK-OK");
    }

    #[test]
    fn tcp_reassembly_emits_gap_markers_and_carries_gap_and_truncation_notes_in_copy() {
        let f1 = tcp_packet(false, 0x18, 1000, 1, b"FIRST");
        // 12-byte gap (1005..1017)
        let f2 = tcp_packet(false, 0x18, 1017, 1, b"SECOND");
        let key = inspect_transport(1, &f1).unwrap().flow_key(0, 0);

        let mut session = Session::new_live(SourceMetadata {
            backend: "gap test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![make_obs(1, f1), make_obs(2, f2)])
            .unwrap();

        let stream = reconstruct_stream(&session, key, &[0, 1]);
        assert!(!stream.truncated);
        assert_eq!(stream.gap_count, 1);
        assert_eq!(stream.missing_bytes, 12);
        assert_eq!(stream.turns.len(), 1);
        assert_eq!(
            stream.turns[0].parts,
            vec![
                StreamPart::Data(b"FIRST".to_vec()),
                StreamPart::Gap { missing_bytes: 12 },
                StreamPart::Data(b"SECOND".to_vec()),
            ]
        );
        let copied = format_stream_copy(&stream, StreamViewMode::Utf8Text, StreamDirFilter::All);
        assert!(copied.contains("[缺失 12 字节]"), "copy output:\n{copied}");
        assert!(
            copied.contains("1 处序列缺口") && copied.contains("共缺失 12 字节"),
            "copy header note missing:\n{copied}"
        );
        assert!(copied.contains("FIRST\n[缺失 12 字节]\nSECOND"));

        // Verify truncation note is carried into copied text when hitting 256 KiB cap.
        let mut big_session = Session::new_live(SourceMetadata {
            backend: "trunc copy test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        let chunk = vec![b'X'; 1024];
        let mut seq = 1u32;
        let obs: Vec<Observation> = (0..270)
            .map(|i| {
                let pkt = tcp_packet(false, 0x18, seq, 1, &chunk);
                seq = seq.wrapping_add(chunk.len() as u32);
                make_obs(i + 1, pkt)
            })
            .collect();
        big_session.append_live(obs).unwrap();
        let big_ids: Vec<usize> = (0..270).collect();
        let capped = reconstruct_stream(&big_session, key, &big_ids);
        assert!(capped.truncated);
        assert_eq!(capped.total_bytes, STREAM_PAYLOAD_CAP);
        let capped_copy =
            format_stream_copy(&capped, StreamViewMode::Utf8Text, StreamDirFilter::All);
        assert!(
            capped_copy.contains("256 KiB") && capped_copy.contains("截断"),
            "truncation note missing in copied text"
        );
    }

    #[test]
    fn stream_scroll_height_is_integer_floored_and_narrow_toolbar_stays_stable() {
        for raw_h in [42.3_f32, 80.7, 137.9, 240.45, 280.99] {
            let h = stream_scroll_max_height(raw_h);
            assert_eq!(h, h.floor(), "scroll height must be floored integer: {h}");
            assert!(h >= 80.0);
        }

        let req = b"GET /narrow HTTP/1.1\r\nHost: narrow.example.com\r\n\r\n";
        let f1 = tcp_packet(false, 0x18, 10, 1, req);
        let key = inspect_transport(1, &f1).unwrap().flow_key(0, 0);
        let mut session = Session::new_live(SourceMetadata {
            backend: "narrow stream ui".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session.append_live(vec![make_obs(1, f1)]).unwrap();
        let stream = reconstruct_stream(&session, key, &[0]);

        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        for width in [300.0_f32, 420.0] {
            let out = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 460.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let _ =
                            render_stream_view(ui, ("narrow-test", width as u32), &stream, 187.6);
                    });
                },
            );
            for label in ["UTF-8 文本", "Hex 转储", "全部", "复制流内容"] {
                assert!(
                    out.shapes.iter().any(
                        |s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == label)
                    ),
                    "missing {label} at width {width}"
                );
            }
        }
    }

    #[test]
    fn hex_lut_matches_format_for_large_offsets_and_ime_guards_stream_find_enter() {
        let mut out = String::new();
        push_hex_offset(&mut out, 0);
        assert_eq!(out, "0000");
        out.clear();
        push_hex_offset(&mut out, 0x1A2B);
        assert_eq!(out, "1A2B");
        out.clear();
        push_hex_offset(&mut out, 0x10020);
        assert_eq!(out, "10020");

        let payload = b"alphazhong alphazhong alpha";
        let frame = tcp_packet(false, 0x18, 10, 1, payload);
        let key = inspect_transport(1, &frame).unwrap().flow_key(0, 0);
        let mut session = Session::new_live(SourceMetadata {
            backend: "ime find test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session.append_live(vec![make_obs(1, frame)]).unwrap();
        let stream = reconstruct_stream(&session, key, &[0]);

        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let viewport = egui::ViewportId::ROOT;
        let state_id = stream_view_state_id(viewport);
        let render = |events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(560.0, 420.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        render_stream_view(ui, "ime-stream-test", &stream, 200.0);
                    });
                },
            )
        };
        let out = render(Vec::new());
        let find_pos = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "查找" => {
                    Some(t.galley.rect.translate(t.pos.to_vec2()).center())
                }
                _ => None,
            })
            .expect("查找 button");
        let click = |pressed| egui::Event::PointerButton {
            pos: find_pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(vec![egui::Event::PointerMoved(find_pos), click(true)]);
        render(vec![click(false)]);
        render(vec![egui::Event::Text("alpha".into())]);
        let active = || {
            ctx.data(|d| d.get_temp::<StreamSearch>(state_id))
                .expect("stream search open")
                .active
        };
        assert_eq!(active(), 0);

        // Start CJK IME composition (with multiple matches for "alphazhong") and send Enter;
        // must NOT jump to match 1 and must keep focus in the find box.
        render(vec![egui::Event::Ime(egui::ImeEvent::Preedit(
            "zhong".into(),
        ))]);
        render(vec![egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]);
        assert_eq!(active(), 0, "IME preedit Enter must not jump stream matches");

        // End IME composition and send normal Enter on next pass; must jump.
        render(vec![
            egui::Event::Ime(egui::ImeEvent::Preedit(String::new())),
            egui::Event::Ime(egui::ImeEvent::Disabled),
        ]);
        render(vec![egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]);
        assert_eq!(active(), 1);
    }

    #[test]
    fn stream_render_cache_invalidates_on_zoom_and_font_atlas_resize() {
        let req = b"GET /atlas HTTP/1.1\r\nHost: stream-cache.local\r\n\r\n";
        let f1 = tcp_packet(false, 0x18, 10, 1, req);
        let key = inspect_transport(1, &f1).unwrap().flow_key(0, 0);
        let mut session = Session::new_live(SourceMetadata {
            backend: "atlas cache".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session.append_live(vec![make_obs(1, f1)]).unwrap();
        let stream = reconstruct_stream(&session, key, &[0]);

        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);

        for (zoom, burst_size) in [(1.0_f32, 24.0_f32), (1.1, 48.0), (1.2, 68.0), (1.1, 80.0)] {
            ctx.set_zoom_factor(zoom);
            for pass in 0..2 {
                let out = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(520.0, 420.0))),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            if pass == 1 {
                                let _ = ui.painter().layout_no_wrap(
                                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz!@#$%^&*()"
                                        .into(),
                                    FontId::proportional(burst_size),
                                    theme::INK,
                                );
                            }
                            let _ = render_stream_view(ui, "atlas-cache-stream", &stream, 200.0);
                        });
                    },
                );
                let turn_shape = out
                    .shapes
                    .iter()
                    .find_map(|s| match &s.shape {
                        egui::Shape::Text(t) if t.galley.text().contains("GET /atlas") => {
                            Some(&t.galley)
                        }
                        _ => None,
                    })
                    .expect("rendered stream turn galley");
                let fresh = ctx.fonts(|f| f.layout_job((*turn_shape.job).clone()));
                for (got_row, exp_row) in turn_shape.rows.iter().zip(&fresh.rows) {
                    let got_uvs: Vec<_> =
                        got_row.visuals.mesh.vertices.iter().map(|v| v.uv).collect();
                    let exp_uvs: Vec<_> =
                        exp_row.visuals.mesh.vertices.iter().map(|v| v.uv).collect();
                    assert_eq!(got_uvs, exp_uvs, "stale stream galley UVs at zoom={zoom}");
                }
            }
        }
    }
}
