use crate::{
    service::{bounded, from_args, RpcError, Session},
    storage::{IndexPage, Reader, Record},
};
use protocol_analyzer_core::{
    decode_frame_summary, Capture, Field, Knowledge, Observation, Packet, PacketAddressFilter,
    PacketDirection, SourceMetadata, StopReason,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    time::{Duration, Instant},
};

pub const MAX_ROWS: usize = 128;
/// Bound per-call record work; the encoded-byte guard below allows more small
/// frames while stopping large frames before the v1 transport ceiling.
pub const MAX_FRAMES: usize = 2048;
const FRAME_RESPONSE_OVERHEAD: usize = 512;
pub const MAX_BUCKETS: usize = 256;
const MAX_SEGMENTS: usize = 32;
const MAX_CHUNK: usize = 256 * 1024;
// The v1 envelope permits 4 MiB. A 1 MiB chunk encodes to ~1.34 MiB
// and bounds memory while amortizing the SSH round trip.
pub(crate) const MAX_B64_CHUNK: usize = 1024 * 1024;
const MAX_FIELDS: usize = 256;
const MAX_RAW_SCAN_BYTES: usize = 2 * 1024 * 1024;
const MAX_SCAN_ROWS: u64 = 2048;
const SCAN_TIME_BUDGET: Duration = Duration::from_millis(100);
const MAX_RANGE_ROWS: usize = 128;
const RANGE_INDEX_PAGE: usize = 256;
const MAX_RANGE_INDEX_ENTRIES: u64 = 65_536;
const MAX_RANGE_RAW_BYTES: usize = 2 * 1024 * 1024;
const RANGE_TIME_BUDGET: Duration = Duration::from_millis(15);

pub fn dispatch(
    op: &str,
    args: Map<String, Value>,
    path: &Path,
    session: &Session,
) -> Result<Value, RpcError> {
    match op {
        "rows" => rows(from_args(args)?, path, session),
        "buckets" => buckets(from_args(args)?, path, session),
        "packet" => packet(from_args(args)?, path, session),
        "packet_at" => packet_at(from_args(args)?, path, session),
        "frames" => frames(from_args(args)?, path, session),
        "range_buckets" => range_buckets(from_args(args)?, path, session, Instant::now),
        "range_rows" => range_rows(from_args(args)?, path, session, Instant::now),
        "segments" => segments(from_args(args)?, path, session),
        "export_chunk" => export_chunk(from_args(args)?, path, session),
        _ => Err(RpcError::new("unsupported", "unknown query operation")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RowsArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    after_id: Option<String>,
    through_id: Option<String>,
    limit: Option<usize>,
    start_ns: Option<String>,
    end_ns: Option<String>,
    filter: Option<FilterArgs>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BucketsArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    after_id: Option<String>,
    through_id: Option<String>,
    start_ns: String,
    end_ns: String,
    width_ns: String,
    filter: Option<FilterArgs>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PacketArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    packet_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PacketAtArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    packet_id: String,
    through_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FramesArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    after_id: Option<String>,
    through_id: Option<String>,
    limit: Option<usize>,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default)]
    max_bytes: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RangeBucketsArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    through_id: Option<String>,
    start_ns: String,
    end_ns: String,
    width_ns: String,
    after_id: Option<String>,
    filter: Option<FilterArgs>,
    #[serde(default)]
    include_protocols: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RangeRowsArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    through_id: Option<String>,
    start_ns: String,
    end_ns: String,
    before_id: Option<String>,
    limit: Option<usize>,
    filter: Option<FilterArgs>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SegmentsArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    after_segment: Option<u32>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChunkArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    segment: u32,
    encoding: Option<String>,
    offset: Option<String>,
    limit: Option<usize>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilterArgs {
    source_mac: Option<String>,
    destination_mac: Option<String>,
    source_ip: Option<String>,
    destination_ip: Option<String>,
    protocol: Option<String>,
}

#[derive(Default)]
struct Filter {
    source_mac: Option<String>,
    destination_mac: Option<String>,
    source_ip: Option<String>,
    destination_ip: Option<String>,
    protocol: Option<String>,
}

impl Filter {
    fn new(value: Option<FilterArgs>) -> Result<Self, RpcError> {
        let FilterArgs {
            source_mac,
            destination_mac,
            source_ip,
            destination_ip,
            protocol,
        } = value.unwrap_or_default();
        Ok(Self {
            source_mac: source_mac
                .as_deref()
                .map(|v| PacketAddressFilter::normalize_mac(v).map_err(RpcError::invalid))
                .transpose()?,
            destination_mac: destination_mac
                .as_deref()
                .map(|v| PacketAddressFilter::normalize_mac(v).map_err(RpcError::invalid))
                .transpose()?,
            source_ip: source_ip
                .as_deref()
                .map(|v| PacketAddressFilter::normalize_ip(v).map_err(RpcError::invalid))
                .transpose()?,
            destination_ip: destination_ip
                .as_deref()
                .map(|v| PacketAddressFilter::normalize_ip(v).map_err(RpcError::invalid))
                .transpose()?,
            protocol: protocol
                .as_deref()
                .map(|v| PacketAddressFilter::normalize_protocol(v).map_err(RpcError::invalid))
                .transpose()?,
        })
    }

    fn is_empty(&self) -> bool {
        self.source_mac.is_none()
            && self.destination_mac.is_none()
            && self.source_ip.is_none()
            && self.destination_ip.is_none()
            && self.protocol.is_none()
    }

    fn matches(&self, row: &Row) -> bool {
        self.source_mac
            .as_ref()
            .is_none_or(|value| row.source_mac.as_ref() == Some(value))
            && self
                .destination_mac
                .as_ref()
                .is_none_or(|value| row.destination_mac.as_ref() == Some(value))
            && self
                .source_ip
                .as_ref()
                .is_none_or(|value| row.source_ip.as_ref() == Some(value))
            && self
                .destination_ip
                .as_ref()
                .is_none_or(|value| row.destination_ip.as_ref() == Some(value))
            && self
                .protocol
                .as_ref()
                .is_none_or(|value| row.protocol.eq_ignore_ascii_case(value))
    }
}

fn decimal<T: std::str::FromStr>(text: &str, label: &str) -> Result<T, RpcError> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty() || digits.len() > 39 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RpcError::invalid(format!("invalid {label}")));
    }
    text.parse()
        .map_err(|_| RpcError::invalid(format!("invalid {label}")))
}

struct Scan {
    start: u64,
    next: u64,
    snapshot: u64,
    scan_end: u64,
    deadline: Option<Instant>,
    raw_bytes: usize,
}

impl Scan {
    fn new(after: Option<&str>, through: Option<&str>, packets: u64) -> Result<Self, RpcError> {
        let next = after
            .map(|id| decimal(id, "packet cursor"))
            .transpose()?
            .unwrap_or(0);
        let snapshot = through
            .map(|id| decimal(id, "snapshot endpoint"))
            .transpose()?
            .unwrap_or(packets);
        if next > snapshot || snapshot > packets {
            return Err(RpcError::invalid(
                "packet cursor is outside the available snapshot",
            ));
        }
        Ok(Self {
            start: next,
            next,
            snapshot,
            scan_end: next.saturating_add(MAX_SCAN_ROWS).min(snapshot),
            deadline: None,
            raw_bytes: 0,
        })
    }

    fn start_budget(&mut self) {
        self.deadline = Some(Instant::now() + SCAN_TIME_BUDGET);
    }

    fn can_continue(&self) -> bool {
        self.next < self.scan_end
            && self.raw_bytes < MAX_RAW_SCAN_BYTES
            && (self.next == self.start || self.deadline.is_none_or(|d| Instant::now() < d))
    }

    fn continuation(&self) -> Option<String> {
        (self.next < self.snapshot).then(|| self.next.to_string())
    }
}

fn rows(args: RowsArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let limit = bounded(args.limit, MAX_ROWS)?;
    let mut scan = Scan::new(
        args.after_id.as_deref(),
        args.through_id.as_deref(),
        session.packets,
    )?;
    let start = args
        .start_ns
        .as_deref()
        .map(|value| decimal(value, "start time"))
        .transpose()?
        .unwrap_or(i128::MIN);
    let end = args
        .end_ns
        .as_deref()
        .map(|value| decimal(value, "end time"))
        .transpose()?
        .unwrap_or(i128::MAX);
    validate_range(start, end)?;
    let filter = Filter::new(args.filter)?;
    let mut rows = Vec::with_capacity(limit);
    if scan.next < scan.snapshot {
        let mut reader = Reader::open_with_linktype(path, scan.snapshot, session.linktype)?;
        scan.start_budget();
        while rows.len() < limit && scan.can_continue() {
            let index = scan.next;
            scan.next += 1;
            let time = i128::from(reader.timestamp(index)?);
            if !(start..end).contains(&time) {
                continue;
            }
            let record = reader.packet(index)?;
            scan.raw_bytes += record.data.len();
            let (_, row) = decode_row(&record, session.linktype)?;
            if filter.matches(&row) {
                rows.push(row);
            }
        }
    }
    Ok(
        json!({"rows": rows, "next_after_id": scan.continuation(), "snapshot_last_id": scan.snapshot.to_string()}),
    )
}

fn buckets(args: BucketsArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let mut scan = Scan::new(
        args.after_id.as_deref(),
        args.through_id.as_deref(),
        session.packets,
    )?;
    let start = decimal::<i128>(&args.start_ns, "start time")?;
    let end = decimal::<i128>(&args.end_ns, "end time")?;
    let width = decimal::<i128>(&args.width_ns, "width")?;
    validate_range(start, end)?;
    if width <= 0 {
        return Err(RpcError::invalid("bucket width must be positive"));
    }
    let span = end
        .checked_sub(start)
        .ok_or_else(|| RpcError::invalid("bucket interval is too large"))?;
    let bucket_count = (span - 1) / width + 1;
    if bucket_count > MAX_BUCKETS as i128 {
        return Err(RpcError::invalid("too many time buckets"));
    }
    let filter = Filter::new(args.filter)?;
    let mut counts = vec![0u32; bucket_count as usize];
    if scan.next < scan.snapshot {
        let mut reader = Reader::open_with_linktype(path, scan.snapshot, session.linktype)?;
        scan.start_budget();
        while scan.can_continue() {
            let index = scan.next;
            scan.next += 1;
            let time = i128::from(reader.timestamp(index)?);
            if !(start..end).contains(&time) {
                continue;
            }
            if !filter.is_empty() {
                let record = reader.packet(index)?;
                scan.raw_bytes += record.data.len();
                let (_, row) = decode_row(&record, session.linktype)?;
                if !filter.matches(&row) {
                    continue;
                }
            }
            counts[((time - start) / width) as usize] += 1;
        }
    }
    let buckets: Vec<_> = counts
        .into_iter()
        .enumerate()
        .filter_map(|(index, count)| {
            (count > 0).then(
                || json!({"start_ns": (start + width * index as i128).to_string(), "count": count}),
            )
        })
        .collect();
    Ok(
        json!({"buckets": buckets, "next_after_id": scan.continuation(), "snapshot_last_id": scan.snapshot.to_string()}),
    )
}

struct RangeScanBudget {
    scanned: u64,
    raw_bytes: usize,
    deadline: Instant,
}

impl RangeScanBudget {
    fn new(started: Instant) -> Self {
        Self {
            scanned: 0,
            raw_bytes: 0,
            deadline: started + RANGE_TIME_BUDGET,
        }
    }

    fn can_continue(&self, now: &impl Fn() -> Instant) -> bool {
        // Allow the first entry even if the first index read takes the whole
        // slice. Every subsequent deadline check can return a newer cursor.
        self.scanned < MAX_RANGE_INDEX_ENTRIES && (self.scanned == 0 || now() < self.deadline)
    }

    fn page_limit(&self, available: u64) -> usize {
        available
            .min(MAX_RANGE_INDEX_ENTRIES - self.scanned)
            .min(RANGE_INDEX_PAGE as u64) as usize
    }

    fn can_decode(&self, captured_len: u32, now: &impl Fn() -> Instant) -> bool {
        // Reader rejects oversized records before reading a body. Let it report
        // a corrupt length on the first read instead of returning the same cursor.
        self.can_continue(now)
            && (self.raw_bytes == 0
                || self.raw_bytes.saturating_add(captured_len as usize) <= MAX_RANGE_RAW_BYTES)
    }
}

fn range_buckets(
    args: RangeBucketsArgs,
    path: &Path,
    session: &Session,
    now: impl Fn() -> Instant,
) -> Result<Value, RpcError> {
    let snapshot = range_snapshot(args.through_id.as_deref(), session.packets)?;
    let mut cursor = args
        .after_id
        .as_deref()
        .map(|id| decimal(id, "packet cursor"))
        .transpose()?
        .unwrap_or(0);
    if cursor > snapshot {
        return Err(RpcError::invalid(
            "packet cursor is outside the available snapshot",
        ));
    }
    let start = decimal::<i128>(&args.start_ns, "start time")?;
    let end = decimal::<i128>(&args.end_ns, "end time")?;
    let width = decimal::<i128>(&args.width_ns, "width")?;
    validate_range(start, end)?;
    if width <= 0 {
        return Err(RpcError::invalid("bucket width must be positive"));
    }
    let span = end
        .checked_sub(start)
        .ok_or_else(|| RpcError::invalid("bucket interval is too large"))?;
    let bucket_count = (span - 1) / width + 1;
    if bucket_count > MAX_BUCKETS as i128 {
        return Err(RpcError::invalid("too many time buckets"));
    }
    let include_protocols = args.include_protocols;
    let filter = Filter::new(args.filter)?;
    let raw_needed = include_protocols || !filter.is_empty();
    let mut counts = vec![0u64; bucket_count as usize];
    let mut protocol_counts = include_protocols
        .then(|| vec![std::collections::BTreeMap::<String, u64>::new(); bucket_count as usize]);
    let mut protocol_bytes = protocol_counts.clone();
    if cursor < snapshot {
        let mut reader = Reader::open_with_linktype(path, snapshot, session.linktype)?;
        let mut budget = RangeScanBudget::new(now());
        let mut page = IndexPage::new();
        'scan: while cursor < snapshot && budget.can_continue(&now) {
            let page_limit = budget.page_limit(snapshot - cursor);
            reader.index_page(cursor, page_limit, &mut page)?;
            if page.is_empty() {
                break;
            }
            let (page_min, page_max) = page.bounds().unwrap();
            if i128::from(page_max) >= start && i128::from(page_min) < end {
                if !raw_needed {
                    for timestamp in page.timestamps() {
                        let time = i128::from(timestamp);
                        if (start..end).contains(&time) {
                            let index = ((time - start) / width) as usize;
                            counts[index] = counts[index].checked_add(1).ok_or_else(|| {
                                RpcError::new("storage_error", "bucket count overflow")
                            })?;
                        }
                    }
                    cursor += page.len() as u64;
                    budget.scanned += page.len() as u64;
                    continue;
                }
                for indexed in page.iter() {
                    let time = i128::from(indexed.timestamp_ns);
                    if !(start..end).contains(&time) {
                        cursor += 1;
                        budget.scanned += 1;
                        continue;
                    }
                    if !budget.can_decode(indexed.captured_len, &now) {
                        break 'scan;
                    }
                    let record = reader.packet_from_index(indexed)?;
                    budget.raw_bytes += record.data.len();
                    let (protocol, row) = decode_row(&record, session.linktype)?;
                    if filter.matches(&row) {
                        let index = ((time - start) / width) as usize;
                        counts[index] = counts[index].checked_add(1).ok_or_else(|| {
                            RpcError::new("storage_error", "bucket count overflow")
                        })?;
                        if let Some(bytes) = &mut protocol_bytes {
                            let entry = bytes[index].entry(protocol.clone()).or_default();
                            *entry = entry
                                .checked_add(u64::from(record.original_len))
                                .ok_or_else(|| {
                                    RpcError::new("storage_error", "protocol volume overflow")
                                })?;
                        }
                        if let Some(protocol_counts) = &mut protocol_counts {
                            let count = protocol_counts[index].entry(protocol).or_default();
                            *count = count.checked_add(1).ok_or_else(|| {
                                RpcError::new("storage_error", "protocol count overflow")
                            })?;
                        }
                    }
                    cursor += 1;
                    budget.scanned += 1;
                }
            } else {
                cursor += page.len() as u64;
                budget.scanned += page.len() as u64;
            }
            if budget.raw_bytes >= MAX_RANGE_RAW_BYTES {
                break;
            }
        }
    }
    let buckets: Vec<_> = counts
        .into_iter()
        .enumerate()
        .filter_map(|(index, count)| {
            (count > 0).then(|| {
                let mut bucket = json!({"start_ns": (start + width * index as i128).to_string(), "count": count});
                if let Some(protocol_counts) = &protocol_counts {
                    bucket["protocol_counts"] = json!(protocol_counts[index]);
                    if let Some(bytes) = &protocol_bytes {
                        bucket["protocol_wire_bytes"] = json!(bytes[index]);
                    }
                }
                bucket
            })
        })
        .collect();
    Ok(json!({
        "buckets": buckets,
        "next_after_id": (cursor < snapshot).then(|| cursor.to_string()),
        "snapshot_last_id": snapshot.to_string(),
    }))
}

fn range_rows(
    args: RangeRowsArgs,
    path: &Path,
    session: &Session,
    now: impl Fn() -> Instant,
) -> Result<Value, RpcError> {
    let limit = bounded(args.limit, MAX_RANGE_ROWS)?;
    let snapshot = range_snapshot(args.through_id.as_deref(), session.packets)?;
    let mut before_id = args
        .before_id
        .as_deref()
        .map(|id| decimal(id, "packet cursor"))
        .transpose()?
        .unwrap_or_else(|| snapshot.saturating_add(1));
    if before_id == 0 || before_id > snapshot.saturating_add(1) {
        return Err(RpcError::invalid(
            "packet cursor is outside the available snapshot",
        ));
    }
    let start = decimal::<i128>(&args.start_ns, "start time")?;
    let end = decimal::<i128>(&args.end_ns, "end time")?;
    validate_range(start, end)?;
    let filter = Filter::new(args.filter)?;
    let mut rows = Vec::with_capacity(limit);
    if before_id > 1 && snapshot > 0 {
        let mut reader = Reader::open_with_linktype(path, snapshot, session.linktype)?;
        let mut budget = RangeScanBudget::new(now());
        let mut page = IndexPage::new();
        'scan: while before_id > 1 && budget.can_continue(&now) {
            let last_ordinal = before_id - 2;
            let aligned_start = (last_ordinal / RANGE_INDEX_PAGE as u64) * RANGE_INDEX_PAGE as u64;
            let page_len = budget.page_limit(last_ordinal - aligned_start + 1);
            let page_start = last_ordinal + 1 - page_len as u64;
            reader.index_page(page_start, page_len, &mut page)?;
            if page.is_empty() {
                break;
            }
            let (page_min, page_max) = page.bounds().unwrap();
            if i128::from(page_max) < start || i128::from(page_min) >= end {
                before_id = page_start + 1;
                budget.scanned += page.len() as u64;
                continue;
            }
            for indexed in page.iter().rev() {
                let time = i128::from(indexed.timestamp_ns);
                if (start..end).contains(&time) {
                    if !budget.can_decode(indexed.captured_len, &now) {
                        break 'scan;
                    }
                    let record = reader.packet_from_index(indexed)?;
                    budget.raw_bytes += record.data.len();
                    let (_, row) = decode_row(&record, session.linktype)?;
                    if filter.matches(&row) {
                        rows.push(row);
                    }
                }
                before_id = indexed.id + 1;
                budget.scanned += 1;
                if rows.len() >= limit {
                    break 'scan;
                }
            }
            if budget.raw_bytes >= MAX_RANGE_RAW_BYTES {
                break;
            }
        }
    }
    Ok(json!({
        "rows": rows,
        "next_before_id": (before_id > 1).then(|| before_id.to_string()),
        "snapshot_last_id": snapshot.to_string(),
    }))
}

fn range_snapshot(through: Option<&str>, packets: u64) -> Result<u64, RpcError> {
    let snapshot = through
        .map(|id| decimal(id, "snapshot endpoint"))
        .transpose()?
        .unwrap_or(packets);
    if snapshot > packets {
        return Err(RpcError::invalid(
            "snapshot endpoint is outside the available data",
        ));
    }
    Ok(snapshot)
}

fn validate_range(start: i128, end: i128) -> Result<(), RpcError> {
    if end <= start {
        return Err(RpcError::invalid("time range must have start < end"));
    }
    Ok(())
}

fn packet(args: PacketArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let id = decimal::<u64>(&args.packet_id, "packet ID")?;
    if id == 0 || id > session.packets {
        return Err(RpcError::new("not_found", "packet not found"));
    }
    packet_result(
        id,
        path,
        session.packets,
        None,
        session.linktype,
        &session.backend,
    )
}

fn packet_at(args: PacketAtArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let snapshot = range_snapshot(Some(&args.through_id), session.packets)?;
    let id = decimal::<u64>(&args.packet_id, "packet ID")?;
    if id == 0 || id > snapshot {
        return Err(RpcError::new("not_found", "packet not found in snapshot"));
    }
    packet_result(
        id,
        path,
        snapshot,
        Some(snapshot),
        session.linktype,
        &session.backend,
    )
}

fn packet_result(
    id: u64,
    path: &Path,
    count: u64,
    snapshot: Option<u64>,
    linktype: u32,
    backend: &str,
) -> Result<Value, RpcError> {
    let record = Reader::open_with_linktype(path, count, linktype)?.packet(id - 1)?;
    let (packet, row) = decode(record, linktype, backend)?;
    let fields: Vec<_> = packet
        .fields
        .iter()
        .take(MAX_FIELDS)
        .map(|field| {
            json!({
                "name": field.name,
                "offset": field.offset,
                "len": field.len,
                "hex": hex(field_bytes(&packet.data, field).unwrap_or_default()),
            })
        })
        .collect();
    let mut result = json!({
        "row": row, "raw_hex": hex(&packet.data), "fields": fields,
        "truncated_fields": packet.fields.len() > MAX_FIELDS
    });
    if let Some(snapshot) = snapshot {
        result["snapshot_last_id"] = json!(snapshot.to_string());
    }
    Ok(result)
}

/// Return original committed records in ordinal order. `after_id` is
/// an exclusive zero-based ordinal cursor; `through_id` is the exclusive fixed
/// snapshot count (matching rows/buckets). Returned `packet_id`s remain the
/// established one-based UI IDs. The byte guard includes JSON encoding and a
/// conservative allowance for the v1 response envelope and request ID.
fn frames(args: FramesArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let use_b64 = match args.encoding.as_deref() {
        None | Some("hex") => false,
        Some("b64") => true,
        Some(_) => return Err(RpcError::invalid("unsupported frame encoding")),
    };
    if let Some(cap) = args.max_bytes {
        if !(16..=65_535).contains(&cap) {
            return Err(RpcError::invalid("max_bytes must be within 16..=65535"));
        }
    }
    let response_limit = if use_b64 {
        crate::wire::MAX_RESPONSE
    } else {
        1024 * 1024
    };
    let limit = bounded(args.limit, MAX_FRAMES)?;
    let mut scan = Scan::new(
        args.after_id.as_deref(),
        args.through_id.as_deref(),
        session.packets,
    )?;
    let initial_cap = limit.min((scan.snapshot - scan.next).min(limit as u64) as usize);
    let mut frames = Vec::with_capacity(initial_cap);
    let mut encoded_bytes = 0usize;
    if scan.next < scan.snapshot {
        let mut reader = Reader::open_with_linktype(path, scan.snapshot, session.linktype)?;
        let mut page = IndexPage::new();
        let mut budget_hit = false;
        while frames.len() < limit && scan.next < scan.snapshot && !budget_hit {
            let page_limit = (limit - frames.len())
                .min((scan.snapshot - scan.next).min(RANGE_INDEX_PAGE as u64) as usize);
            reader.index_page(scan.next, page_limit, &mut page)?;
            if page.is_empty() {
                break;
            }
            for indexed in page.iter() {
                if frames.len() >= limit {
                    break;
                }
                let record = reader.packet_from_index(indexed)?;
                let slice = match args.max_bytes {
                    Some(cap) if cap < record.data.len() => &record.data[..cap],
                    _ => record.data.as_slice(),
                };
                let body_omitted = slice.len() < record.data.len();
                let payload = if use_b64 {
                    encode_b64(slice)
                } else {
                    hex(slice)
                };
                let meta_extra = record.meta.as_ref().map_or(0usize, |meta| {
                    let mut extra = 0usize;
                    if meta.pid.is_some() {
                        extra += 20;
                    }
                    if let Some(name) = meta.process_name.as_deref() {
                        extra += 20 + name.len() * 6;
                    }
                    if meta.direction.is_some() {
                        extra += 24;
                    }
                    extra
                });
                // Analytical upper bound for one serialized frame object; avoids
                // double JSON serialization while guaranteeing the v1 response limit.
                let frame_bytes = 160usize
                    .checked_add(payload.len())
                    .and_then(|n| n.checked_add(meta_extra))
                    .and_then(|n| n.checked_add(if body_omitted { 24 } else { 0 }))
                    .ok_or_else(|| {
                        RpcError::new("storage_error", "frames response size overflow")
                    })?;
                let next_encoded_bytes = encoded_bytes
                    .checked_add(frame_bytes)
                    .and_then(|bytes| bytes.checked_add(if frames.is_empty() { 0 } else { 1 }))
                    .ok_or_else(|| {
                        RpcError::new("storage_error", "frames response size overflow")
                    })?;
                // Reserve 512 bytes for result metadata, the v1 envelope, and request ID.
                if next_encoded_bytes
                    .checked_add(FRAME_RESPONSE_OVERHEAD)
                    .map_or(true, |bytes| bytes >= response_limit)
                {
                    budget_hit = true;
                    break;
                }
                let mut map = Map::with_capacity(
                    6 + usize::from(body_omitted) + if record.meta.is_some() { 3 } else { 0 },
                );
                map.insert(
                    "packet_id".into(),
                    Value::String((record.id + 1).to_string()),
                );
                map.insert(
                    "time_ns".into(),
                    Value::String(record.timestamp_ns.to_string()),
                );
                map.insert("linktype".into(), Value::from(session.linktype));
                map.insert("captured_len".into(), Value::from(slice.len()));
                map.insert("original_len".into(), Value::from(record.original_len));
                if use_b64 {
                    map.insert("raw_b64".into(), Value::String(payload));
                } else {
                    map.insert("raw_hex".into(), Value::String(payload));
                }
                if body_omitted {
                    map.insert("body_omitted".into(), Value::Bool(true));
                }
                if let Some(meta) = record.meta.as_ref() {
                    if let Some(pid) = meta.pid {
                        map.insert("pid".into(), Value::from(pid));
                    }
                    if let Some(name) = meta.process_name.as_deref() {
                        map.insert("process_name".into(), Value::String(name.to_owned()));
                    }
                    if let Some(direction) = meta.direction {
                        map.insert(
                            "direction".into(),
                            Value::String(direction_str(direction).to_owned()),
                        );
                    }
                }
                encoded_bytes = next_encoded_bytes;
                frames.push(Value::Object(map));
                scan.next = record.id + 1;
            }
        }
    }
    Ok(json!({
        "frames": frames,
        "next_after_id": (scan.next < scan.snapshot).then(|| scan.next.to_string()),
        "snapshot_last_id": scan.snapshot.to_string(),
        "committed_packets": session.packets.to_string(),
    }))
}

fn segment_file(path: &Path, id: u32, session: &Session) -> Result<(File, u64), RpcError> {
    if id == 0 || u64::from(id) > session.sealed_segments {
        return Err(RpcError::new("not_found", "sealed segment not found"));
    }
    Reader::open_with_linktype(path, session.packets, session.linktype)?
        .segment(u64::from(id) - 1)
        .map_err(Into::into)
}

fn segments(args: SegmentsArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let limit = bounded(args.limit, MAX_SEGMENTS)?;
    let after = args.after_segment.unwrap_or(0);
    let start = u64::from(after) + 1;
    let end = u64::from(after)
        .saturating_add(limit as u64)
        .min(session.sealed_segments);
    let mut segments = Vec::new();
    if start <= end {
        let reader = Reader::open_with_linktype(path, session.packets, session.linktype)?;
        for id in start..=end {
            let id = u32::try_from(id)
                .map_err(|_| RpcError::new("storage_error", "segment ID exceeds supported range"))?;
            let (_, bytes) = reader.segment(u64::from(id) - 1)?;
            segments.push(json!({"segment": id, "bytes": bytes.to_string(), "format": "pcap"}));
        }
    }
    let next = (end < session.sealed_segments).then_some(end);
    Ok(json!({"segments": segments, "next_after_segment": next}))
}

fn export_chunk(args: ChunkArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let binary = match args.encoding.as_deref() {
        None | Some("hex") => false,
        Some("b64") => true,
        _ => return Err(RpcError::invalid("unsupported chunk encoding")),
    };
    let limit = bounded(args.limit, if binary { MAX_B64_CHUNK } else { MAX_CHUNK })?;
    let offset = args
        .offset
        .as_deref()
        .map(|offset| decimal::<u64>(offset, "export offset"))
        .transpose()?
        .unwrap_or(0);
    let (mut file, length) = segment_file(path, args.segment, session)?;
    if offset > length {
        return Err(RpcError::invalid("export offset exceeds segment length"));
    }
    file.seek(SeekFrom::Start(offset))?;
    let count = (length - offset).min(limit as u64) as usize;
    let mut bytes = vec![0u8; count];
    file.read_exact(&mut bytes)?;
    let next = offset + count as u64;
    let mut result = json!({"offset": offset.to_string(), "next_offset": (next < length).then(|| next.to_string())});
    if binary {
        result["bytes_b64"] = Value::String(encode_b64(&bytes));
    } else {
        result["bytes_hex"] = Value::String(hex(&bytes));
    }
    Ok(result)
}

#[derive(Serialize)]
struct Row {
    packet_id: String,
    time_ns: String,
    linktype: u32,
    captured_len: usize,
    original_len: u32,
    protocol: String,
    summary: String,
    source_mac: Option<String>,
    destination_mac: Option<String>,
    source_ip: Option<String>,
    destination_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    direction: Option<&'static str>,
}

fn direction_str(direction: PacketDirection) -> &'static str {
    match direction {
        PacketDirection::Inbound => "inbound",
        PacketDirection::Outbound => "outbound",
    }
}

fn decode_row(record: &Record, linktype: u32) -> Result<(String, Row), RpcError> {
    if record.data.len() > record.original_len as usize {
        return Err(RpcError::new(
            "storage_error",
            "captured length exceeds original length",
        ));
    }
    let frame = decode_frame_summary(linktype, &record.data);
    let row = Row {
        packet_id: (record.id + 1).to_string(),
        time_ns: record.timestamp_ns.to_string(),
        linktype,
        captured_len: record.data.len(),
        original_len: record.original_len,
        protocol: frame.protocol.chars().take(64).collect(),
        summary: frame.summary.chars().take(256).collect(),
        source_mac: frame.source_mac,
        destination_mac: frame.destination_mac,
        source_ip: frame.source_ip,
        destination_ip: frame.destination_ip,
        pid: record.meta.as_ref().and_then(|meta| meta.pid),
        process_name: record
            .meta
            .as_ref()
            .and_then(|meta| meta.process_name.clone()),
        direction: record
            .meta
            .as_ref()
            .and_then(|meta| meta.direction)
            .map(direction_str),
    };
    Ok((frame.protocol, row))
}

fn decode(record: Record, linktype: u32, backend: &str) -> Result<(Packet, Row), RpcError> {
    let (_, row) = decode_row(&record, linktype)?;
    let mut capture = Capture::from_observations(
        vec![Observation {
            timestamp_ticks: Some(record.timestamp_ns),
            ticks_per_second: Some(1_000_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype,
            original_len: record.original_len,
            data: record.data,
        }],
        SourceMetadata {
            backend: backend.to_owned(),
            interface: None,
            clock: None,
        },
        StopReason::Completed,
        Knowledge::Unknown,
        Knowledge::Unknown,
    )
    .map_err(|error| RpcError::new("storage_error", error))?;
    let packet = capture
        .packets
        .pop()
        .ok_or_else(|| RpcError::new("storage_error", "decoded frame missing"))?;
    Ok((packet, row))
}

fn field_bytes<'a>(data: &'a [u8], field: &Field) -> Option<&'a [u8]> {
    data.get(field.offset..field.offset.checked_add(field.len)?)
}

fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(data.len() * 2);
    for &byte in data {
        out.push(DIGITS[(byte >> 4) as usize]);
        out.push(DIGITS[(byte & 0x0f) as usize]);
    }
    // SAFETY: DIGITS contains strictly ASCII bytes.
    unsafe { String::from_utf8_unchecked(out) }
}

pub(crate) fn encode_b64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut chunks = bytes.chunks_exact(3);
    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(TABLE[((n >> 12) & 0x3f) as usize]);
        out.push(TABLE[((n >> 6) & 0x3f) as usize]);
        out.push(TABLE[(n & 0x3f) as usize]);
    }
    match chunks.remainder() {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize]);
            out.push(TABLE[((n >> 12) & 0x3f) as usize]);
            out.push(b'=');
            out.push(b'=');
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize]);
            out.push(TABLE[((n >> 12) & 0x3f) as usize]);
            out.push(TABLE[((n >> 6) & 0x3f) as usize]);
            out.push(b'=');
        }
        _ => {}
    }
    // SAFETY: TABLE and '=' are strictly ASCII bytes.
    unsafe { String::from_utf8_unchecked(out) }
}

#[cfg(test)]
mod tests {
    use super::{range_buckets, range_rows, Scan, Session, SCAN_TIME_BUDGET};
    use crate::storage::Store;
    use serde_json::{json, Value};
    use std::{
        cell::Cell,
        fs,
        path::PathBuf,
        thread,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn scan_budget_starts_after_reader_open_and_always_advances_cursor() {
        let mut scan = Scan::new(Some("5"), Some("20"), 20).unwrap();
        // Simulate a slow Reader::open exceeding the 100 ms scan budget.
        thread::sleep(SCAN_TIME_BUDGET + Duration::from_millis(20));
        // Starting the scan budget after Reader::open grants the full budget.
        scan.start_budget();
        assert!(scan.can_continue());
        scan.next += 1;
        assert!(
            scan.can_continue(),
            "fresh budget after Reader::open must allow scanning past the first entry"
        );
        scan.next += 1;
        assert_eq!(scan.continuation().as_deref(), Some("7"));

        // Even if the deadline has already passed, at least one entry is scanned so
        // pagination never returns an unadvanced cursor.
        let mut expired = Scan::new(Some("10"), Some("20"), 20).unwrap();
        expired.deadline = Some(Instant::now() - Duration::from_millis(1));
        assert!(expired.can_continue());
        expired.next += 1;
        assert!(!expired.can_continue());
        assert_eq!(expired.continuation().as_deref(), Some("11"));
    }

    fn range_fixture(
        label: &str,
        frames: impl IntoIterator<Item = (u64, [u8; 64])>,
    ) -> (PathBuf, Session) {
        let dir = std::env::temp_dir().join(format!(
            "pa-query-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let mut store = Store::open(&dir, 10_000_000, 8_000_000).unwrap();
        for (timestamp, frame) in frames {
            store
                .append_buffered(timestamp, frame.len() as u32, &frame)
                .unwrap();
        }
        store.commit().unwrap();
        let session = serde_json::from_value(json!({
            "session_id":label, "interface":"fixture0", "state":"stopped", "started_ns":1,
            "packets":store.count(), "quota_bytes":10_000_000, "sealed_segments":0
        }))
        .unwrap();
        (dir, session)
    }

    fn clock_reaching_deadline(started: Instant) -> impl Fn() -> Instant {
        let first = Cell::new(true);
        move || {
            if first.replace(false) {
                started
            } else {
                started + Duration::from_millis(15)
            }
        }
    }

    #[test]
    fn range_index_slices_stop_exactly_at_entry_cap_and_resume_both_directions() {
        let (dir, session) = range_fixture(
            "range-cap",
            (1..=65_539).map(|id| {
                let time = match id {
                    2 => 3,
                    65_537 | 65_539 => 2,
                    _ => 1,
                };
                (time, [0; 64])
            }),
        );
        let started = Instant::now();
        let mut forward = json!({
            "session_id":"range-cap", "through_id":"65538",
            "start_ns":"2", "end_ns":"3", "width_ns":"1"
        });
        let mut reverse = json!({
            "session_id":"range-cap", "through_id":"65538", "start_ns":"3", "end_ns":"4"
        });
        let buckets = |args: Value| {
            range_buckets(
                serde_json::from_value(args).unwrap(),
                &dir,
                &session,
                || started,
            )
            .unwrap()
        };
        let rows = |args: Value| {
            range_rows(
                serde_json::from_value(args).unwrap(),
                &dir,
                &session,
                || started,
            )
            .unwrap()
        };

        let first = buckets(forward.clone());
        assert_eq!(first["buckets"], json!([]));
        assert_eq!(first["next_after_id"], "65536");
        forward["after_id"] = first["next_after_id"].clone();
        let last = buckets(forward.clone());
        assert_eq!(last["buckets"], json!([{"start_ns":"2", "count":1}]));
        assert!(last["next_after_id"].is_null());
        assert_eq!(last["snapshot_last_id"], "65538");

        let first = rows(reverse.clone());
        assert_eq!(first["rows"], json!([]));
        assert_eq!(first["next_before_id"], "3");
        reverse["before_id"] = first["next_before_id"].clone();
        let last = rows(reverse.clone());
        assert_eq!(last["rows"].as_array().unwrap().len(), 1);
        assert_eq!(last["rows"][0]["packet_id"], "2");
        assert!(last["next_before_id"].is_null());
        assert_eq!(last["snapshot_last_id"], "65538");

        // Expiration after an index-only page still advances the cursor.
        forward["after_id"] = json!("0");
        reverse["before_id"] = json!("65539");
        let first = range_buckets(
            serde_json::from_value(forward).unwrap(),
            &dir,
            &session,
            clock_reaching_deadline(started),
        )
        .unwrap();
        assert_eq!(first["buckets"], json!([]));
        assert_eq!(first["next_after_id"], "256");
        let first = range_rows(
            serde_json::from_value(reverse).unwrap(),
            &dir,
            &session,
            clock_reaching_deadline(started),
        )
        .unwrap();
        assert_eq!(first["rows"], json!([]));
        assert_eq!(first["next_before_id"], "65537");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn range_deadline_between_body_decodes_preserves_the_unconsumed_packet() {
        let mut matching_frame = [0; 64];
        matching_frame[6..12].fill(1);
        let (dir, session) = range_fixture(
            "range-time",
            [(1, [0; 64]), (1, matching_frame), (1, [0; 64])],
        );
        let started = Instant::now();
        let mut forward = json!({
            "session_id":"range-time", "through_id":"3", "start_ns":"1", "end_ns":"2",
            "width_ns":"1", "filter":{"source_mac":"01:01:01:01:01:01"}
        });
        let mut reverse = forward.clone();
        reverse.as_object_mut().unwrap().remove("width_ns");

        let first = range_buckets(
            serde_json::from_value(forward.clone()).unwrap(),
            &dir,
            &session,
            clock_reaching_deadline(started),
        )
        .unwrap();
        assert_eq!(first["buckets"], json!([]));
        assert_eq!(first["next_after_id"], "1");
        forward["after_id"] = first["next_after_id"].clone();
        let last = range_buckets(
            serde_json::from_value(forward).unwrap(),
            &dir,
            &session,
            || started,
        )
        .unwrap();
        assert_eq!(last["buckets"], json!([{"start_ns":"1", "count":1}]));
        assert!(last["next_after_id"].is_null());

        let first = range_rows(
            serde_json::from_value(reverse.clone()).unwrap(),
            &dir,
            &session,
            clock_reaching_deadline(started),
        )
        .unwrap();
        assert_eq!(first["rows"], json!([]));
        assert_eq!(first["next_before_id"], "3");
        reverse["before_id"] = first["next_before_id"].clone();
        let last = range_rows(
            serde_json::from_value(reverse).unwrap(),
            &dir,
            &session,
            || started,
        )
        .unwrap();
        assert_eq!(last["rows"].as_array().unwrap().len(), 1);
        assert_eq!(last["rows"][0]["packet_id"], "2");
        assert!(last["next_before_id"].is_null());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn frames_and_packet_attach_optional_meta_fields_only_when_present() {
        use super::{frames, packet_result, FramesArgs};
        use crate::storage::{FrameMeta, Store};
        use protocol_analyzer_core::PacketDirection;
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };

        let dir = std::env::temp_dir().join(format!(
            "pa-query-meta-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let mut store = Store::open(&dir, 4096, 1024).unwrap();
        let raw = [0u8; 14];
        store
            .append_buffered_with_meta(
                1_000,
                14,
                &raw,
                Some(FrameMeta {
                    pid: Some(4321),
                    process_name: Some("curl".into()),
                    direction: Some(PacketDirection::Outbound),
                }),
            )
            .unwrap();
        store
            .append_buffered_with_meta(2_000, 14, &raw, None)
            .unwrap();
        store
            .append_buffered_with_meta(
                3_000,
                14,
                &raw,
                Some(FrameMeta {
                    pid: None,
                    process_name: None,
                    direction: Some(PacketDirection::Inbound),
                }),
            )
            .unwrap();
        store.commit().unwrap();
        let session: crate::service::Session = serde_json::from_value(serde_json::json!({
            "session_id": "meta-test",
            "interface": "eth0",
            "state": "stopped",
            "stop_reason": "requested",
            "message": null,
            "started_ns": 1,
            "ended_ns": 2,
            "first_ns": 1000,
            "last_ns": 3000,
            "packets": 3,
            "truncated": 0,
            "kernel_dropped": 0,
            "observed_uncommitted": 0,
            "kernel_buffer_bytes": null,
            "used_bytes": store.used_bytes(),
            "recovery_state": null,
            "quota_bytes": 4096,
            "sealed_segments": 1,
        }))
        .unwrap();

        let batch = frames(
            FramesArgs {
                _session_id: "meta-test".into(),
                after_id: None,
                through_id: None,
                limit: Some(10),
                encoding: None,
                max_bytes: None,
            },
            &dir,
            &session,
        )
        .unwrap();
        let list = batch["frames"].as_array().unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(batch["committed_packets"], "3");
        assert_eq!(list[0]["pid"], 4321);
        assert_eq!(list[0]["process_name"], "curl");
        assert_eq!(list[0]["direction"], "outbound");
        assert!(list[1].get("pid").is_none());
        assert!(list[1].get("process_name").is_none());
        assert!(list[1].get("direction").is_none());
        assert!(list[2].get("pid").is_none());
        assert!(list[2].get("process_name").is_none());
        assert_eq!(list[2]["direction"], "inbound");

        let pkt1 = packet_result(1, &dir, 3, Some(3), 1, "linux-af-packet").unwrap();
        assert_eq!(pkt1["row"]["pid"], 4321);
        assert_eq!(pkt1["row"]["process_name"], "curl");
        assert_eq!(pkt1["row"]["direction"], "outbound");
        let pkt2 = packet_result(2, &dir, 3, None, 1, "linux-af-packet").unwrap();
        assert!(pkt2["row"].get("pid").is_none());
        assert!(pkt2["row"].get("process_name").is_none());
        assert!(pkt2["row"].get("direction").is_none());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn frames_b64_encoding_roundtrip_invalid_encoding_and_committed_packets_piggyback() {
        use super::{encode_b64, frames, FramesArgs};
        use crate::storage::Store;
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };

        // RFC 4648 Section 10 test vectors.
        assert_eq!(encode_b64(b""), "");
        assert_eq!(encode_b64(b"f"), "Zg==");
        assert_eq!(encode_b64(b"fo"), "Zm8=");
        assert_eq!(encode_b64(b"foo"), "Zm9v");
        assert_eq!(encode_b64(b"foob"), "Zm9vYg==");
        assert_eq!(encode_b64(b"fooba"), "Zm9vYmE=");
        assert_eq!(encode_b64(b"foobar"), "Zm9vYmFy");

        let dir = std::env::temp_dir().join(format!(
            "pa-query-b64-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let mut store = Store::open_with_linktype(&dir, 8192, 2048, 101).unwrap();
        let samples: &[&[u8]] = &[b"f", b"fo", b"foo", b"\x00\xff\x80\x7f\x45"];
        for (idx, payload) in samples.iter().enumerate() {
            store
                .append(10_000 + idx as u64, payload.len() as u32, payload)
                .unwrap();
        }
        let session: crate::service::Session = serde_json::from_value(serde_json::json!({
            "session_id": "b64-test",
            "interface": "raw:192.168.100.200",
            "linktype": 101,
            "backend": "windows-raw-ip",
            "state": "running",
            "stop_reason": null,
            "message": null,
            "started_ns": 1,
            "ended_ns": null,
            "first_ns": 10000,
            "last_ns": 10003,
            "packets": 4,
            "truncated": 0,
            "kernel_dropped": null,
            "observed_uncommitted": 0,
            "kernel_buffer_bytes": null,
            "used_bytes": store.used_bytes(),
            "recovery_state": null,
            "quota_bytes": 8192,
            "sealed_segments": 1,
        }))
        .unwrap();

        // b64 encoding emits raw_b64 (never raw_hex), preserves linktype, and piggybacks committed_packets.
        let batch = frames(
            FramesArgs {
                _session_id: "b64-test".into(),
                after_id: None,
                through_id: Some("2".into()),
                limit: Some(10),
                encoding: Some("b64".into()),
                max_bytes: None,
            },
            &dir,
            &session,
        )
        .unwrap();
        assert_eq!(batch["snapshot_last_id"], "2");
        assert_eq!(batch["committed_packets"], "4");
        let list = batch["frames"].as_array().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0]["linktype"], 101);
        assert_eq!(list[0]["raw_b64"], "Zg==");
        assert!(list[0].get("raw_hex").is_none());
        assert_eq!(list[1]["raw_b64"], "Zm8=");
        assert!(list[1].get("raw_hex").is_none());

        // Full b64 roundtrip on all 4 frames.
        let all = frames(
            FramesArgs {
                _session_id: "b64-test".into(),
                after_id: None,
                through_id: None,
                limit: Some(10),
                encoding: Some("b64".into()),
                max_bytes: None,
            },
            &dir,
            &session,
        )
        .unwrap();
        let all_list = all["frames"].as_array().unwrap();
        assert_eq!(all_list.len(), 4);
        assert_eq!(all_list[2]["raw_b64"], "Zm9v");
        assert_eq!(all_list[3]["raw_b64"], "AP+Af0U=");

        // Explicit "hex" remains backward compatible.
        let hex_batch = frames(
            FramesArgs {
                _session_id: "b64-test".into(),
                after_id: Some("3".into()),
                through_id: None,
                limit: Some(10),
                encoding: Some("hex".into()),
                max_bytes: None,
            },
            &dir,
            &session,
        )
        .unwrap();
        assert_eq!(hex_batch["frames"][0]["raw_hex"], "00ff807f45");
        assert!(hex_batch["frames"][0].get("raw_b64").is_none());
        assert_eq!(hex_batch["committed_packets"], "4");

        // Unsupported encoding is rejected with invalid_request.
        let err = frames(
            FramesArgs {
                _session_id: "b64-test".into(),
                after_id: None,
                through_id: None,
                limit: Some(10),
                encoding: Some("zstd".into()),
                max_bytes: None,
            },
            &dir,
            &session,
        )
        .unwrap_err();
        assert_eq!(err.code, "invalid_request");

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn frames_max_bytes_slices_large_packets_preserves_small_and_rejects_invalid_bounds() {
        use super::{encode_b64, frames, hex, packet_result, FramesArgs};
        use crate::storage::Store;
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };

        let dir = std::env::temp_dir().join(format!(
            "pa-query-head-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let mut store = Store::open(&dir, 16_384, 4_096).unwrap();
        let large: Vec<u8> = (0..500usize).map(|i| (i & 0xff) as u8).collect();
        let small: Vec<u8> = (0..40usize)
            .map(|i| (0xa0u8).wrapping_add(i as u8))
            .collect();
        store.append(1_000, 500, &large).unwrap();
        store.append(2_000, 40, &small).unwrap();

        let session: crate::service::Session = serde_json::from_value(serde_json::json!({
            "session_id": "head-test",
            "interface": "eth0",
            "state": "stopped",
            "stop_reason": "requested",
            "message": null,
            "started_ns": 1,
            "ended_ns": 2,
            "first_ns": 1000,
            "last_ns": 2000,
            "packets": 2,
            "truncated": 0,
            "kernel_dropped": 0,
            "observed_uncommitted": 0,
            "kernel_buffer_bytes": null,
            "used_bytes": store.used_bytes(),
            "recovery_state": null,
            "quota_bytes": 16_384,
            "sealed_segments": 1,
        }))
        .unwrap();

        let batch = frames(
            FramesArgs {
                _session_id: "head-test".into(),
                after_id: None,
                through_id: None,
                limit: Some(10),
                encoding: Some("b64".into()),
                max_bytes: Some(64),
            },
            &dir,
            &session,
        )
        .unwrap();
        let list = batch["frames"].as_array().unwrap();
        assert_eq!(list.len(), 2);

        // 500-byte packet is sliced to 64 bytes with body_omitted=true and original_len=500.
        assert_eq!(list[0]["captured_len"], 64);
        assert_eq!(list[0]["original_len"], 500);
        assert_eq!(list[0]["body_omitted"], true);
        assert_eq!(list[0]["raw_b64"], encode_b64(&large[..64]));
        assert!(list[0].get("raw_hex").is_none());

        // 40-byte packet fits within 64 bytes and omits the body_omitted field.
        assert_eq!(list[1]["captured_len"], 40);
        assert_eq!(list[1]["original_len"], 40);
        assert!(list[1].get("body_omitted").is_none());
        assert_eq!(list[1]["raw_b64"], encode_b64(&small));

        // Full packet lookup still returns complete untruncated raw_hex.
        let full = packet_result(1, &dir, 2, None, 1, "linux-af-packet").unwrap();
        assert_eq!(full["raw_hex"], hex(&large));

        // Invalid max_bytes values are rejected with invalid_request.
        for bad in [0usize, 15, 65_536] {
            let err = frames(
                FramesArgs {
                    _session_id: "head-test".into(),
                    after_id: None,
                    through_id: None,
                    limit: Some(10),
                    encoding: Some("b64".into()),
                    max_bytes: Some(bad),
                },
                &dir,
                &session,
            )
            .unwrap_err();
            assert_eq!(err.code, "invalid_request");
            assert_eq!(err.message, "max_bytes must be within 16..=65535");
        }

        fs::remove_dir_all(dir).unwrap();
    }
}
