//! Bounded, ordered reader for the shared analyzer. Committed raw records
//! cross this boundary with optional remote process attribution and packet
//! direction when supplied by the agent; no loss count is inferred.
use super::{
    transport::{Client, Error, Profile},
    unsigned,
};
use crate::source::PreparedLiveBatch;
use eframe::egui;
use protocol_analyzer_core::{
    pktap::{ProcessAttribution, ProcessIdentity},
    Observation, ObservedFrame, PacketDirection, SourceMetadata,
};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc,
    },
    thread,
    time::Duration,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceId {
    pub host: String,
    pub profile: &'static str,
    pub profile_id: String,
    pub generation: Option<String>,
    pub started_ns: Option<u64>,
    pub session: String,
    pub interface: String,
}
impl SourceId {
    pub fn metadata(&self) -> SourceMetadata {
        SourceMetadata {
            backend: format!("远端 {} / {} / {}", self.host, self.profile, self.session),
            interface: Some(self.interface.clone()),
            clock: Some("远端采集时钟（纳秒）".into()),
        }
    }
}

pub struct Batch {
    pub source: SourceId,
    /// One-based inclusive IDs; committed analyzer indices must be start - 1..end.
    pub start: u64,
    pub end: u64,
    pub snapshot: u64,
    pub header_only: bool,
    pub body_omitted: Vec<bool>,
    pub prepared: PreparedLiveBatch,
}

/// One analyzer commit with the original feed acknowledgements in arrival order.
#[allow(dead_code, reason = "Wave 2 remote feed drain integration")]
pub struct CoalescedFeedBatch {
    pub batch: Batch,
    pub ack_ends: Vec<u64>,
}

const MAX_COMMIT_FRAMES: usize = 8_192;
const MAX_COMMIT_RAW_BYTES: usize = 4 * 1024 * 1024;

impl Batch {
    fn validate(&self) -> Result<(), String> {
        let frames = self.prepared.frame_count();
        let interval_len = self
            .end
            .checked_sub(self.start)
            .and_then(|n| n.checked_add(1));
        if self.start == 0
            || self.end > self.snapshot
            || interval_len != Some(frames as u64)
            || self.body_omitted.len() != frames
        {
            return Err("远端批次帧序号、快照或帧体省略标记不一致".into());
        }
        Ok(())
    }
}

/// Drain the contiguous prefix of already-ready batches that fits one commit.
/// The first batch beyond a source, range, or size boundary stays queued.
/// On error the queue is untouched. ACK `ack_ends` in order after commit succeeds.
#[allow(dead_code, reason = "Wave 2 remote feed drain integration")]
pub fn coalesce_ready_batches(
    ready: &mut VecDeque<Box<Batch>>,
) -> Result<Option<CoalescedFeedBatch>, String> {
    let Some(first) = ready.front() else {
        return Ok(None);
    };
    first.validate()?;
    let mut frames = first.prepared.frame_count();
    let mut raw_bytes = first.prepared.raw_bytes();
    if frames > MAX_COMMIT_FRAMES || raw_bytes > MAX_COMMIT_RAW_BYTES {
        return Err("单个远端批次超出提交上限".into());
    }

    // The wire interval is one-based and inclusive. As half-open ranges,
    // batches cover start - 1..end and meet at the previous end cursor.
    let mut end = first.end;
    let mut count = 1;
    for next in ready.iter().skip(1) {
        if next.source != first.source || end.checked_add(1) != Some(next.start) {
            break;
        }
        next.validate()?;
        if next.prepared.frame_count() > MAX_COMMIT_FRAMES - frames
            || next.prepared.raw_bytes() > MAX_COMMIT_RAW_BYTES - raw_bytes
        {
            break;
        }
        frames += next.prepared.frame_count();
        raw_bytes += next.prepared.raw_bytes();
        end = next.end;
        count += 1;
    }

    let mut batch = *ready.pop_front().unwrap();
    let mut ack_ends = Vec::with_capacity(count);
    ack_ends.push(batch.end);
    for _ in 1..count {
        let mut next = ready.pop_front().unwrap();
        ack_ends.push(next.end);
        batch.end = next.end;
        batch.snapshot = batch.snapshot.max(next.snapshot);
        batch.header_only |= next.header_only;
        batch.body_omitted.append(&mut next.body_omitted);
        batch.prepared.append(next.prepared);
    }
    Ok(Some(CoalescedFeedBatch { batch, ack_ends }))
}

pub enum Update {
    Batch(Box<Batch>),
    Error(String),
}
enum Command {
    Commit { end: u64, success: bool },
    Wake,
    Stop,
}

const MAX_OUTSTANDING: usize = 4;

/// Four bounded batches at most, including the one being fetched or prepared.
pub struct RemoteFeed {
    commands: mpsc::SyncSender<Command>,
    count: Arc<AtomicU64>,
    wake_queued: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    updates: mpsc::Receiver<Update>,
    errors: mpsc::Receiver<String>,
}

struct FetchedBatch {
    start: u64,
    end: u64,
    snapshot: u64,
    header_only: bool,
    values: Vec<Value>,
}

impl RemoteFeed {
    pub(super) fn start(
        id: SourceId,
        profile: Profile,
        committed: u64,
        resume_after: u64,
        limit: usize,
        use_b64: bool,
        max_bytes: Option<usize>,
        ctx: egui::Context,
    ) -> Result<Self, String> {
        let (commands, rx) = mpsc::sync_channel(MAX_OUTSTANDING + 1);
        let count_shared = Arc::new(AtomicU64::new(committed));
        let worker_count = Arc::clone(&count_shared);
        let wake_queued = Arc::new(AtomicBool::new(false));
        let worker_wake = Arc::clone(&wake_queued);
        let stop = Arc::new(AtomicBool::new(false));
        let fetch_stop = Arc::clone(&stop);
        let decode_stop = Arc::clone(&stop);
        let (raw_tx, raw_rx) = mpsc::sync_channel::<FetchedBatch>(MAX_OUTSTANDING);
        let (tx, updates) = mpsc::sync_channel(MAX_OUTSTANDING);
        let (error_tx, errors) = mpsc::sync_channel(1);
        let decode_error_tx = error_tx.clone();
        let decode_id = id.clone();
        let decode_ctx = ctx.clone();

        thread::Builder::new()
            .name("remote-analyzer-decode".into())
            .spawn(move || {
                if let Err(error) = run_decoder(&decode_id, &decode_stop, &raw_rx, &tx, &decode_ctx)
                {
                    decode_stop.store(true, Ordering::Release);
                    let _ = decode_error_tx.try_send(error);
                    decode_ctx.request_repaint();
                }
            })
            .map_err(|e| e.to_string())?;

        thread::Builder::new()
            .name("remote-analyzer-fetch".into())
            .spawn(move || {
                if let Err(error) = run_fetcher(
                    &id,
                    profile,
                    resume_after,
                    limit,
                    use_b64,
                    max_bytes,
                    &worker_count,
                    &worker_wake,
                    &fetch_stop,
                    &rx,
                    &raw_tx,
                ) {
                    fetch_stop.store(true, Ordering::Release);
                    let _ = error_tx.try_send(error);
                    ctx.request_repaint();
                }
            })
            .map_err(|e| {
                stop.store(true, Ordering::Release);
                e.to_string()
            })?;

        Ok(Self {
            commands,
            count: count_shared,
            wake_queued,
            stop,
            updates,
            errors,
        })
    }
    pub fn update_count(&self, count: u64) {
        if self.count.fetch_max(count, Ordering::AcqRel) < count
            && !self.wake_queued.swap(true, Ordering::AcqRel)
            && self.commands.try_send(Command::Wake).is_err()
        {
            self.wake_queued.store(false, Ordering::Release);
        }
    }
    pub fn take_update(&self) -> Option<Update> {
        // Independent error channel prevents an error from disappearing behind
        // a full batch queue. An error supersedes any speculative batch.
        self.errors
            .try_recv()
            .ok()
            .map(Update::Error)
            .or_else(|| self.updates.try_recv().ok())
    }
    /// Acknowledgement must identify the oldest committed batch exactly.
    pub fn commit(&self, end: u64, success: bool) -> Result<(), String> {
        self.commands
            .try_send(Command::Commit { end, success })
            .map_err(|_| "远端提交确认队列不可用".to_owned())
    }
}
impl Drop for RemoteFeed {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.commands.try_send(Command::Stop);
    }
}

/// Pending tracks all published but not yet confirmed batches. A fetch only
/// starts when it will fit in the bounded batch budget.
struct Window {
    read: u64,
    confirmed: u64,
    pending: VecDeque<u64>,
}
impl Window {
    fn new(resume_after: u64) -> Self {
        Self {
            read: resume_after,
            confirmed: resume_after,
            pending: VecDeque::new(),
        }
    }
    fn can_fetch(&self, count: u64) -> Result<bool, String> {
        if count < self.read {
            return Err("远端已提交帧数回退，读取已停止".into());
        }
        Ok(self.read < count && self.pending.len() < MAX_OUTSTANDING)
    }
    fn publish(&mut self, end: u64) -> Result<(), String> {
        if self.pending.len() >= MAX_OUTSTANDING || end <= self.read {
            return Err("远端读取批次超出窗口或序号无效".into());
        }
        self.read = end;
        self.pending.push_back(end);
        Ok(())
    }
    fn command(&mut self, command: Command, wake_queued: &AtomicBool) -> Result<bool, String> {
        match command {
            Command::Stop => Ok(false),
            Command::Wake => {
                wake_queued.store(false, Ordering::Release);
                Ok(true)
            }
            Command::Commit { end, success } => {
                if self.pending.front().copied() != Some(end) {
                    return Err("远端提交确认序号不连续".into());
                }
                if !success {
                    return Err("分析视图提交帧失败，远端读取已停止".into());
                }
                self.pending.pop_front();
                self.confirmed = end;
                Ok(true)
            }
        }
    }
}

fn build_frames_request(
    session_id: &str,
    after_id: u64,
    through_id: u64,
    limit: usize,
    use_b64: bool,
    max_bytes: Option<usize>,
) -> Value {
    let mut request = json!({
        "v": 1,
        "id": "feed",
        "op": "frames",
        "session_id": session_id,
        "after_id": after_id.to_string(),
        "through_id": through_id.to_string(),
        "limit": limit,
    });
    if use_b64 {
        request["encoding"] = json!("b64");
    }
    if let Some(cap) = max_bytes {
        request["max_bytes"] = json!(cap);
    }
    request
}

#[allow(clippy::too_many_arguments)]
fn run_fetcher(
    id: &SourceId,
    profile: Profile,
    resume_after: u64,
    limit: usize,
    use_b64: bool,
    max_bytes: Option<usize>,
    count_shared: &AtomicU64,
    wake_queued: &AtomicBool,
    stop: &AtomicBool,
    commands: &mpsc::Receiver<Command>,
    raw_tx: &mpsc::SyncSender<FetchedBatch>,
) -> Result<(), String> {
    let client = Client::new(id.host.clone(), profile).map_err(|e| e.to_string())?;
    let mut window = Window::new(resume_after);
    let mut batch_supported = true;
    let mut busy_retries = 0u8;
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        loop {
            match commands.try_recv() {
                Ok(command) => {
                    if !window.command(command, wake_queued)? {
                        return Ok(());
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
        let count = count_shared.load(Ordering::Acquire);
        if !window.can_fetch(count)? {
            match commands.recv_timeout(Duration::from_millis(120)) {
                Ok(command) => {
                    if !window.command(command, wake_queued)? {
                        return Ok(());
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            continue;
        }
        let start = window.read + 1; // read < count
        let mut request = if batch_supported {
            build_frames_request(&id.session, window.read, count, limit, use_b64, max_bytes)
        } else {
            json!({"v":1,"id":"feed","op":"packet","session_id":id.session,"packet_id":start.to_string()})
        };
        if let Some(generation) = &id.generation {
            request["generation"] = json!(generation);
            if !batch_supported {
                request["op"] = json!("packet_at_v2");
                request["through_id"] = json!(count.to_string());
            }
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        client
            .submit(request, reply_tx, || {})
            .map_err(|e| e.to_string())?;
        let reply = loop {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            loop {
                match commands.try_recv() {
                    Ok(command) => {
                        if !window.command(command, wake_queued)? {
                            return Ok(());
                        }
                    }
                    Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
                    Err(mpsc::TryRecvError::Empty) => break,
                }
            }
            match reply_rx.recv_timeout(Duration::from_millis(50)) {
                Ok(reply) => break reply,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("远端读取线程已退出".into())
                }
            }
        };
        let mut reply = match reply {
            Ok(value) => {
                busy_retries = 0;
                value
            }
            Err(Error::Remote { code, .. }) if code == "busy" && busy_retries < 12 => {
                busy_retries += 1;
                match commands.recv_timeout(Duration::from_millis(40)) {
                    Ok(command) => {
                        if !window.command(command, wake_queued)? {
                            return Ok(());
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
                continue;
            }
            Err(Error::Remote { code, .. }) if batch_supported && code == "unsupported" => {
                batch_supported = false;
                continue;
            }
            Err(error) => return Err(error.to_string()),
        };
        if id
            .generation
            .as_deref()
            .is_some_and(|g| reply["generation"].as_str() != Some(g))
        {
            return Err("远端录制身份不匹配".into());
        }
        let mut snapshot = count;
        let values: Vec<Value> = if batch_supported {
            if unsigned(&reply["snapshot_last_id"]) != Some(count) {
                return Err("远端帧快照不匹配".into());
            }
            reply
                .get_mut("frames")
                .and_then(Value::as_array_mut)
                .filter(|v| !v.is_empty() && v.len() <= limit)
                .map(std::mem::take)
                .ok_or("远端帧批次为空或格式错误")?
        } else {
            let mut row = reply.get_mut("row").map(Value::take).ok_or("远端帧缺失")?;
            if !row.is_object() {
                return Err("远端帧格式错误".into());
            }
            row["raw_hex"] = reply
                .get_mut("raw_hex")
                .map(Value::take)
                .unwrap_or(Value::Null);
            vec![row]
        };
        let end = window
            .read
            .checked_add(u64::try_from(values.len()).map_err(|_| "帧序号溢出")?)
            .ok_or("帧序号溢出")?;
        if end > count {
            return Err("远端帧超出已提交范围".into());
        }
        if batch_supported {
            let next = &reply["next_after_id"];
            if (end < count && unsigned(next) != Some(end)) || (end == count && !next.is_null()) {
                return Err("远端帧续读位置不连续".into());
            }
            if let Some(value) = reply.get("committed_packets") {
                snapshot = unsigned(value)
                    .filter(|n| *n >= count)
                    .ok_or("远端已提交帧数无效")?;
                count_shared.fetch_max(snapshot, Ordering::AcqRel);
            }
        }
        window.publish(end)?;
        match raw_tx.try_send(FetchedBatch {
            start,
            end,
            snapshot,
            header_only: batch_supported && max_bytes.is_some(),
            values,
        }) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Disconnected(_)) => return Ok(()),
            Err(mpsc::TrySendError::Full(_)) => return Err("远端解码队列不可用".into()),
        }
    }
}

fn run_decoder(
    id: &SourceId,
    stop: &AtomicBool,
    raw_rx: &mpsc::Receiver<FetchedBatch>,
    updates: &mpsc::SyncSender<Update>,
    ctx: &egui::Context,
) -> Result<(), String> {
    while let Ok(batch) = raw_rx.recv() {
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut frames = Vec::with_capacity(batch.values.len());
        let mut body_omitted = Vec::with_capacity(batch.values.len());
        for (offset, value) in batch.values.iter().enumerate() {
            body_omitted.push(value["body_omitted"] == true);
            frames.push(parse_frame(value, batch.start + offset as u64)?);
        }
        let prepared = PreparedLiveBatch::evidenced(id.metadata(), frames)?;
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        match updates.try_send(Update::Batch(Box::new(Batch {
            source: id.clone(),
            start: batch.start,
            end: batch.end,
            snapshot: batch.snapshot,
            header_only: batch.header_only || body_omitted.contains(&true),
            body_omitted,
            prepared,
        }))) {
            Ok(()) => ctx.request_repaint(),
            Err(mpsc::TrySendError::Disconnected(_)) => return Ok(()),
            Err(mpsc::TrySendError::Full(_)) => return Err("远端读取队列不可用".into()),
        }
    }
    Ok(())
}

const B64_LUT: [u8; 256] = {
    let mut lut = [0xFFu8; 256];
    let mut i = 0u8;
    while i < 26 {
        lut[(b'A' + i) as usize] = i;
        lut[(b'a' + i) as usize] = i + 26;
        i += 1;
    }
    let mut d = 0u8;
    while d < 10 {
        lut[(b'0' + d) as usize] = d + 52;
        d += 1;
    }
    lut[b'+' as usize] = 62;
    lut[b'/' as usize] = 63;
    lut
};

const HEX_LUT: [u8; 256] = {
    let mut lut = [0xFFu8; 256];
    let mut i = 0u8;
    while i < 10 {
        lut[(b'0' + i) as usize] = i;
        i += 1;
    }
    let mut j = 0u8;
    while j < 6 {
        lut[(b'a' + j) as usize] = 10 + j;
        lut[(b'A' + j) as usize] = 10 + j;
        j += 1;
    }
    lut
};

pub(super) fn decode_b64(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err("远端原始帧 Base64 长度无效".into());
    }
    let pad = if bytes[bytes.len() - 1] == b'=' {
        if bytes[bytes.len() - 2] == b'=' {
            2
        } else {
            1
        }
    } else {
        0
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 - pad);
    let full_end = if pad > 0 {
        bytes.len() - 4
    } else {
        bytes.len()
    };
    for chunk in bytes[..full_end].chunks_exact(4) {
        let (a, b, c, d) = (
            B64_LUT[chunk[0] as usize],
            B64_LUT[chunk[1] as usize],
            B64_LUT[chunk[2] as usize],
            B64_LUT[chunk[3] as usize],
        );
        if (a | b | c | d) & 0x80 != 0 {
            return Err("远端原始帧 Base64 内容无效".into());
        }
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
    }
    if pad > 0 {
        let tail = &bytes[full_end..];
        let a = B64_LUT[tail[0] as usize];
        let b = B64_LUT[tail[1] as usize];
        if (a | b) & 0x80 != 0 {
            return Err("远端原始帧 Base64 内容无效".into());
        }
        if pad == 2 {
            if b & 0x0F != 0 {
                return Err("远端原始帧 Base64 填充位无效".into());
            }
            out.push((a << 2) | (b >> 4));
        } else {
            let c = B64_LUT[tail[2] as usize];
            if c & 0x80 != 0 || c & 0x03 != 0 {
                return Err("远端原始帧 Base64 填充位无效".into());
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
    }
    Ok(out)
}

pub(super) fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("远端原始帧长度或内容无效".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = HEX_LUT[pair[0] as usize];
        let lo = HEX_LUT[pair[1] as usize];
        if (hi | lo) & 0xF0 != 0 {
            return Err("远端原始帧长度或内容无效".into());
        }
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn parse_frame(value: &Value, expected: u64) -> Result<ObservedFrame, String> {
    if unsigned(&value["packet_id"]) != Some(expected) {
        return Err("远端帧序号缺失或不连续".into());
    }
    let timestamp = unsigned(&value["time_ns"]).ok_or("远端帧时标无效")?;
    let linktype = unsigned(&value["linktype"])
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("远端帧链路类型无效")?;
    let original_len = unsigned(&value["original_len"])
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("远端帧原始长度无效")?;
    let captured = unsigned(&value["captured_len"])
        .and_then(|n| usize::try_from(n).ok())
        .ok_or("远端帧捕获长度无效")?;
    if captured > original_len as usize {
        return Err("远端原始帧长度或内容无效".into());
    }
    let data = if let Some(b64) = value.get("raw_b64").and_then(Value::as_str) {
        let decoded = decode_b64(b64)?;
        if decoded.len() != captured {
            return Err("远端原始帧长度或内容无效".into());
        }
        decoded
    } else if let Some(hex) = value.get("raw_hex").and_then(Value::as_str) {
        if hex.len() != captured.checked_mul(2).ok_or("远端帧长度溢出")? {
            return Err("远端原始帧长度或内容无效".into());
        }
        decode_hex(hex)?
    } else {
        return Err("远端原始帧缺失".into());
    };
    let pid = value
        .get("pid")
        .and_then(Value::as_i64)
        .and_then(|n| i32::try_from(n).ok());
    let process_name = value
        .get("process_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let direction = match value.get("direction").and_then(Value::as_str) {
        Some("inbound") => Some(PacketDirection::Inbound),
        Some("outbound") => Some(PacketDirection::Outbound),
        _ => None,
    };
    let attribution = if pid.is_some() || process_name.is_some() {
        Some(ProcessAttribution {
            process: Some(ProcessIdentity {
                pid,
                name: process_name,
            }),
            effective_process: None,
        })
    } else {
        None
    };
    Ok(ObservedFrame {
        observation: Observation {
            timestamp_ticks: Some(timestamp),
            ticks_per_second: Some(1_000_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype,
            original_len,
            data,
        },
        attribution,
        direction,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::Session;

    fn source_id() -> SourceId {
        SourceId {
            host: "fixture".into(),
            profile: "正式",
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "one".into(),
            interface: "eth0".into(),
        }
    }

    fn ready_batch(source: &SourceId, start: u64, count: usize, raw_len: usize) -> Box<Batch> {
        let end = start + count as u64 - 1;
        let body_omitted: Vec<_> = (start..=end).map(|id| id % 2 == 0).collect();
        let frames = (start..=end)
            .zip(&body_omitted)
            .map(|(id, &omitted)| ObservedFrame {
                observation: Observation {
                    timestamp_ticks: Some(id),
                    ticks_per_second: Some(1_000_000_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: raw_len as u32 + u32::from(omitted),
                    data: vec![id as u8; raw_len],
                },
                attribution: Some(ProcessAttribution {
                    process: Some(ProcessIdentity {
                        pid: Some(id as i32),
                        name: None,
                    }),
                    effective_process: None,
                }),
                direction: Some(if omitted {
                    PacketDirection::Outbound
                } else {
                    PacketDirection::Inbound
                }),
            })
            .collect();
        Box::new(Batch {
            source: source.clone(),
            start,
            end,
            snapshot: end,
            header_only: body_omitted.contains(&true),
            body_omitted,
            prepared: PreparedLiveBatch::evidenced(source.metadata(), frames).unwrap(),
        })
    }

    #[test]
    fn coalesces_contiguous_batches_into_one_commit_with_ordered_acks() {
        let source = source_id();
        let mut ready = VecDeque::from([
            ready_batch(&source, 11, 1, 64),
            ready_batch(&source, 12, 2, 32),
        ]);
        ready[1].snapshot = 15;
        let CoalescedFeedBatch { batch, ack_ends } =
            coalesce_ready_batches(&mut ready).unwrap().unwrap();
        assert!(ready.is_empty());
        assert_eq!(ack_ends, [11, 13]);
        assert_eq!(batch.source, source);
        assert_eq!((batch.start, batch.end, batch.snapshot), (11, 13, 15));
        assert!(batch.header_only);
        assert_eq!(batch.body_omitted, [false, true, false]);

        let mut session = Session::new_live(source.metadata()).unwrap();
        assert_eq!(session.commit_prepared(batch.prepared).unwrap(), 0..3);
        assert_eq!(session.capture_quality().truncated, 1);
        assert_eq!(session.raw(0).unwrap(), vec![11; 64]);
        assert_eq!(session.raw(1).unwrap(), vec![12; 32]);
        assert_eq!(session.raw(2).unwrap(), vec![13; 32]);
        assert_eq!(
            session.attribution(1).unwrap().process.unwrap().pid,
            Some(12)
        );
        assert_eq!(session.packet_direction(1), Some(PacketDirection::Outbound));
        assert_eq!(session.packet_direction(2), Some(PacketDirection::Inbound));
    }

    #[test]
    fn coalescing_stops_at_gap_or_source_change() {
        let source = source_id();
        let different = SourceId {
            generation: Some("next".into()),
            ..source.clone()
        };
        for (next_source, start) in [(&source, 3), (&different, 2)] {
            let mut ready = VecDeque::from([
                ready_batch(&source, 1, 1, 32),
                ready_batch(next_source, start, 1, 32),
            ]);
            let first = coalesce_ready_batches(&mut ready).unwrap().unwrap();
            assert_eq!(first.ack_ends, [1]);
            assert_eq!(ready.len(), 1);
            assert_eq!(ready[0].source, *next_source);
            assert_eq!(ready[0].start, start);
        }
    }

    #[test]
    fn coalescing_caps_frames_and_raw_bytes_and_preserves_excess_batch() {
        let source = source_id();
        for (count, raw_len) in [(8192, 1), (4096, 1024)] {
            let mut ready = VecDeque::new();
            for start in (1..=count as u64).step_by(2048) {
                ready.push_back(ready_batch(&source, start, 2048, raw_len));
            }
            let excess = count as u64 + 1;
            ready.push_back(ready_batch(&source, excess, 1, 7));

            let first = coalesce_ready_batches(&mut ready).unwrap().unwrap();
            assert_eq!(first.batch.prepared.frame_count(), count);
            assert_eq!(first.batch.prepared.raw_bytes(), count * raw_len);
            assert_eq!(
                first.ack_ends,
                (2048..=count as u64).step_by(2048).collect::<Vec<_>>()
            );
            assert_eq!(ready.len(), 1);
            let second = coalesce_ready_batches(&mut ready).unwrap().unwrap();
            assert_eq!(second.ack_ends, [excess]);
            assert_eq!(second.batch.start, excess);
            assert_eq!(second.batch.prepared.frame_count(), 1);
            assert_eq!(second.batch.prepared.raw_bytes(), 7);
            assert!(coalesce_ready_batches(&mut ready).unwrap().is_none());
        }
    }

    #[test]
    fn coalescing_rejects_malformed_candidates_without_consuming_the_queue() {
        let source = source_id();
        for (end, snapshot, omitted) in [(3, 3, vec![true]), (2, 1, vec![true]), (2, 2, vec![])] {
            let mut next = ready_batch(&source, 2, 1, 32);
            next.end = end;
            next.snapshot = snapshot;
            next.body_omitted = omitted;
            let mut ready = VecDeque::from([ready_batch(&source, 1, 1, 32), next]);
            assert!(coalesce_ready_batches(&mut ready).is_err());
            assert_eq!(ready.len(), 2);
            assert_eq!(ready[0].start, 1);
            assert_eq!(ready[1].start, 2);
        }
    }

    #[test]
    fn four_deep_window_preserves_order_and_confirmed_cursor() {
        let wake = AtomicBool::new(false);
        let mut window = Window::new(10);
        assert!(window.can_fetch(100).unwrap());
        window.publish(20).unwrap();
        assert!(window.can_fetch(100).unwrap());
        window.publish(30).unwrap();
        assert!(window.can_fetch(100).unwrap());
        window.publish(40).unwrap();
        assert!(window.can_fetch(100).unwrap());
        window.publish(50).unwrap();
        assert!(!window.can_fetch(100).unwrap());
        assert!(window.publish(60).is_err());
        assert_eq!(window.confirmed, 10);
        assert!(window
            .command(
                Command::Commit {
                    end: 30,
                    success: true
                },
                &wake
            )
            .is_err());
        assert_eq!(window.confirmed, 10);
        assert!(window
            .command(
                Command::Commit {
                    end: 20,
                    success: true
                },
                &wake
            )
            .unwrap());
        assert_eq!(window.confirmed, 20);
        assert!(window.can_fetch(100).unwrap());
        window.publish(60).unwrap();
        assert!(!window.can_fetch(100).unwrap());
        assert!(window
            .command(
                Command::Commit {
                    end: 30,
                    success: false
                },
                &wake
            )
            .is_err());
        assert_eq!(window.confirmed, 20);
        assert!(window.can_fetch(59).is_err());
        assert!(!window.command(Command::Stop, &wake).unwrap());
    }

    #[test]
    fn wake_is_bounded_and_error_precedes_buffered_batch() {
        let (commands, command_rx) = mpsc::sync_channel(MAX_OUTSTANDING + 1);
        let (tx, updates) = mpsc::sync_channel(MAX_OUTSTANDING);
        let (error_tx, errors) = mpsc::sync_channel(1);
        let feed = RemoteFeed {
            commands,
            count: Arc::new(AtomicU64::new(0)),
            wake_queued: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(AtomicBool::new(false)),
            updates,
            errors,
        };
        for count in 1..=100 {
            feed.update_count(count);
        }
        assert!(matches!(command_rx.try_recv(), Ok(Command::Wake)));
        assert!(matches!(
            command_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        let source = SourceId {
            host: "fixture".into(),
            profile: "正式",
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "one".into(),
            interface: "eth0".into(),
        };
        let prepared = PreparedLiveBatch::plain(source.metadata(), vec![]).unwrap();
        tx.send(Update::Batch(Box::new(Batch {
            source,
            start: 1,
            end: 1,
            snapshot: 1,
            header_only: false,
            body_omitted: vec![false],
            prepared,
        })))
        .ok()
        .unwrap();
        error_tx.send("failure".into()).unwrap();
        assert!(matches!(feed.take_update(), Some(Update::Error(e)) if e == "failure"));
        assert!(matches!(feed.take_update(), Some(Update::Batch(_))));
    }

    #[test]
    fn parses_exact_raw_frame_and_rejects_gaps_or_truncation_errors() {
        let frame = json!({"packet_id":"2", "time_ns":"1234567890123456789", "linktype":1,
            "captured_len":2,"original_len":5,"raw_hex":"00fF"});
        let observed = parse_frame(&frame, 2).unwrap();
        assert_eq!(observed.observation.data, vec![0, 255]);
        assert_eq!(observed.observation.original_len, 5);
        assert_eq!(
            observed.observation.timestamp_ticks,
            Some(1234567890123456789)
        );
        assert_eq!(observed.attribution, None);
        assert_eq!(observed.direction, None);
        assert!(parse_frame(&frame, 1).is_err());
        let mut corrupt = frame.clone();
        corrupt["captured_len"] = json!(3);
        assert!(parse_frame(&corrupt, 2).is_err());
        corrupt = frame;
        corrupt["raw_hex"] = json!("zzff");
        assert!(parse_frame(&corrupt, 2).is_err());
    }

    #[test]
    fn parses_optional_remote_process_attribution_and_direction() {
        let with_meta = json!({
            "packet_id": "1",
            "time_ns": "1000",
            "linktype": 1,
            "captured_len": 2,
            "original_len": 2,
            "raw_hex": "aabb",
            "pid": 1234,
            "process_name": " nginx ",
            "direction": "inbound"
        });
        let parsed = parse_frame(&with_meta, 1).unwrap();
        assert_eq!(
            parsed.attribution,
            Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: Some(1234),
                    name: Some("nginx".into()),
                }),
                effective_process: None,
            })
        );
        assert_eq!(parsed.direction, Some(PacketDirection::Inbound));

        let outbound_dir_only = json!({
            "packet_id": "2",
            "time_ns": "2000",
            "linktype": 1,
            "captured_len": 2,
            "original_len": 2,
            "raw_hex": "ccdd",
            "process_name": "   ",
            "direction": "outbound"
        });
        let parsed_dir = parse_frame(&outbound_dir_only, 2).unwrap();
        assert_eq!(parsed_dir.attribution, None);
        assert_eq!(parsed_dir.direction, Some(PacketDirection::Outbound));

        let unknown_dir_pid_only = json!({
            "packet_id": "3",
            "time_ns": "3000",
            "linktype": 1,
            "captured_len": 2,
            "original_len": 2,
            "raw_hex": "eeff",
            "pid": 42,
            "direction": "sideways"
        });
        let parsed_pid = parse_frame(&unknown_dir_pid_only, 3).unwrap();
        assert_eq!(
            parsed_pid.attribution,
            Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: Some(42),
                    name: None,
                }),
                effective_process: None,
            })
        );
        assert_eq!(parsed_pid.direction, None);

        let source = SourceId {
            host: "fixture".into(),
            profile: "正式",
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "s1".into(),
            interface: "eth0".into(),
        };
        assert!(PreparedLiveBatch::evidenced(
            source.metadata(),
            vec![parsed, parsed_dir, parsed_pid]
        )
        .is_ok());
    }

    #[test]
    fn decode_b64_handles_rfc4648_vectors_and_rejects_malformed() {
        assert_eq!(decode_b64("").unwrap(), b"");
        assert_eq!(decode_b64("Zg==").unwrap(), b"f");
        assert_eq!(decode_b64("Zm8=").unwrap(), b"fo");
        assert_eq!(decode_b64("Zm9v").unwrap(), b"foo");
        assert_eq!(decode_b64("Zm9vYg==").unwrap(), b"foob");
        assert_eq!(decode_b64("Zm9vYmE=").unwrap(), b"fooba");
        assert_eq!(decode_b64("Zm9vYmFy").unwrap(), b"foobar");
        assert!(decode_b64("AP8q+/==").is_err());
        assert_eq!(
            decode_b64("AP8q+/8=").unwrap(),
            &[0x00, 0xFF, 0x2A, 0xFB, 0xFF]
        );

        // Malformed lengths, chars, mid-stream padding, and non-canonical trailing bits
        for bad in [
            "Zg=",      // length % 4 != 0
            "Zg===",    // length % 4 != 0
            "====",     // padding at index 0
            "Z===",     // 3 pads
            "Zg=a",     // pad at index 2 followed by non-pad
            "Zg==Zg==", // padding before final quantum
            "Zh==",     // non-canonical trailing bits for 2-pad
            "Zm9=",     // non-canonical trailing bits for 1-pad
            "Zm9!",     // invalid alphabet char
            "Zm 9",     // whitespace not allowed
            "Zm9-",     // URL-safe base64 char rejected by strict standard alphabet
        ] {
            assert!(
                decode_b64(bad).is_err(),
                "expected decode_b64({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn decode_hex_fast_lut_handles_mixed_case_and_rejects_malformed() {
        assert_eq!(decode_hex("").unwrap(), b"");
        assert_eq!(
            decode_hex("00090a0F10aBcDeFff").unwrap(),
            vec![0x00, 0x09, 0x0A, 0x0F, 0x10, 0xAB, 0xCD, 0xEF, 0xFF]
        );
        assert!(decode_hex("0").is_err());
        assert!(decode_hex("0g").is_err());
        assert!(decode_hex("zzff").is_err());
        assert!(decode_hex("00 ff").is_err());
    }

    #[test]
    fn parse_frame_decodes_raw_b64_with_attribution_direction_and_bounds() {
        let frame = json!({
            "packet_id": "7",
            "time_ns": "9876543210",
            "linktype": 1,
            "captured_len": 4,
            "original_len": 64,
            "raw_b64": "AP+qVQ==",
            "pid": 2048,
            "process_name": " curl ",
            "direction": "outbound"
        });
        let parsed = parse_frame(&frame, 7).unwrap();
        assert_eq!(parsed.observation.data, vec![0x00, 0xFF, 0xAA, 0x55]);
        assert_eq!(parsed.observation.original_len, 64);
        assert_eq!(parsed.observation.timestamp_ticks, Some(9876543210));
        assert_eq!(
            parsed.attribution,
            Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: Some(2048),
                    name: Some("curl".into()),
                }),
                effective_process: None,
            })
        );
        assert_eq!(parsed.direction, Some(PacketDirection::Outbound));

        // Reject captured_len mismatch with decoded Base64 byte count
        let mut wrong_len = frame.clone();
        wrong_len["captured_len"] = json!(3);
        assert!(parse_frame(&wrong_len, 7).is_err());

        // Reject captured_len > original_len
        let mut over_orig = frame.clone();
        over_orig["original_len"] = json!(3);
        assert!(parse_frame(&over_orig, 7).is_err());

        // Reject invalid Base64 payload
        let mut bad_b64 = frame;
        bad_b64["raw_b64"] = json!("not!base64");
        assert!(parse_frame(&bad_b64, 7).is_err());
    }

    fn encode_b64_for_test(input: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as usize;
            let b1 = *chunk.get(1).unwrap_or(&0) as usize;
            let b2 = *chunk.get(2).unwrap_or(&0) as usize;
            out.push(ALPHABET[b0 >> 2] as char);
            out.push(ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[((b1 & 0x0F) << 2) | (b2 >> 6)] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[b2 & 0x3F] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn parse_frame_accepts_header_only_b64_with_body_omitted() {
        let head: Vec<u8> = (0u8..160u8).collect();
        let frame = json!({
            "packet_id": "12",
            "time_ns": "123456789",
            "linktype": 1,
            "captured_len": 160,
            "original_len": 1450,
            "raw_b64": encode_b64_for_test(&head),
            "body_omitted": true
        });
        let parsed = parse_frame(&frame, 12).unwrap();
        assert_eq!(parsed.observation.data.len(), 160);
        assert_eq!(parsed.observation.data, head);
        assert_eq!(parsed.observation.original_len, 1450);

        let with_cap = build_frames_request("sess-1", 0, 50, 64, true, Some(160));
        assert_eq!(with_cap["encoding"], "b64");
        assert_eq!(with_cap["max_bytes"], 160);

        let without_cap = build_frames_request("sess-1", 0, 50, 64, true, None);
        assert_eq!(without_cap["encoding"], "b64");
        assert!(without_cap.get("max_bytes").is_none());
    }
}
