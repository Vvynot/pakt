//! On-demand, bounded viewport queries against an explicitly advertised agent.
//! Each view is bound to one source identity; replace it on source change.
mod indexed;
pub(crate) use indexed::{IndexFeatures,RemoteIndex};
use super::{
    feed::SourceId,
    transport::{Client, Error, Profile},
    unsigned,
};
use eframe::egui;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Condvar, Mutex,
    },
    thread,
    time::Duration,
};

pub(crate) fn snapshot_capability(hello: &Value) -> bool {
    unsigned(&hello["packet_snapshot"]) == Some(1)
}

const MAX_BUCKETS: usize = 256;
const MAX_ROWS: usize = 128;
const MAX_PAGES: usize = 16;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub source_mac: Option<String>,
    pub destination_mac: Option<String>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub protocol: Option<String>,
    pub local_expression: Option<Arc<protocol_analyzer_paged_history::workbench::QueryExpr>>,
}
impl Filter {
    pub fn has_endpoint_fields(&self) -> bool {
        self.source_mac.is_some()
            || self.destination_mac.is_some()
            || self.source_ip.is_some()
            || self.destination_ip.is_some()
    }

    fn wire(&self) -> Result<Value, String> {
        if self.local_expression.is_some() {
            return Err("本机分页筛选不能发送到远端".into());
        }
        let mut map = serde_json::Map::new();
        for (key, value) in [
            ("source_mac", &self.source_mac),
            ("destination_mac", &self.destination_mac),
            ("source_ip", &self.source_ip),
            ("destination_ip", &self.destination_ip),
            ("protocol", &self.protocol),
        ] {
            if let Some(v) = value {
                if v.is_empty()
                    || v.len() > 64
                    || !v.bytes().all(|c| c.is_ascii_graphic() || c == b' ')
                {
                    return Err("远端筛选条件无效".into());
                }
                map.insert(key.into(), json!(v));
            }
        }
        Ok(Value::Object(map))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub local_section: Option<u32>,
    pub through_id: u64,
    pub start_ns: i128,
    pub end_ns: i128,
    pub filter: Filter,
}
impl Scope {
    fn validate(&self) -> Result<(), String> {
        if self.start_ns < 0 || self.end_ns <= self.start_ns {
            return Err("远端视窗时间范围无效".into());
        }
        if self.filter.local_expression.is_some() {
            if self.filter.protocol.is_some() || self.filter.has_endpoint_fields() {
                return Err("本机分页筛选与远端字段不能混用".into());
            }
        } else {
            self.filter.wire()?;
        }
        Ok(())
    }
    fn args(&self, source: &SourceId) -> Result<Value, String> {
        if self.local_section.is_some() {
            return Err("本机录制段不能发送到远端".into());
        }
        self.validate()?;
        Ok(
            json!({"session_id":source.session,"through_id":self.through_id.to_string(),
            "start_ns":self.start_ns.to_string(),"end_ns":self.end_ns.to_string(),"filter":self.filter.wire()?}),
        )
    }
}
pub use protocol_analyzer_paged_history::workbench::{
    EndpointSummaryRow, PacketEdge, PagedDiagnostics, PortSummaryRow, ProcessSummaryRow,
};

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PagedAnalytics {
    pub processes: Vec<ProcessSummaryRow>,
    pub endpoints: Vec<EndpointSummaryRow>,
    #[serde(default)]
    pub ports: Vec<PortSummaryRow>,
    pub diagnostics: PagedDiagnostics,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayPoint {
    pub time_ns: i128,
    pub packet_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Buckets {
        scope: Scope,
        width_ns: i128,
        after_id: Option<u64>,
    },
    ProtocolBuckets {
        scope: Scope,
        width_ns: i128,
        after_id: Option<u64>,
    },
    Rows {
        scope: Scope,
        before_id: Option<u64>,
        limit: usize,
    },
    LocalAdjacent {
        scope: Scope,
        edge: PacketEdge,
    },
    ReplayRows {
        scope: Scope,
        through: Option<ReplayPoint>,
    },
    LocalCount {
        scope: Scope,
        through: Option<ReplayPoint>,
    },
    LocalProtocolFacets {
        scope: Scope,
    },
    LocalAnalytics {
        scope: Scope,
    },
    LocalFlow {
        through_id: u64,
        packet_id: u64,
    },
    LocalStep {
        scope: Scope,
        playhead_ns: i128,
        cursor: Option<ReplayPoint>,
        forward: bool,
    },
    Detail {
        through_id: u64,
        packet_id: u64,
    },
}
impl Request {
    fn validate(&self) -> Result<(), String> {
        match self {
            Self::Buckets {
                scope,
                width_ns,
                after_id,
            }
            | Self::ProtocolBuckets {
                scope,
                width_ns,
                after_id,
            } => {
                scope.validate()?;
                if *width_ns <= 0
                    || scope
                        .end_ns
                        .checked_sub(scope.start_ns)
                        .and_then(|n| n.checked_sub(1))
                        .map(|n| n / *width_ns + 1)
                        .is_none_or(|n| n > MAX_BUCKETS as i128)
                    || after_id.is_some_and(|n| n > scope.through_id)
                {
                    return Err("远端时间桶参数无效".into());
                }
            }
            Self::Rows {
                scope,
                before_id,
                limit,
            } => {
                scope.validate()?;
                if *limit == 0
                    || *limit > MAX_ROWS
                    || before_id
                        .is_some_and(|n| n == 0 || u128::from(n) > u128::from(scope.through_id) + 1)
                {
                    return Err("远端报文页参数无效".into());
                }
            }
            Self::ReplayRows { scope, .. }
            | Self::LocalCount { scope, .. }
            | Self::LocalProtocolFacets { scope }
            | Self::LocalAnalytics { scope }
            | Self::LocalAdjacent { scope, .. }
            | Self::LocalStep { scope, .. } => scope.validate()?,
            Self::LocalFlow {
                through_id,
                packet_id,
            }
            | Self::Detail {
                through_id,
                packet_id,
            } => {
                if *packet_id == 0 || packet_id > through_id {
                    return Err("远端详情帧不在快照内".into());
                }
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Row {
    pub local_section: Option<u32>,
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
    #[serde(default)]
    pub source_port: Option<u16>,
    #[serde(default)]
    pub destination_port: Option<u16>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bucket {
    pub start_ns: i128,
    pub count: u64,
}
#[derive(Clone, Debug)]
pub struct Buckets {
    pub buckets: Vec<Bucket>,
    pub next_after_id: Option<u64>,
    pub snapshot: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolBucket {
    pub start_ns: i128,
    pub count: u64,
    pub protocols: BTreeMap<String, u64>,
    pub wire_bytes: Option<BTreeMap<String,u64>>,
}
#[derive(Clone, Debug)]
pub struct ProtocolBucketPage {
    pub buckets: Vec<ProtocolBucket>,
    pub next_after_id: Option<u64>,
    pub snapshot: u64,
}

#[derive(Clone, Debug)]
pub struct Rows {
    pub rows: Vec<Row>,
    pub next_before_id: Option<u64>,
    pub snapshot: u64,
}
#[derive(Clone, Debug)]
#[cfg(test)]
pub struct Field {
    pub name: String,
    pub offset: usize,
    pub len: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalClock {
    pub section: u32,
    pub interface: u32,
    pub ticks: Option<u64>,
    pub ticks_per_second: Option<u64>,
    pub offset_seconds: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct Detail {
    pub row: Row,
    pub raw: Vec<u8>,
    #[cfg(test)]
    pub fields: Vec<Field>,
    #[cfg(test)]
    pub truncated_fields: bool,
    pub local_clock: Option<LocalClock>,
    pub local_attribution: Option<protocol_analyzer_core::pktap::ProcessAttribution>,
    pub local_direction: Option<protocol_analyzer_core::PacketDirection>,
}
/// Match every field of the selected row, not just the frame ordinal.
pub fn detail_matches_row(detail: &Detail, expected: &Row) -> bool {
    detail.row == *expected && detail.raw.len() == expected.captured_len as usize
}
#[derive(Clone, Debug)]
pub enum Data {
    Buckets(Buckets),
    ProtocolBuckets(ProtocolBucketPage),
    Rows(Rows),
    LocalAdjacent {
        rows: Vec<Row>,
        more: bool,
        snapshot: u64,
    },
    LocalCount {
        count: u64,
        snapshot: u64,
    },
    LocalProtocolFacets {
        facets: Vec<(String, u64, u64)>,
        snapshot: u64,
    },
    LocalAnalytics {
        analytics: PagedAnalytics,
        snapshot: u64,
    },
    LocalFlow {
        packet_id: u64,
        rows: Vec<Row>,
        snapshot: u64,
    },
    LocalStep {
        frame: Option<ReplayPoint>,
        snapshot: u64,
    },
    Detail(Detail),
}
#[derive(Clone, Debug)]
pub enum Failure {
    Unsupported,
    Failed(String),
}
#[derive(Clone, Debug)]
pub struct ResultPage {
    pub source: SourceId,
    pub generation: u64,
    pub request: Request,
    pub result: Result<Data, Failure>,
}
pub(crate) const LOCAL_BATCH_LIMIT: usize = 5;

struct Job {
    generation: u64,
    requests: Vec<Request>,
    ctx: egui::Context,
    active: Option<crate::local_viewport::ActiveWindow>,
    cancel: Arc<AtomicBool>,
}
struct Shared {
    pending: Option<Job>,
    running_cancel: Option<Arc<AtomicBool>>,
    result: Option<Vec<ResultPage>>,
    closed: bool,
}

/// Latest request wins. Only one job is in flight, with at most one replacement
/// and one result held in memory. Cancelled generations never reach the UI.
pub struct RangeView {
    source: SourceId,
    shared: Arc<(Mutex<Shared>, Condvar)>,
    generation: Arc<AtomicU64>,
    protocol_capable: bool,
    local_recording: Option<LocalRecording>,
    pub(crate) index: Option<RemoteIndex>,
    local_worker: Option<thread::JoinHandle<()>>,
}
enum LocalRecording {
    Frozen(crate::local_viewport::Recording),
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Active(
        Arc<crate::local_viewport::ActiveRecording>,
        crate::local_viewport::ActiveWindow,
    ),
}
enum LocalInput {
    Frozen(
        Arc<Mutex<protocol_analyzer_paged_history::workbench::LocalHistory>>,
        Arc<[crate::local_viewport::Section]>,
        u64,
    ),
    Active(
        Arc<crate::local_viewport::ActiveRecording>,
        crate::local_viewport::ActiveWindow,
    ),
}
impl RangeView {
    pub(super) fn new(
        source: SourceId,
        profile: Profile,
        protocol_capable: bool,
        snapshot_capable: bool,
        recording_generation: Option<String>,
    ) -> Result<Self, String> {
        Self::start(
            source,
            profile,
            None,
            protocol_capable,
            snapshot_capable,
            recording_generation,
            None,
        )
    }
    #[cfg(test)]
    pub(crate) fn mock(
        source: SourceId,
        rpc: Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>,
    ) -> Result<Self, String> {
        Self::start(
            source,
            Profile::Official,
            Some(rpc),
            false,
            false,
            None,
            None,
        )
    }
    #[cfg(test)]
    pub(crate) fn mock_with_capabilities(
        source: SourceId,
        rpc: Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>,
        protocol_capable: bool,
        snapshot_capable: bool,
    ) -> Result<Self, String> {
        Self::start(
            source,
            Profile::Official,
            Some(rpc),
            protocol_capable,
            snapshot_capable,
            None,
            None,
        )
    }
    #[cfg(test)]
    pub(crate) fn mock_indexed(
        source: SourceId,
        generation: String,
        rpc: Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>,
        features: IndexFeatures,
    ) -> Result<Self, String> {
        Self::start_with_index(
            source,
            Profile::Official,
            Some(rpc),
            true,
            true,
            Some(generation),
            None,
            Some(features),
        )
    }
    pub(crate) fn local(recording: crate::local_viewport::Recording) -> Result<Self, String> {
        Self::start(
            recording.source(),
            Profile::Official,
            None,
            true,
            false,
            None,
            Some(LocalRecording::Frozen(recording)),
        )
    }
    #[cfg(target_os = "macos")]
    pub(crate) fn local_active(
        recording: Arc<crate::local_viewport::ActiveRecording>,
        window: crate::local_viewport::ActiveWindow,
    ) -> Result<Self, String> {
        Self::start(
            recording.source.clone(),
            Profile::Official,
            None,
            true,
            false,
            None,
            Some(LocalRecording::Active(recording, window)),
        )
    }
    pub(super) fn indexed(source: SourceId, profile: Profile, generation: String, features:IndexFeatures) -> Result<Self,String> {
        Self::start_with_index(source,profile,None,true,true,Some(generation),None,Some(features))
    }
    fn start(
        source:SourceId, profile:Profile,
        mock: Option<Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>>,
        protocol_capable:bool,snapshot_capable:bool,recording_generation:Option<String>,
        recording:Option<LocalRecording>
    )->Result<Self,String>{
        Self::start_with_index(source,profile,mock,protocol_capable,snapshot_capable,recording_generation,recording,None)
    }
    fn start_with_index(
        source: SourceId,
        profile: Profile,
        mock: Option<Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>>,
        protocol_capable: bool,
        snapshot_capable: bool,
        recording_generation: Option<String>,
        recording: Option<LocalRecording>,
        features: Option<IndexFeatures>,
    ) -> Result<Self, String> {
        let index=if let Some(features)=features {
            Some(RemoteIndex::new(source.clone(), profile, recording_generation.clone().ok_or("缺少录制身份")?, mock.clone(),features)?)
        } else {None};
        let worker_index=index.clone();
        let shared = Arc::new((
            Mutex::new(Shared {
                pending: None,
                running_cancel: None,
                result: None,
                closed: false,
            }),
            Condvar::new(),
        ));
        let generation = Arc::new(AtomicU64::new(0));
        let worker_shared = Arc::clone(&shared);
        let worker_gen = Arc::clone(&generation);
        let worker_source = source.clone();
        let local_context = recording.as_ref().map(|record| match record {
            LocalRecording::Frozen(record) => LocalInput::Frozen(
                record.history.clone(),
                Arc::clone(&record.sections),
                record.frames,
            ),
            LocalRecording::Active(active, window) => {
                LocalInput::Active(Arc::clone(active), window.clone())
            }
        });
        let worker = thread::Builder::new()
            .name("remote-viewport".into())
            .spawn(move || {
                use protocol_analyzer_paged_history::workbench::LocalHistory;
                let mut client = None;
                let trace = std::env::var_os("PROTOCOL_ANALYZER_PROBE_QUERY_TIMES").is_some();
                // Declare `active_lease` BEFORE `storage` and `local` so reverse
                // declaration drop order always closes SQLite before dropping Scratch.
                let mut active_lease = None;
                let storage = local_context.map(|context| match context {
                    LocalInput::Frozen(history, sections, frames) => {
                        Ok((history, sections, frames))
                    }
                    LocalInput::Active(recording, window) => {
                        active_lease = Some(recording);
                        let frames = window.prefix.frames();
                        LocalHistory::open_active(window.prefix)
                            .map(|history| (Arc::new(Mutex::new(history)), window.sections, frames))
                            .map_err(|error| error.to_string())
                    }
                });
                // The worker is the sole query owner. The Arc lets a pending
                // export keep the backing store alive without taking this lock.
                let mut local = storage.as_ref().map(|store| match store {
                    Ok((history, sections, frames)) => Ok((
                        history.lock().unwrap_or_else(|e| e.into_inner()),
                        sections.clone(),
                        *frames,
                    )),
                    Err(error) => Err(error.clone()),
                });
                loop {
                    let job = {
                        let (lock, signal) = &*worker_shared;
                        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
                        while state.pending.is_none() && !state.closed {
                            state = signal.wait(state).unwrap_or_else(|e| e.into_inner());
                        }
                        if state.closed {
                            break;
                        }
                        let job = state.pending.take().unwrap();
                        state.running_cancel = Some(Arc::clone(&job.cancel));
                        job
                    };
                    let Job {
                        generation: job_generation,
                        requests,
                        ctx,
                        active,
                        cancel: job_cancel,
                    } = job;
                    // One generation binds every operation to exactly the same
                    // connection and committed prefix. A superseded batch is
                    // discarded as a whole, including already completed pages.
                    let obsolete = || {
                        job_cancel.load(Ordering::Acquire)
                            || worker_gen.load(Ordering::Acquire) != job_generation
                    };
                    let mut pages = Vec::with_capacity(requests.len());
                    let pinned = match (&mut local, active) {
                        (Some(Ok((history, sections, frames))), Some(window)) => {
                            let count = window.prefix.frames();
                            history
                                .pin_active(window.prefix)
                                .map(|()| {
                                    *sections = window.sections;
                                    *frames = count;
                                })
                                .map_err(|e| Failure::Failed(e.to_string()))
                        }
                        _ => Ok(()),
                    };
                    for request in requests {
                        if obsolete() {
                            break;
                        }
                        let timing = trace.then(std::time::Instant::now);
                        let answer = if let Some(local) = &local {
                            match local {
                                Ok((history, sections, frames)) => pinned.clone().and_then(|()| {
                                    crate::local_viewport::execute_with_cancel(
                                        history, sections, *frames, &request, &job_cancel, obsolete,
                                    )
                                }),
                                Err(error) => Err(Failure::Failed(error.clone())),
                            }
                        } else if let Some(ref index) = worker_index {
                            index.execute(&request, obsolete)
                        } else {
                            execute(
                                &worker_source,
                                profile,
                                snapshot_capable,
                                recording_generation.as_deref(),
                                &request,
                                job_generation,
                                &worker_gen,
                                mock.as_ref(),
                                &mut client,
                            )
                        };
                        if let Some(started) = timing {
                            let label = match &request {
                                Request::ProtocolBuckets { .. } => "timeline",
                                Request::LocalCount { .. } => "count",
                                Request::Rows { .. } => "rows",
                                Request::LocalProtocolFacets { .. } => "facets",
                                Request::LocalFlow { .. } => "flow",
                                Request::Detail { .. } => "frame",
                                _ => "other",
                            };
                            eprintln!(
                                "QUERY kind={label} ms={:.4} obsolete={}",
                                started.elapsed().as_secs_f64() * 1000.,
                                obsolete()
                            );
                        }
                        pages.push(ResultPage {
                            source: worker_source.clone(),
                            generation: job_generation,
                            request,
                            result: answer,
                        });
                    }
                    let mut state = worker_shared.0.lock().unwrap_or_else(|e| e.into_inner());
                    state.running_cancel = None;
                    if !state.closed && !obsolete() {
                        state.result = Some(pages);
                        drop(state);
                        ctx.request_repaint();
                    }
                }
                drop(local);
                drop(storage);
                drop(active_lease);
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            source,
            shared,
            generation,
            protocol_capable,
            local_worker: recording.is_some().then_some(worker),
            local_recording: recording,
            index,
        })
    }
    pub fn local_save_name(&self) -> Option<&'static str> {
        self.local_recording.as_ref().map(|record| match record {
            LocalRecording::Frozen(record) if !record.is_pcapng => "capture.pcap",
            _ => "capture.pcapng",
        })
    }
    pub fn local_store_dir(&self) -> Option<&std::path::Path> {
        match self.local_recording.as_ref() {
            Some(LocalRecording::Frozen(record)) => Some(&record.directory),
            _ => None,
        }
    }
    pub(crate) fn local_active_recording(
        &self,
    ) -> Option<Arc<crate::local_viewport::ActiveRecording>> {
        match self.local_recording.as_ref() {
            Some(LocalRecording::Active(record, _)) => Some(Arc::clone(record)),
            _ => None,
        }
    }
    pub(crate) fn local_frozen_owner(
        &self,
    ) -> Option<Arc<Mutex<protocol_analyzer_paged_history::workbench::LocalHistory>>> {
        match self.local_recording.as_ref() {
            Some(LocalRecording::Frozen(record)) => Some(Arc::clone(&record.history)),
            _ => None,
        }
    }
    #[cfg(test)]
    pub fn save_local_original(
        &self,
        destination: &std::path::Path,
        prefix: Option<&crate::local_viewport::ActiveWindow>,
    ) -> Result<(), String> {
        match self.local_recording.as_ref() {
            Some(LocalRecording::Frozen(record)) => record.save_original(destination),
            Some(LocalRecording::Active(record, initial)) => {
                let prefix = prefix
                    .filter(|value| value.prefix.is_same_recording(&initial.prefix))
                    .ok_or("当前录制前缀已失效")?;
                record.save_prefix(&prefix.prefix, destination)
            }
            None => Err("本机原始录制已关闭".into()),
        }
    }
    pub fn prepare_local_selection_export(
        &self,
        scope: Scope,
        prefix: Option<&crate::local_viewport::ActiveWindow>,
    ) -> Result<crate::local_viewport::LocalSelectionExportJob, String> {
        scope.validate()?;
        match self.local_recording.as_ref() {
            Some(LocalRecording::Frozen(record)) => record.prepare_selection_export(scope),
            Some(LocalRecording::Active(record, initial)) => {
                let window = prefix
                    .filter(|value| value.prefix.is_same_recording(&initial.prefix))
                    .unwrap_or(initial);
                record.prepare_selection_export(window, scope)
            }
            None => Err("本机原始录制已关闭".into()),
        }
    }
    #[allow(dead_code)]
    pub fn export_local_selection(
        &self,
        scope: Scope,
        destination: &std::path::Path,
    ) -> Result<u64, String> {
        self.prepare_local_selection_export(scope, None)?
            .write_new(destination)
    }
    pub fn supports_protocol_buckets(&self) -> bool {
        self.protocol_capable
    }
    pub fn source(&self) -> &SourceId {
        &self.source
    }
    #[cfg(test)]
    pub fn submit(&self, request: Request, ctx: &egui::Context) -> Result<u64, String> {
        self.submit_batch(vec![request], ctx, None)
    }

    pub fn supports_local_batch(&self) -> bool {
        self.local_recording.is_some()
    }

    pub fn submit_batch(
        &self,
        requests: Vec<Request>,
        ctx: &egui::Context,
        active: Option<crate::local_viewport::ActiveWindow>,
    ) -> Result<u64, String> {
        if requests.is_empty()
            || requests.len() > LOCAL_BATCH_LIMIT
            || (requests.len() > 1 && !self.supports_local_batch())
        {
            return Err("视窗查询批次大小无效".into());
        }
        for request in &requests {
            request.validate()?;
            if matches!(request, Request::ProtocolBuckets { .. }) && !self.protocol_capable {
                return Err("远端未声明分协议时间桶能力".into());
            }
        }
        match (&self.local_recording, &active) {
            (Some(LocalRecording::Active(_, first)), Some(window))
                if first.prefix.is_same_recording(&window.prefix) => {}
            (Some(LocalRecording::Active(..)), _) | (_, Some(_)) => {
                return Err("视窗请求未绑定当前录制前缀".into());
            }
            _ => {}
        }
        let (lock, signal) = &*self.shared;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return Err("远端视窗已关闭".into());
        }
        let generation = self
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        if let Some(previous) = state.pending.take() {
            previous.cancel.store(true, Ordering::Release);
        }
        if let Some(running) = state.running_cancel.as_ref() {
            running.store(true, Ordering::Release);
        }
        state.result = None;
        state.pending = Some(Job {
            generation,
            requests,
            ctx: ctx.clone(),
            active,
            cancel: Arc::new(AtomicBool::new(false)),
        });
        signal.notify_one();
        Ok(generation)
    }
    pub fn cancel(&self) {
        let mut state = self
            .shared
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Some(previous) = state.pending.take() {
            previous.cancel.store(true, Ordering::Release);
        }
        if let Some(running) = state.running_cancel.as_ref() {
            running.store(true, Ordering::Release);
        }
        state.result = None;
    }
    pub(crate) fn reset_remote_bridge(&self) {
        if let Some(index) = &self.index {
            index.reset_bridge();
        }
    }
    pub fn join_local_worker(&mut self) {
        self.close();
        if let Some(worker) = self.local_worker.take() {
            let _ = worker.join();
        }
    }
    #[cfg(test)]
    pub fn take(&self) -> Option<ResultPage> {
        self.take_batch().and_then(|mut batch| batch.pop())
    }

    pub fn take_batch(&self) -> Option<Vec<ResultPage>> {
        let mut state = self.shared.0.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.generation.load(Ordering::Acquire);
        state
            .result
            .take()
            .filter(|pages| pages.iter().all(|v| v.generation == current))
    }
    fn close(&mut self) {
        // Release our reference first so the worker normally closes SQLite
        // and retires any temporary store on its own thread.
        self.local_recording
            .take_if(|record| matches!(record, LocalRecording::Frozen(_)));
        let (lock, signal) = &*self.shared;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        self.generation.fetch_add(1, Ordering::AcqRel);
        state.closed = true;
        if let Some(previous) = state.pending.take() {
            previous.cancel.store(true, Ordering::Release);
        }
        if let Some(running) = state.running_cancel.as_ref() {
            running.store(true, Ordering::Release);
        }
        state.result = None;
        signal.notify_one();
    }
}
impl Drop for RangeView {
    fn drop(&mut self) {
        self.join_local_worker();
    }
}

fn call_rpc(
    source:&SourceId,
    profile:Profile,
    recording_generation:Option<&str>,
    mut args:Value, op:&str, cancelled:impl Fn()->bool,
    mock:Option<&Arc<dyn Fn(Value)->Result<Value,String>+Send+Sync>>,
    client:&mut Option<Client>
)->Result<Value, Failure>{
        if cancelled() {
            return Err(Failure::Failed("视窗查询已取消".into()));
        }
        args["v"] = json!(1);
        args["id"] = json!("viewport");
        let op = if let Some(token) = recording_generation {
            args["generation"] = json!(token);
            format!("{op}_v2")
        } else {
            op.to_owned()
        };
        args["op"] = json!(op);
        let validate = |value: Value| {
            if recording_generation.is_some_and(|token| value["generation"].as_str() != Some(token))
            {
                Err(Failure::Failed("远端录制身份不匹配".into()))
            } else {
                Ok(value)
            }
        };
        if let Some(mock) = mock {
            return validate(mock(args).map_err(Failure::Failed)?);
        }
        if client.is_none() {
            *client = Some(
                Client::new(source.host.clone(), profile)
                    .map_err(|e| Failure::Failed(e.to_string()))?,
            );
        }
        for attempt in 0..=4 {
            let (tx, rx) = mpsc::sync_channel(1);
            if let Err(e) = client
                .as_ref()
                .unwrap()
                .submit(args.clone(), tx, || {})
            {
                *client = None;
                return Err(Failure::Failed(e.to_string()));
            }
            let reply = loop {
                if cancelled() {
                    // Dropping the client cancels and reaps its in-flight SSH bridge.
                    *client = None;
                    return Err(Failure::Failed("视窗查询已取消".into()));
                }
                match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(reply) => break reply,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        *client = None;
                        return Err(Failure::Failed("远端视窗连接已关闭".into()));
                    }
                }
            };
            match reply {
                Ok(value) => return validate(value),
                Err(Error::Remote { code, .. }) if code == "unsupported" => {
                    return Err(Failure::Unsupported)
                }
                Err(Error::Remote { code, .. }) if code == "busy" && attempt < 4 => {
                    for _ in 0..2 {
                        if cancelled() {
                            return Err(Failure::Failed("视窗查询已取消".into()));
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                }
                Err(error) => return Err(Failure::Failed(error.to_string())),
            }
        }
        Err(Failure::Failed("远端查询繁忙".into()))
}
fn execute(
    source: &SourceId,
    profile: Profile,
    snapshot_capable: bool,
    recording_generation: Option<&str>,
    request: &Request,
    generation: u64,
    current: &AtomicU64,
    mock: Option<&Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>>,
    client: &mut Option<Client>,
) -> Result<Data, Failure> {
    let mut rpc=|args:Value,op:&str|call_rpc(source,profile,recording_generation,args,op,
        || current.load(Ordering::Acquire)!=generation,mock,client);
    let invalid = |s: &str| Failure::Failed(s.into());
    match request {
        Request::Buckets {
            scope,
            width_ns,
            after_id,
        }
        | Request::ProtocolBuckets {
            scope,
            width_ns,
            after_id,
        } => {
            let include_protocols = matches!(request, Request::ProtocolBuckets { .. });
            let mut protocols = BTreeMap::<i128, BTreeMap<String, u64>>::new();
            // Optional for compatibility. Never infer bytes from the number
            // of frames when talking to a pre-volume agent.
            let mut volumes = Some(BTreeMap::<i128, BTreeMap<String,u64>>::new());
            let mut cursor = *after_id;
            let mut counts = BTreeMap::<i128, u64>::new();
            for _ in 0..MAX_PAGES {
                let previous = cursor.unwrap_or(0);
                let mut args = scope.args(source).map_err(Failure::Failed)?;
                args["width_ns"] = json!(width_ns.to_string());
                if include_protocols {
                    args["include_protocols"] = json!(true);
                }
                if let Some(n) = cursor {
                    args["after_id"] = json!(n.to_string());
                }
                let v = rpc(args, "range_buckets")?;
                if unsigned(&v["snapshot_last_id"]) != Some(scope.through_id) {
                    return Err(invalid("远端时间桶快照不匹配"));
                }
                let buckets = v["buckets"]
                    .as_array()
                    .filter(|b| b.len() <= MAX_BUCKETS)
                    .ok_or_else(|| invalid("远端时间桶格式无效"))?;
                let mut seen = std::collections::BTreeSet::new();
                let mut page_total = 0u64;
                for b in buckets {
                    let start = decimal_i128(&b["start_ns"])
                        .ok_or_else(|| invalid("远端时间桶时标无效"))?;
                    let count = unsigned(&b["count"])
                        .filter(|n| *n > 0)
                        .ok_or_else(|| invalid("远端时间桶计数无效"))?;
                    if start < scope.start_ns
                        || start >= scope.end_ns
                        || (start - scope.start_ns) % width_ns != 0
                        || !seen.insert(start)
                    {
                        return Err(invalid("远端时间桶越界或重复"));
                    }
                    if include_protocols {
                        let fields = b
                            .get("protocol_counts")
                            .and_then(Value::as_object)
                            .filter(|fields| !fields.is_empty() && fields.len() <= 64)
                            .ok_or_else(|| invalid("远端协议桶格式无效"))?;
                        if let Some(field)=b.get("protocol_wire_bytes") {
                            let bytes=field.as_object().filter(|v|v.len()==fields.len())
                                .ok_or_else(||invalid("分项流量格式无效"))?;
                            for (protocol,n) in fields {
                                let n=unsigned(n).ok_or_else(||invalid("协议计数无效"))?;
                                let value=unsigned(&field[protocol.as_str()])
                                    .filter(|v|*v<=n.saturating_mul(u64::from(u32::MAX)))
                                    .ok_or_else(||invalid("原始字节数无效"))?;
                                if let Some(all)=volumes.as_mut(){
                                    let old=all.entry(start).or_default().entry(protocol.clone()).or_default();
                                    *old=old.checked_add(value).ok_or_else(||invalid("原始字节数溢出"))?;
                                }
                            }
                            debug_assert_eq!(bytes.len(),fields.len());
                        } else {
                            volumes=None;
                        }
                        let mut sum = 0u64;
                        for (name, value) in fields {
                            if name.is_empty() || name.chars().count() > 64 {
                                return Err(invalid("远端协议名称无效"));
                            }
                            let n = unsigned(value)
                                .filter(|n| *n > 0)
                                .ok_or_else(|| invalid("远端协议计数无效"))?;
                            sum = sum
                                .checked_add(n)
                                .ok_or_else(|| invalid("远端协议计数溢出"))?;
                            let total = protocols
                                .entry(start)
                                .or_default()
                                .entry(name.clone())
                                .or_default();
                            *total = total
                                .checked_add(n)
                                .ok_or_else(|| invalid("远端协议计数溢出"))?;
                        }
                        if sum != count {
                            return Err(invalid("远端协议分项与时间桶总数不一致"));
                        }
                    }
                    page_total = page_total
                        .checked_add(count)
                        .ok_or_else(|| invalid("远端时间桶计数溢出"))?;
                    let total = counts.entry(start).or_default();
                    *total = total
                        .checked_add(count)
                        .ok_or_else(|| invalid("远端时间桶计数溢出"))?;
                }
                let observed = counts
                    .values()
                    .try_fold(0u64, |sum, n| sum.checked_add(*n))
                    .ok_or_else(|| invalid("远端时间桶计数溢出"))?;
                if observed > scope.through_id {
                    return Err(invalid("远端时间桶计数超过快照"));
                }
                cursor = cursor_field(&v, "next_after_id").map_err(Failure::Failed)?;
                if let Some(next) = cursor {
                    if next > scope.through_id || next <= previous {
                        return Err(invalid("远端时间桶续页无效"));
                    }
                }
                let scanned_end = cursor.unwrap_or(scope.through_id);
                if page_total > scanned_end - previous {
                    return Err(invalid("远端时间桶计数超过本页扫描帧数"));
                }
                if cursor.is_none() {
                    break;
                }
            }
            if include_protocols {
                Ok(Data::ProtocolBuckets(ProtocolBucketPage {
                    buckets: counts
                        .into_iter()
                        .map(|(start_ns, count)| ProtocolBucket {
                            start_ns,
                            count,
                            protocols: protocols.remove(&start_ns).unwrap_or_default(),
                            wire_bytes: volumes.as_mut().and_then(|v|v.remove(&start_ns)),
                        })
                        .collect(),
                    next_after_id: cursor,
                    snapshot: scope.through_id,
                }))
            } else {
                Ok(Data::Buckets(Buckets {
                    buckets: counts
                        .into_iter()
                        .map(|(start_ns, count)| Bucket { start_ns, count })
                        .collect(),
                    next_after_id: cursor,
                    snapshot: scope.through_id,
                }))
            }
        }
        Request::Rows {
            scope,
            before_id,
            limit,
        } => {
            let mut cursor = *before_id;
            let mut rows = Vec::new();
            for _ in 0..MAX_PAGES {
                let previous = cursor
                    .map(u128::from)
                    .unwrap_or(u128::from(scope.through_id) + 1);
                let mut args = scope.args(source).map_err(Failure::Failed)?;
                args["limit"] = json!(*limit - rows.len());
                if let Some(n) = cursor {
                    args["before_id"] = json!(n.to_string());
                }
                let v = rpc(args, "range_rows")?;
                if unsigned(&v["snapshot_last_id"]) != Some(scope.through_id) {
                    return Err(invalid("远端报文快照不匹配"));
                }
                let items = v["rows"]
                    .as_array()
                    .filter(|x| x.len() <= *limit - rows.len())
                    .ok_or_else(|| invalid("远端报文页格式无效"))?;
                let mut last = previous;
                for value in items {
                    let row = parse_row(value).map_err(Failure::Failed)?;
                    if row.packet_id == 0
                        || row.packet_id > scope.through_id
                        || u128::from(row.packet_id) >= last
                        || i128::from(row.time_ns) < scope.start_ns
                        || i128::from(row.time_ns) >= scope.end_ns
                    {
                        return Err(invalid("远端报文页顺序或范围无效"));
                    }
                    last = u128::from(row.packet_id);
                    rows.push(row);
                }
                cursor = cursor_field(&v, "next_before_id").map_err(Failure::Failed)?;
                if let Some(next) = cursor {
                    if next == 0 || u128::from(next) >= previous || u128::from(next) > last {
                        return Err(invalid("远端报文续页无效"));
                    }
                } else {
                    break;
                }
                if rows.len() == *limit {
                    break;
                }
            }
            Ok(Data::Rows(Rows {
                rows,
                next_before_id: cursor,
                snapshot: scope.through_id,
            }))
        }
        Request::Detail {
            through_id,
            packet_id,
        } => {
            let mut args = json!({"session_id":source.session,"packet_id":packet_id.to_string()});
            let op = if snapshot_capable {
                args["through_id"] = json!(through_id.to_string());
                "packet_at"
            } else {
                "packet"
            };
            let v = rpc(args, op)?;
            if snapshot_capable
                && v["snapshot_last_id"].as_str() != Some(through_id.to_string().as_str())
            {
                return Err(invalid("远端详情快照不匹配"));
            }
            let row = parse_row(&v["row"]).map_err(Failure::Failed)?;
            if row.packet_id != *packet_id {
                return Err(invalid("远端详情帧不匹配"));
            }
            let hex = v["raw_hex"]
                .as_str()
                .ok_or_else(|| invalid("远端详情字节缺失"))?;
            if hex.len() != row.captured_len as usize * 2
                || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(invalid("远端详情字节无效"));
            }
            let raw = hex
                .as_bytes()
                .chunks_exact(2)
                .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
                .collect::<Vec<_>>();
            let entries = v["fields"]
                .as_array()
                .filter(|f| f.len() <= 256)
                .ok_or_else(|| invalid("远端详情字段无效"))?;
            #[cfg(test)]
            let mut fields = Vec::with_capacity(entries.len());
            for entry in entries {
                let name = limited_text(&entry["name"], 128).map_err(Failure::Failed)?;
                let offset = unsigned(&entry["offset"])
                    .and_then(|x| usize::try_from(x).ok())
                    .ok_or_else(|| invalid("远端字段偏移无效"))?;
                let len = unsigned(&entry["len"])
                    .and_then(|x| usize::try_from(x).ok())
                    .ok_or_else(|| invalid("远端字段长度无效"))?;
                if offset.checked_add(len).is_none_or(|n| n > raw.len()) {
                    return Err(invalid("远端字段越界"));
                }
                #[cfg(test)]
                fields.push(Field { name, offset, len });
                #[cfg(not(test))]
                drop(name);
            }
            let _truncated_fields = v["truncated_fields"]
                .as_bool()
                .ok_or_else(|| invalid("远端详情截断状态无效"))?;
            Ok(Data::Detail(Detail {
                row,
                raw,
                #[cfg(test)]
                fields,
                #[cfg(test)]
                truncated_fields: _truncated_fields,
                local_clock: None,
                local_attribution: None,
                local_direction: None,
            }))
        }
        Request::LocalAdjacent { .. }
        | Request::ReplayRows { .. }
        | Request::LocalCount { .. }
        | Request::LocalProtocolFacets { .. }
        | Request::LocalAnalytics { .. }
        | Request::LocalFlow { .. }
        | Request::LocalStep { .. } => Err(Failure::Failed("此本机视窗请求不能发送到远端".into())),
    }
}

fn decimal_i128(v: &Value) -> Option<i128> {
    v.as_str()?.parse().ok().filter(|n| *n >= 0)
}
fn cursor_field(v: &Value, name: &str) -> Result<Option<u64>, String> {
    match v.get(name) {
        Some(Value::Null) => Ok(None),
        Some(v) => unsigned(v)
            .map(Some)
            .ok_or_else(|| "远端续页格式无效".into()),
        None => Err("远端续页缺失".into()),
    }
}
fn limited_text(v: &Value, max_chars: usize) -> Result<String, String> {
    let s = v.as_str().ok_or("远端文本字段无效")?;
    if s.chars().count() > max_chars {
        return Err("远端文本字段过长".into());
    }
    Ok(s.to_owned())
}
fn optional_text(v: &Value, max_chars: usize) -> Result<Option<String>, String> {
    if v.is_null() {
        Ok(None)
    } else {
        limited_text(v, max_chars).map(Some)
    }
}
fn parse_row(value: &Value) -> Result<Row, String> {
    let packet_id = unsigned(&value["packet_id"])
        .filter(|n| *n > 0)
        .ok_or("远端帧序号无效")?;
    let time_ns = unsigned(&value["time_ns"]).ok_or("远端帧时标无效")?;
    let linktype = unsigned(&value["linktype"])
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("远端链路类型无效")?;
    let captured_len = unsigned(&value["captured_len"])
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("远端捕获长度无效")?;
    let original_len = unsigned(&value["original_len"])
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("远端原始长度无效")?;
    if captured_len > original_len {
        return Err("远端帧长度无效".into());
    }
    let port = |name: &str| match value.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => unsigned(v)
            .and_then(|n| u16::try_from(n).ok())
            .map(Some)
            .ok_or("远端端口无效"),
    };
    Ok(Row {
        local_section: None,
        source_port: port("source_port")?,
        destination_port: port("destination_port")?,
        packet_id,
        time_ns,
        linktype,
        captured_len,
        original_len,
        protocol: limited_text(&value["protocol"], 64)?,
        summary: limited_text(&value["summary"], 256)?,
        source_mac: optional_text(value.get("source_mac").ok_or("远端地址字段缺失")?, 32)?,
        destination_mac: optional_text(
            value.get("destination_mac").ok_or("远端地址字段缺失")?,
            32,
        )?,
        source_ip: optional_text(value.get("source_ip").ok_or("远端地址字段缺失")?, 64)?,
        destination_ip: optional_text(value.get("destination_ip").ok_or("远端地址字段缺失")?, 64)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn source() -> SourceId {
        SourceId {
            host: "remote-host".into(),
            profile: "正式",
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "fixture".into(),
            interface: "eth0".into(),
        }
    }
    fn scope() -> Scope {
        Scope {
            local_section: None,
            through_id: 10,
            start_ns: 100,
            end_ns: 200,
            filter: Filter::default(),
        }
    }
    fn row(id: u64, time: u64) -> Value {
        json!({"packet_id":id.to_string(),"time_ns":time.to_string(), "linktype":1,"captured_len":2,"original_len":2,"protocol":"UDP","summary":"test","source_mac":null,"destination_mac":null,"source_ip":null,"destination_ip":null})
    }
    fn run(
        request: &Request,
        rpc: Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>,
    ) -> Result<Data, Failure> {
        execute(
            &source(),
            Profile::Official,
            false,
            None,
            request,
            1,
            &AtomicU64::new(1),
            Some(&rpc),
            &mut None,
        )
    }
    #[test]
    fn optional_row_ports_preserve_old_agents_and_reject_overflow() {
        let mut value = row(1, 101);
        let old = parse_row(&value).unwrap();
        assert_eq!((old.source_port, old.destination_port), (None, None));
        let mut legacy = serde_json::to_value(&old).unwrap();
        legacy.as_object_mut().unwrap().remove("source_port");
        legacy.as_object_mut().unwrap().remove("destination_port");
        assert_eq!(serde_json::from_value::<Row>(legacy).unwrap(), old);
        value["source_port"] = json!(65535);
        value["destination_port"] = json!("443");
        let parsed = parse_row(&value).unwrap();
        assert_eq!(
            (parsed.source_port, parsed.destination_port),
            (Some(65535), Some(443))
        );
        value["destination_port"] = json!(65536);
        assert!(parse_row(&value).is_err());
    }

    #[test]
    fn generation_queries_are_versioned_and_validate_identity_echo() {
        let token = "0123456789abcdef0123456789abcdef";
        let request = Request::Detail {
            through_id: 10,
            packet_id: 4,
        };
        let rpc: Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync> = Arc::new(move |v| {
            assert_eq!(v["op"], "packet_at_v2");
            assert_eq!(v["generation"], token);
            assert_eq!(v["through_id"], "10");
            Ok(
                json!({"generation":token,"snapshot_last_id":"10","row":row(4,120),"raw_hex":"1234","fields":[],"truncated_fields":false}),
            )
        });
        assert!(matches!(
            execute(
                &source(),
                Profile::Official,
                true,
                Some(token),
                &request,
                1,
                &AtomicU64::new(1),
                Some(&rpc),
                &mut None
            ),
            Ok(Data::Detail(_))
        ));
        let wrong: Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync> =
            Arc::new(|_| Ok(json!({"generation":"different","snapshot_last_id":"10"})));
        assert!(matches!(
            execute(
                &source(),
                Profile::Official,
                true,
                Some(token),
                &request,
                1,
                &AtomicU64::new(1),
                Some(&wrong),
                &mut None
            ),
            Err(Failure::Failed(_))
        ));
        let buckets = Request::Rows {
            scope: scope(),
            before_id: None,
            limit: 1,
        };
        let rpc: Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync> = Arc::new(move |v| {
            assert_eq!(v["op"], "range_rows_v2");
            Ok(
                json!({"generation":token,"rows":[row(4,120)],"next_before_id":null,"snapshot_last_id":"10"}),
            )
        });
        assert!(matches!(
            execute(
                &source(),
                Profile::Official,
                true,
                Some(token),
                &buckets,
                1,
                &AtomicU64::new(1),
                Some(&rpc),
                &mut None
            ),
            Ok(Data::Rows(_))
        ));
    }

    #[test]
    fn detail_uses_advertised_snapshot_and_rejects_wrong_echo() {
        assert!(snapshot_capability(&json!({"packet_snapshot":1})));
        assert!(!snapshot_capability(&json!({})));
        let request = Request::Detail {
            through_id: 10,
            packet_id: 4,
        };
        let calls = Arc::new(Mutex::new(Vec::new()));
        let logged = Arc::clone(&calls);
        let rpc: Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync> = Arc::new(move |v| {
            logged.lock().unwrap().push(v.clone());
            let mut response = json!({
                "row": row(4, 120),
                "raw_hex": "1234",
                "fields": [{"name": "udp.len", "offset": 0, "len": 2}],
                "truncated_fields": false
            });
            if v["op"] == "packet_at" {
                response["snapshot_last_id"] = json!("10");
            }
            Ok(response)
        });
        for capable in [false, true] {
            let data = execute(
                &source(),
                Profile::Official,
                capable,
                None,
                &request,
                1,
                &AtomicU64::new(1),
                Some(&rpc),
                &mut None,
            )
            .unwrap();
            let Data::Detail(detail) = data else { panic!() };
            assert!(detail_matches_row(&detail, &detail.row));
            assert!(!detail.truncated_fields);
            assert_eq!(detail.fields.len(), 1);
            assert_eq!(detail.fields[0].name, "udp.len");
            assert_eq!(detail.fields[0].offset, 0);
            assert_eq!(detail.fields[0].len, 2);
            let mut changed = detail.row.clone();
            changed.summary = "changed".into();
            assert!(!detail_matches_row(&detail, &changed));
            for mutate in [
                |r: &mut Row| r.protocol = "TCP".into(),
                |r: &mut Row| r.source_ip = Some("192.0.2.1".into()),
                |r: &mut Row| r.destination_ip = Some("192.0.2.2".into()),
                |r: &mut Row| r.source_mac = Some("00:11:22:33:44:55".into()),
                |r: &mut Row| r.destination_mac = Some("aa:bb:cc:dd:ee:ff".into()),
                |r: &mut Row| r.packet_id += 1,
                |r: &mut Row| r.time_ns += 1,
                |r: &mut Row| r.linktype += 1,
                |r: &mut Row| r.captured_len += 1,
                |r: &mut Row| r.original_len += 1,
            ] {
                let mut altered = detail.row.clone();
                mutate(&mut altered);
                assert!(
                    !detail_matches_row(&detail, &altered),
                    "changed shared field must not match detail"
                );
            }
        }
        let calls = calls.lock().unwrap();
        assert_eq!(calls[0]["op"], "packet");
        assert!(calls[0].get("through_id").is_none());
        assert_eq!(calls[1]["op"], "packet_at");
        assert_eq!(calls[1]["through_id"], "10");
        drop(calls);
        let wrong: Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync> =
            Arc::new(|_| Ok(json!({"snapshot_last_id":"9"})));
        assert!(matches!(
            execute(
                &source(),
                Profile::Official,
                true,
                None,
                &request,
                1,
                &AtomicU64::new(1),
                Some(&wrong),
                &mut None
            ),
            Err(Failure::Failed(_))
        ));
        let stale = AtomicU64::new(2);
        assert!(matches!(
            execute(
                &source(),
                Profile::Official,
                true,
                None,
                &request,
                1,
                &stale,
                Some(&rpc),
                &mut None
            ),
            Err(Failure::Failed(_))
        ));
    }

    #[test]
    fn bucket_pages_accumulate_with_snapshot_and_strict_progress() {
        let request = Request::Buckets {
            scope: scope(),
            width_ns: 50,
            after_id: None,
        };
        let rpc = Arc::new(|v: Value| {
            Ok(if v["after_id"].is_null() {
                json!({"buckets":[{"start_ns":"100","count":2}],"next_after_id":"5","snapshot_last_id":"10"})
            } else {
                json!({"buckets":[{"start_ns":"100","count":1},{"start_ns":"150","count":4}],"next_after_id":null,"snapshot_last_id":"10"})
            })
        });
        let Data::Buckets(b) = run(&request, rpc).unwrap() else {
            panic!()
        };
        assert_eq!(
            b.buckets,
            vec![
                Bucket {
                    start_ns: 100,
                    count: 3
                },
                Bucket {
                    start_ns: 150,
                    count: 4
                }
            ]
        );
        assert_eq!(b.next_after_id, None);
        let bad = Arc::new(|_: Value| {
            Ok(json!({"buckets":[],"next_after_id":"0","snapshot_last_id":"10"}))
        });
        assert!(matches!(run(&request, bad), Err(Failure::Failed(_))));
    }
    #[test]
    fn protocol_bucket_pages_merge_once_and_validate_per_bucket() {
        let request = Request::ProtocolBuckets {
            scope: scope(),
            width_ns: 50,
            after_id: None,
        };
        let rpc = Arc::new(|v: Value| {
            assert_eq!(v["include_protocols"], true);
            Ok(if v["after_id"].is_null() {
                json!({"buckets":[{"start_ns":"100","count":2,"protocol_counts":{"TCP":1,"UDP":1}}],"next_after_id":"5","snapshot_last_id":"10"})
            } else {
                json!({"buckets":[{"start_ns":"100","count":2,"protocol_counts":{"TCP":2}}],"next_after_id":null,"snapshot_last_id":"10"})
            })
        });
        let Data::ProtocolBuckets(page) = run(&request, rpc).unwrap() else {
            panic!()
        };
        assert_eq!(page.buckets[0].count, 4);
        assert_eq!(page.buckets[0].protocols["TCP"], 3);
        assert_eq!(page.buckets[0].protocols["UDP"], 1);
        let bad = Arc::new(|_: Value| {
            Ok(
                json!({"buckets":[{"start_ns":"100","count":2,"protocol_counts":{"UDP":1}}],"next_after_id":null,"snapshot_last_id":"10"}),
            )
        });
        assert!(matches!(run(&request, bad), Err(Failure::Failed(_))));
    }

    #[test]
    fn bucket_page_cannot_claim_more_than_scanned_records() {
        let request = Request::Buckets {
            scope: scope(),
            width_ns: 50,
            after_id: None,
        };
        let bad = Arc::new(|_: Value| {
            Ok(
                json!({"buckets":[{"start_ns":"100","count":4}], "next_after_id":"3", "snapshot_last_id":"10"}),
            )
        });
        assert!(
            matches!(run(&request, bad), Err(Failure::Failed(message)) if message.contains("扫描帧数"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn normal_viewport_jobs_reuse_one_ssh_bridge() {
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            time::{SystemTime, UNIX_EPOCH},
        };
        let path = std::env::temp_dir().join(format!(
            "pa-range-reuse-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        let program = path.join("ssh");
        fs::write(&program, r##"#!/bin/sh
printf x >> "${0%/*}/boots"
while IFS= read -r request; do
  printf '%s\n' '{"v":1,"id":"viewport","ok":true,"result":{"rows":[],"next_before_id":null,"snapshot_last_id":"10"}}'
done
"##).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        let mut client = Some(
            Client::with_program(
                "remote-host".into(),
                program.into_os_string(),
                Duration::from_secs(15),
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        let request = Request::Rows {
            scope: scope(),
            before_id: None,
            limit: 1,
        };
        let generation = AtomicU64::new(1);
        for _ in 0..2 {
            assert!(matches!(
                execute(
                    &source(),
                    Profile::Official,
                    false,
                    None,
                    &request,
                    1,
                    &generation,
                    None,
                    &mut client
                ),
                Ok(Data::Rows(_))
            ));
        }
        assert_eq!(fs::read(path.join("boots")).unwrap(), b"x");
        drop(client);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn rows_are_descending_bounded_and_snapshot_checked() {
        let request = Request::Rows {
            scope: scope(),
            before_id: None,
            limit: 2,
        };
        let rpc = Arc::new(|v: Value| {
            Ok(if v["before_id"].is_null() {
                json!({"rows":[row(10,101)],"next_before_id":"8","snapshot_last_id":"10"})
            } else {
                json!({"rows":[row(7,102)],"next_before_id":"7","snapshot_last_id":"10"})
            })
        });
        let Data::Rows(page) = run(&request, rpc).unwrap() else {
            panic!()
        };
        assert_eq!(
            page.rows.iter().map(|r| r.packet_id).collect::<Vec<_>>(),
            vec![10, 7]
        );
        assert_eq!(page.next_before_id, Some(7));
        let bad = Arc::new(|_: Value| {
            Ok(
                json!({"rows":[row(9,101),row(10,102)],"next_before_id":null,"snapshot_last_id":"10"}),
            )
        });
        assert!(matches!(run(&request, bad), Err(Failure::Failed(_))));
    }
    #[test]
    fn latest_generation_supersedes_blocked_response() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let gate2 = gate.clone();
        let rpc = Arc::new(move |v: Value| {
            if v["start_ns"] == "100" {
                let (lock, cond) = &*gate2;
                let mut open = lock.lock().unwrap();
                while !*open {
                    open = cond.wait(open).unwrap();
                }
            }
            Ok(json!({"rows":[],"next_before_id":null,"snapshot_last_id":"10"}))
        });
        let view = RangeView::mock(source(), rpc).unwrap();
        let ctx = egui::Context::default();
        view.submit(
            Request::Rows {
                scope: scope(),
                before_id: None,
                limit: 1,
            },
            &ctx,
        )
        .unwrap();
        let mut other = scope();
        other.start_ns = 101;
        let generation = view
            .submit(
                Request::Rows {
                    scope: other,
                    before_id: None,
                    limit: 1,
                },
                &ctx,
            )
            .unwrap();
        {
            let (lock, cond) = &*gate;
            *lock.lock().unwrap() = true;
            cond.notify_all();
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(result) = view.take() {
                assert_eq!(result.generation, generation);
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            thread::yield_now();
        }
    }
}
