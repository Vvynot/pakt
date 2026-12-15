#[cfg(any(target_os = "linux", target_os = "windows"))]
use crate::storage::FrameMeta;
#[cfg(any(target_os = "linux", target_os = "windows", test))]
use crate::storage::Store;
use crate::{
    query,
    storage::{Reader, StoreError},
    wire::{self, valid_id},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
#[cfg(any(target_os = "linux", all(unix, test)))]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
#[cfg(any(target_os = "linux", target_os = "windows", test))]
use std::time::{SystemTime, UNIX_EPOCH};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
    thread::JoinHandle,
};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::{
    thread,
    time::{Duration, Instant},
};

const SESSION_BUDGET: u64 = 8192;
#[cfg(all(test, target_os = "linux"))]
static TEST_PAUSE_PENDING: AtomicBool = AtomicBool::new(false);
#[cfg(all(test, target_os = "linux"))]
static TEST_PENDING_REACHED: AtomicBool = AtomicBool::new(false);
#[cfg(all(test, target_os = "linux"))]
static TEST_COMMIT_ROUTE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
const MAX_SESSIONS: usize = 256;
const MAX_SESSION_PAGE: usize = 32;
#[cfg(any(target_os = "linux", target_os = "windows", all(unix, test)))]
const MIN_FREE_BYTES: u64 = 128 * 1024 * 1024;
const MIN_SEGMENT: u64 = 65_600;
#[cfg(any(target_os = "linux", target_os = "windows"))]
const MAX_INTERFACES: usize = 512;
#[cfg(target_os = "linux")]
const CAPTURE_RCVBUF: i32 = 4 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct Limits {
    pub quota: u64,
    pub segment: u64,
    pub auto_prune_stopped: bool,
    #[cfg(unix)]
    pub keep_stopped_index: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            quota: 512 * 1024 * 1024,
            segment: 32 * 1024 * 1024,
            auto_prune_stopped: false,
            #[cfg(unix)]
            keep_stopped_index: true,
        }
    }
}

impl Limits {
    fn index_budget(self) -> u64 {
        self.quota.saturating_mul(4).clamp(8 * 1024 * 1024, 2 * 1024 * 1024 * 1024)
    }

    pub fn validate(self) -> Result<(), RpcError> {
        if self.quota < SESSION_BUDGET + MIN_SEGMENT
            || self.segment < MIN_SEGMENT
            || self.segment > self.quota - SESSION_BUDGET
        {
            return Err(RpcError::invalid(format!("segment must be at least {MIN_SEGMENT} bytes and leave {SESSION_BUDGET} bytes for session metadata within the quota")));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct RpcError {
    pub code: &'static str,
    pub message: String,
}

impl RpcError {
    pub fn new(code: &'static str, message: impl ToString) -> Self {
        Self {
            code,
            message: message.to_string(),
        }
    }

    pub fn invalid(message: impl ToString) -> Self {
        Self::new("invalid_request", message)
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for RpcError {}

fn is_disk_full(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(libc::ENOSPC)
    }
    #[cfg(windows)]
    {
        // ERROR_DISK_FULL (112) and ERROR_HANDLE_DISK_FULL (39).
        matches!(error.raw_os_error(), Some(112 | 39))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = error;
        false
    }
}

impl From<StoreError> for RpcError {
    fn from(error: StoreError) -> Self {
        match error {
            #[cfg(any(target_os = "linux", target_os = "windows", test))]
            StoreError::Quota => Self::new("quota", error),
            StoreError::Io(ref io_error) if is_disk_full(io_error) => Self::new("disk_full", error),
            _ => Self::new("storage_error", error),
        }
    }
}

impl From<io::Error> for RpcError {
    fn from(error: io::Error) -> Self {
        if is_disk_full(&error) {
            return Self::new("disk_full", error);
        }
        Self::new("storage_error", error)
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Running,
    Stopping,
    Stopped,
    Failed,
    Interrupted,
}

impl State {
    fn active(self) -> bool {
        matches!(self, Self::Running | Self::Stopping)
    }
}

fn default_linktype_ethernet() -> u32 {
    1
}

fn default_backend() -> String {
    "linux-af-packet".into()
}

fn default_timestamp_source() -> String {
    "kernel-so-timestampns-realtime".into()
}

/// A conservative certificate for readers which skipped one or more live
/// updates. Every frame after `last_regression` has a timestamp no earlier
/// than any preceding timestamp. This also accounts for reordered batches.
#[derive(Clone, Default)]
struct AppendOrder {
    observations: u64,
    last_regression: u64,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Session {
    // Only an uninterrupted writer can certify the prefix. A reopened
    // session has no ordering proof and falls back to ordinary queries.
    #[serde(skip)]
    append_order: Option<AppendOrder>,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<String>,
    interface: String,
    #[serde(default = "default_linktype_ethernet")]
    pub linktype: u32,
    #[serde(default = "default_backend")]
    pub backend: String,
    #[serde(default = "default_timestamp_source")]
    timestamp_source: String,
    state: State,
    stop_reason: Option<String>,
    message: Option<String>,
    started_ns: u64,
    ended_ns: Option<u64>,
    first_ns: Option<u64>,
    last_ns: Option<u64>,
    pub packets: u64,
    truncated: Option<u64>,
    kernel_dropped: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    queue_dropped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peak_queued_frames: Option<u64>,
    observed_uncommitted: Option<u64>,
    kernel_buffer_bytes: Option<u32>,
    used_bytes: Option<u64>,
    recovery_state: Option<RecoveryState>,
    quota_bytes: u64,
    pub sealed_segments: u64,
}

impl Session {
    /// Only a stopped, unambiguous receipt can outlive a query worker. A
    /// checkpoint from a crashed recorder remains readable via the ordinary path.
    #[cfg(unix)]
    pub(crate) fn reusable_projection(&self) -> bool {
        self.state == State::Stopped
            && self.generation.is_some()
            && self.recovery_state.is_none()
            && self.observed_uncommitted == Some(0)
            && self.packets > 0
            && self.sealed_segments > 0
    }

    #[cfg(any(target_os = "linux", target_os = "windows", test))]
    fn running(
        session_id: String,
        interface: String,
        quota_bytes: u64,
        kernel_buffer_bytes: Option<u32>,
    ) -> Self {
        Self {
            append_order: Some(AppendOrder::default()),
            session_id,
            generation: None,
            interface,
            linktype: default_linktype_ethernet(),
            backend: default_backend(),
            timestamp_source: default_timestamp_source(),
            state: State::Running,
            stop_reason: None,
            message: None,
            started_ns: now_ns(),
            ended_ns: None,
            first_ns: None,
            last_ns: None,
            packets: 0,
            truncated: Some(0),
            kernel_dropped: None,
            queue_dropped: None,
            peak_queued_frames: None,
            observed_uncommitted: Some(0),
            kernel_buffer_bytes,
            used_bytes: Some(0),
            recovery_state: None,
            quota_bytes,
            sealed_segments: 0,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "windows", test))]
    fn observe_timestamp(&mut self, timestamp: u64) {
        if let Some(order) = &mut self.append_order {
            order.observations += 1;
            if self.last_ns.is_some_and(|high| timestamp < high) {
                order.last_regression = order.observations;
            }
        }
        self.first_ns = Some(self.first_ns.map_or(timestamp, |old| old.min(timestamp)));
        self.last_ns = Some(self.last_ns.map_or(timestamp, |old| old.max(timestamp)));
    }

    fn ordered_after(&self) -> Option<u64> {
        self.append_order.as_ref()
            .filter(|p| p.observations == self.packets && self.packets > 0)
            .map(|p| p.last_regression)
    }

    fn wire(&self, project_used: Option<u64>, project_quota: u64) -> Value {
        json!({
            "session_id": self.session_id, "generation": self.generation, "interface": self.interface, "backend": self.backend,
            "state": self.state, "stop_reason": self.stop_reason, "message": self.message,
            "started_ns": self.started_ns.to_string(), "ended_ns": self.ended_ns.map(|n| n.to_string()),
            "first_ns": self.first_ns.map(|n| n.to_string()), "last_ns": self.last_ns.map(|n| n.to_string()),
            "ordered_after": self.ordered_after().map(|n| n.to_string()),
            "packets": self.packets.to_string(), "truncated": self.truncated.map(|n| n.to_string()),
            "kernel_dropped": self.kernel_dropped.map(|n| n.to_string()),
            "queue_dropped": self.queue_dropped.map(|n| n.to_string()),
            "peak_queued_frames": self.peak_queued_frames.map(|n| n.to_string()),
            "observed_uncommitted": self.observed_uncommitted.map(|n| n.to_string()),
            "kernel_buffer_bytes": self.kernel_buffer_bytes.map(|n| n.to_string()),
            "used_bytes": self.used_bytes.map(|n| n.to_string()), "quota_bytes": self.quota_bytes.to_string(),
            "storage_usage_basis": match self.used_bytes {
                None => "unknown",
                Some(_) if self.state.active() => "capture_checkpoint",
                Some(_) => "filesystem_snapshot",
            },
            "recovery_state": self.recovery_state,
            "project_used_bytes": project_used.map(|n| n.to_string()), "project_quota_bytes": project_quota.to_string(),
            "linktype": self.linktype, "snaplen": 65_535, "timestamp_source": self.timestamp_source,
        })
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum RecoveryState {
    Checkpoint,
    Unavailable,
    ReceiptNotPersisted,
}

struct Active {
    id: String,
    cancel: Arc<AtomicBool>,
    worker: JoinHandle<()>,
}

struct Registry {
    sessions: BTreeMap<String, Session>,
    active: Option<Active>,
    detached_usage: Option<u64>,
    shutting_down: bool,
}

impl Registry {
    fn usage(&self) -> Option<u64> {
        self.sessions
            .values()
            .try_fold(self.detached_usage?, |total, session| {
                total
                    .checked_add(SESSION_BUDGET)?
                    .checked_add(session.used_bytes?)
            })
    }

    #[cfg(any(target_os = "linux", target_os = "windows", test))]
    fn audit_usage(
        &mut self,
        root: &Path,
    ) -> Result<(BTreeMap<String, SessionUsage>, u64), RpcError> {
        // Invalidate the displayed total before auditing. A failed audit provides no safe budget.
        self.detached_usage = None;
        let disk = inventory(root)?;
        if self.sessions.keys().any(|id| !disk.contains_key(id)) {
            return Err(RpcError::new(
                "storage_error",
                "registered session directory is missing",
            ));
        }
        let mut other = 0;
        for (id, usage) in &disk {
            if let Some(session) = self.sessions.get_mut(id) {
                session.used_bytes = Some(usage.records);
                other = add_bytes(other, usage.receipts - SESSION_BUDGET)?;
            } else {
                other = add_bytes(other, add_bytes(usage.records, usage.receipts)?)?;
            }
        }
        self.detached_usage = Some(other);
        let charged = self
            .usage()
            .ok_or_else(|| RpcError::new("storage_error", "cannot total retained capture files"))?;
        Ok((disk, charged))
    }
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn available_capture_quota(
    project_quota: u64,
    charged: u64,
    count: usize,
) -> Result<u64, RpcError> {
    if count >= MAX_SESSIONS {
        return Err(RpcError::new(
            "quota",
            "retained session count limit reached",
        ));
    }
    let remaining = project_quota
        .saturating_sub(charged)
        .saturating_sub(SESSION_BUDGET);
    if remaining < MIN_SEGMENT {
        return Err(RpcError::new("quota", "project capture quota reached"));
    }
    Ok(remaining)
}

#[cfg(all(test, unix))]
#[path = "projection_tests.rs"]
mod projection_tests;

pub struct Agent {
    root: PathBuf,
    limits: Limits,
    capture_interfaces: Vec<String>,
    host: String,
    registry: Arc<Mutex<Registry>>,
    // Legacy range reads, indexed investigation, and individual packet
    // details each have a nonblocking slot. An index catch-up transaction
    // must not block a different client's already committed range read.
    query: Mutex<()>,
    indexed_query: Mutex<()>,
    detail_query: Mutex<()>,
    analysis: Mutex<crate::projection::Cache>,
}

// Reading the worker's effective capabilities does not open a packet socket.
// A missing bit rules out capture. A set bit cannot rule out other restrictions.
#[cfg(any(target_os = "linux", test))]
fn packet_permission_hint(status: &str) -> &'static str {
    const NET_RAW: u64 = 1 << 13; // linux/capability.h
    match status.lines().find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|s| u64::from_str_radix(s.trim(), 16).ok()) {
        Some(bits) if bits & NET_RAW == 0 => "missing_net_raw",
        _ => "unknown",
    }
}

#[test]
fn preflight_never_claims_that_capture_will_succeed() {
    assert_eq!(packet_permission_hint("CapPrm:	2000
CapEff:	0000000000000000
"), "missing_net_raw");
    for s in ["CapEff:	00002000", "CapEff: -", "CapPrm: 0"] {
        assert_eq!(packet_permission_hint(s), "unknown");
    }
}

impl Agent {
    pub fn open(
        state_dir: &Path,
        limits: Limits,
        capture_interfaces: Vec<String>,
    ) -> Result<Self, RpcError> {
        let root = state_dir.join("sessions");
        private_dir(&root)?;
        let mut sessions = BTreeMap::new();
        let mut detached_usage = 0u64;
        for (id, usage) in inventory(&root)? {
            match load_session(&root.join(&id), &id, usage.records) {
                Ok(session) => {
                    detached_usage = add_bytes(detached_usage, usage.receipts - SESSION_BUDGET)?;
                    sessions.insert(id, session);
                }
                Err(error) => {
                    // Preserve and charge orphaned files even without a usable receipt.
                    detached_usage =
                        add_bytes(detached_usage, add_bytes(usage.records, usage.receipts)?)?;
                    eprintln!("session {id} unavailable: {error}");
                }
            }
        }
        Ok(Self {
            root,
            limits,
            capture_interfaces,
            host: hostname(),
            query: Mutex::new(()),
            indexed_query: Mutex::new(()),
            detail_query: Mutex::new(()),
            #[cfg(unix)]
            analysis: Mutex::new(crate::projection::Cache::open(
                state_dir, limits.keep_stopped_index, limits.index_budget(),
                |id, generation, n| sessions.get(id).is_some_and(|s|
                    s.reusable_projection() && s.packets == n &&
                    s.generation.as_deref() == Some(generation)),
            )),
            #[cfg(not(unix))]
            analysis: Mutex::new(crate::projection::Cache::open_non_unix(state_dir)),
            registry: Arc::new(Mutex::new(Registry {
                sessions,
                active: None,
                detached_usage: Some(detached_usage),
                shutting_down: false,
            })),
        })
    }

    pub fn dispatch(&self, op: &str, args: Map<String, Value>) -> Result<Value, RpcError> {
        match op {
            "hello" => {
                from_args::<NoArgs>(args)?;
                let backend: Option<&str> = if cfg!(target_os = "linux") {
                    Some("linux-af-packet")
                } else if cfg!(target_os = "windows") {
                    Some("windows-raw-ip")
                } else {
                    None
                };
                Ok(json!({
                    "platform": std::env::consts::OS, "host": self.host,
                    "live_capture": cfg!(any(target_os = "linux", target_os = "windows")),
                    "backend": backend,
                    "max_rows": query::MAX_ROWS, "max_buckets": query::MAX_BUCKETS,
                    "max_frames": query::MAX_FRAMES,
                    "frames_b64": 1,
                    "export_b64_max": query::MAX_B64_CHUNK,
                    "frames_head": 1,
                    "range_view": 1,
                    "workbench_query": 1,
                    "workbench_compare": 1,
                    "workbench_review": 1,
                    "workbench_binding": 1,
                    "workbench_vlan": 1,
                    "workbench_lanes": 1,
                    "workbench_export": 1,
                    "packet_snapshot": 1,
                    "session_generation": 1,
                    "range_bucket_protocols": 1,
                    "process_attribution": 1,
                    "max_request_bytes": wire::MAX_REQUEST, "max_response_bytes": wire::MAX_RESPONSE,
                    "control_traffic": "captured_if_observed", "capture_interfaces": self.capture_interfaces,
                    "kernel_drops_during_capture": "unknown_until_stop",
                }))
            }
            "interfaces" => {
                from_args::<NoArgs>(args)?;
                self.interfaces()
            }
            "sessions" => self.sessions(from_args(args)?),
            "start" => self.start(from_args(args)?),
            "status" => self.status(from_args(args)?),
            "stop" => self.stop(from_args(args)?),
            "workbench_v2" => {
                let args: crate::projection::Args = from_args(args)?;
                if !valid_generation(&args.generation) {
                    return Err(RpcError::invalid("invalid generation"));
                }
                let (session, _slot) = self.query_session(&args.session_id, op)?;
                self.check_generation(&args.session_id, &args.generation, &session)?;
                #[cfg(any(target_os = "linux", target_os = "windows", all(unix, test)))]
                ensure_free(&self.root, 0)?;
                let mut cache = self
                    .analysis
                    .lock()
                    .map_err(|_| RpcError::new("analysis_error", "analysis unavailable"))?;
                let budget = self.limits.index_budget();
                let mut reply = cache.query(
                    &args,
                    &session,
                    self.root
                        .parent()
                        .ok_or_else(|| RpcError::invalid("invalid state directory"))?,
                    &self.capture_path(&args.session_id),
                    budget,
                )?;
                self.check_generation(&args.session_id, &args.generation, &session)?;
                reply["binding"] = json!(args
                    .request
                    .binding(&args.session_id, &args.generation)
                    .map_err(RpcError::invalid)?);
                reply["generation"] = json!(args.generation);
                Ok(reply)
            }
            "range_rows_v2" | "range_buckets_v2" | "packet_at_v2" => {
                let mut args = args;
                let generation = args
                    .remove("generation")
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .filter(|v| valid_generation(v))
                    .ok_or_else(|| RpcError::invalid("invalid generation"))?;
                let id = args
                    .get("session_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| RpcError::invalid("missing session ID"))?
                    .to_owned();
                let (session, _worker) = self.query_session(&id, op)?;
                self.check_generation(&id, &generation, &session)?;
                let result = query::dispatch(
                    op.strip_suffix("_v2").unwrap(),
                    args,
                    &self.capture_path(&id),
                    &session,
                )?;
                self.check_generation(&id, &generation, &session)?;
                let mut result = result;
                result["generation"] = json!(generation);
                Ok(result)
            }
            "frames" | "segments" | "export_chunk" => {
                let mut args = args;
                let generation = match args.remove("generation") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(value)) if valid_generation(&value) => Some(value),
                    Some(_) => return Err(RpcError::invalid("invalid generation")),
                };
                let id = args
                    .get("session_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| RpcError::invalid("missing session ID"))?
                    .to_owned();
                let (session, _worker) = self.query_session(&id, op)?;
                let path = self.capture_path(&id);
                if let Some(generation) = generation.as_deref() {
                    self.check_generation(&id, generation, &session)?;
                }
                let mut result = query::dispatch(op, args, &path, &session)?;
                if let Some(generation) = generation {
                    self.check_generation(&id, &generation, &session)?;
                    result["generation"] = json!(generation);
                }
                Ok(result)
            }
            "rows" | "buckets" | "packet" | "packet_at" | "range_buckets" | "range_rows" => {
                let id = args
                    .get("session_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| RpcError::invalid("missing session ID"))?;
                let (session, _worker) = self.query_session(id, op)?;
                let path = self.capture_path(id);
                query::dispatch(op, args, &path, &session)
            }
            _ => Err(RpcError::new("unsupported", "unknown operation")),
        }
    }

    fn check_generation(
        &self,
        id: &str,
        expected: &str,
        session: &Session,
    ) -> Result<(), RpcError> {
        if session.generation.as_deref() != Some(expected) {
            return Err(RpcError::new(
                "stale_generation",
                "recording generation changed",
            ));
        }
        let path = self.root.join(id);
        checked_directory(&path)?;
        let mut file = open_readonly_nofollow(&path.join("session.json"))?;
        if !file.metadata()?.is_file() {
            return Err(RpcError::new("storage_error", "invalid session receipt"));
        }
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take(SESSION_BUDGET / 2 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > (SESSION_BUDGET / 2) as usize {
            return Err(RpcError::new("storage_error", "session metadata too large"));
        }
        let current: Session =
            serde_json::from_slice(&bytes).map_err(|e| RpcError::new("storage_error", e))?;
        if current.session_id != id || current.generation.as_deref() != Some(expected) {
            return Err(RpcError::new(
                "stale_generation",
                "recording generation changed",
            ));
        }
        Ok(())
    }

    fn capture_path(&self, id: &str) -> PathBuf {
        self.root.join(id).join("records")
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    fn interfaces(&self) -> Result<Value, RpcError> {
        Ok(json!({"interfaces": []}))
    }

    #[cfg(target_os = "linux")]
    fn interfaces(&self) -> Result<Value, RpcError> {
        let interfaces = protocol_analyzer_core::linux::list_interfaces()
            .map_err(|error| RpcError::new("capture_error", error))?;
        let more_interfaces = interfaces.len() > MAX_INTERFACES;
        let interfaces: Vec<_> = interfaces.into_iter().take(MAX_INTERFACES).map(|interface| {
            let supported = interface.supported && self.allowed_interface(&interface.name);
            json!({"name": interface.name, "hardware_type": interface.hardware_type, "state": interface.state, "supported": supported})
        }).collect();
        let status = fs::read_to_string("/proc/thread-self/status").unwrap_or_default();
        Ok(json!({
            "interfaces": interfaces,
            "more_interfaces": more_interfaces,
            "capture_permission": packet_permission_hint(&status),
        }))
    }

    #[cfg(target_os = "windows")]
    fn interfaces(&self) -> Result<Value, RpcError> {
        let interfaces = protocol_analyzer_core::windows::list_raw_interfaces()
            .map_err(|error| RpcError::new("capture_error", error))?;
        let more_interfaces = interfaces.len() > MAX_INTERFACES;
        let interfaces: Vec<_> = interfaces
            .into_iter()
            .take(MAX_INTERFACES)
            .map(|interface| {
                let supported = self.allowed_interface(&interface.id);
                json!({
                    "name": interface.id,
                    "hardware_type": protocol_analyzer_core::windows::windows_parse::LINKTYPE_RAW,
                    "state": "up",
                    "supported": supported,
                })
            })
            .collect();
        Ok(json!({"interfaces": interfaces, "more_interfaces": more_interfaces}))
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    fn allowed_interface(&self, name: &str) -> bool {
        valid_interface(name)
            && (self.capture_interfaces.is_empty()
                || self
                    .capture_interfaces
                    .iter()
                    .any(|allowed| allowed == name))
    }

    fn sessions(&self, args: SessionPage) -> Result<Value, RpcError> {
        let after = args.after_session_id.as_deref().unwrap_or("");
        if !after.is_empty() && !valid_id(after) {
            return Err(RpcError::invalid("invalid session cursor"));
        }
        let limit = bounded(args.limit, MAX_SESSION_PAGE)?;
        let registry = lock(&self.registry)?;
        let mut sessions: Vec<_> = registry
            .sessions
            .iter()
            .filter(|(id, _)| id.as_str() > after)
            .take(limit + 1)
            .collect();
        let next = if sessions.len() > limit {
            sessions.pop();
            sessions.last().map(|(id, _)| id.as_str())
        } else {
            None
        };
        let usage = registry.usage();
        let sessions: Vec<_> = sessions
            .into_iter()
            .map(|(_, session)| session.wire(usage, self.limits.quota))
            .collect();
        Ok(json!({"sessions": sessions, "next_after_session_id": next}))
    }

    fn status(&self, args: SessionArgs) -> Result<Value, RpcError> {
        let (session, response) = {
            let registry = lock(&self.registry)?;
            let session = find(&registry, &args.session_id)?.clone();
            let response = session.wire(registry.usage(), self.limits.quota);
            (session, response)
        };
        if let Some(generation) = args.generation.as_deref() {
            if !valid_generation(generation) {
                return Err(RpcError::invalid("invalid generation"));
            }
            self.check_generation(&args.session_id, generation, &session)?;
        }
        Ok(response)
    }

    fn session(&self, id: &str) -> Result<Session, RpcError> {
        Ok(find(&*lock(&self.registry)?, id)?.clone())
    }

    fn query_session(&self, id: &str, op: &str) -> Result<(Session, MutexGuard<'_, ()>), RpcError> {
        let slot = match op {
            "packet" | "packet_at" | "packet_at_v2" => &self.detail_query,
            "workbench_v2" => &self.indexed_query,
            _ => &self.query,
        };
        // Acquire the query slot while the session is still registered so
        // retention cannot remove it between the lookup and the file reads.
        let registry = lock(&self.registry)?;
        let session = find(&registry, id)?;
        let worker = try_query_slot(slot)?;
        Ok((session.clone(), worker))
    }

    #[cfg(any(target_os = "linux", target_os = "windows", test))]
    fn prepare_capture<T>(
        &self,
        registry: &mut Registry,
        id: &str,
        open_source: impl FnOnce() -> Result<T, RpcError>,
    ) -> Result<(u64, T), RpcError> {
        let (disk, mut charged) = registry.audit_usage(&self.root)?;
        let mut quota = available_capture_quota(self.limits.quota, charged, disk.len());
        let fits_segment = |quota: &Result<u64, RpcError>| {
            quota
                .as_ref()
                .is_ok_and(|bytes| *bytes >= self.limits.segment)
        };
        if !self.limits.auto_prune_stopped || fits_segment(&quota) {
            let quota = quota?;
            let source = open_source()?;
            ensure_free(&self.root, 0)?;
            return Ok((quota, source));
        }

        let mut stopped: Vec<_> = disk
            .iter()
            .filter_map(|(id, usage)| {
                let session = registry.sessions.get(id)?;
                (!session.state.active()
                    && registry
                        .active
                        .as_ref()
                        .is_none_or(|active| &active.id != id))
                .then_some((session.started_ns, id, usage))
            })
            .collect();
        stopped.sort_unstable_by_key(|&(started_ns, id, _)| (started_ns, id));

        let mut reclaimed = 0;
        let mut prune_count = 0;
        for (_, _, usage) in &stopped {
            charged -= add_bytes(usage.records, usage.receipts)?;
            reclaimed = add_bytes(reclaimed, usage.reclaimable)?;
            prune_count += 1;
            quota = available_capture_quota(self.limits.quota, charged, disk.len() - prune_count);
            if fits_segment(&quota) {
                break;
            }
        }
        let quota = quota?;
        if quota < self.limits.segment {
            return Err(RpcError::new("quota", "project capture quota reached"));
        }

        if self.root.join(id).try_exists()? {
            return Err(RpcError::new(
                "conflict",
                "session ID is already reserved on disk",
            ));
        }
        ensure_free(&self.root, reclaimed)?;
        // A rejected interface or failed socket open must leave history intact.
        let source = open_source()?;
        let _query = try_query_slot(&self.query)?;
        let _detail_query = try_query_slot(&self.detail_query)?;
        let _indexed_query = try_query_slot(&self.indexed_query)?;
        for (_, id, usage) in stopped.into_iter().take(prune_count) {
            checked_directory(&self.root)?;
            let path = self.root.join(id);
            checked_directory(&path)?;
            // IDs were validated by the inventory; remove_dir_all does not follow symlinks.
            let detached_usage = registry.detached_usage.take();
            fs::remove_dir_all(&path)?;
            if let Some(state) = self.root.parent() {
                if let Ok(mut cache) = self.analysis.lock() {
                    cache.forget(state, id);
                }
            }
            registry.sessions.remove(id);
            registry.detached_usage =
                detached_usage.map(|used| used - (usage.receipts - SESSION_BUDGET));
            #[cfg(unix)]
            File::open(&self.root)?.sync_all()?;
        }
        Ok((quota, source))
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    fn start(&self, args: StartArgs) -> Result<Value, RpcError> {
        let _ = (args.session_id, args.interface);
        Err(RpcError::new(
            "unsupported",
            "live capture requires Linux AF_PACKET or Windows raw IP",
        ))
    }

    #[cfg(any(target_os = "linux", target_os = "windows", test))]
    fn reclaim_finished_active(&self, registry: &mut Registry) -> Result<(), RpcError> {
        if let Some(active) = &registry.active {
            if !active.worker.is_finished() {
                return Err(RpcError::new("busy", "another capture is active"));
            }
        }
        let Some(completed) = registry.active.take() else {
            return Ok(());
        };
        let panicked = completed.worker.join().is_err();
        if let Some(session) = registry.sessions.get_mut(&completed.id) {
            if panicked || session.state.active() {
                if session.state.active() {
                    session.observed_uncommitted = None;
                }
                session.state = State::Failed;
                if session.stop_reason.is_none() {
                    session.stop_reason = Some("capture_error".into());
                }
                if session.message.is_none() {
                    session.message = Some(if panicked {
                        "capture worker panicked".into()
                    } else {
                        "capture worker exited unexpectedly".into()
                    });
                }
                if session.ended_ns.is_none() {
                    session.ended_ns = Some(now_ns());
                }
                let path = self.root.join(&completed.id);
                session.used_bytes = record_usage(&path.join("records")).ok();
                if let Err(error) = persist(&path, session) {
                    session.recovery_state = Some(RecoveryState::ReceiptNotPersisted);
                    session.message = Some(format!(
                        "capture worker failed and receipt could not be persisted: {}",
                        error.message
                    ));
                }
            }
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn start(&self, args: StartArgs) -> Result<Value, RpcError> {
        use protocol_analyzer_core::windows::{
            list_raw_interfaces,
            windows_parse::{parse_windows_interface_id, WindowsInterfaceId, LINKTYPE_RAW},
            ErrorKind as WindowsErrorKind, WindowsRawCapture,
        };
        if !valid_id(&args.session_id) || !valid_interface(&args.interface) {
            return Err(RpcError::invalid("invalid session ID or interface name"));
        }
        let mut registry = lock(&self.registry)?;
        if let Some(existing) = registry.sessions.get(&args.session_id) {
            return if existing.interface == args.interface {
                Ok(existing.wire(registry.usage(), self.limits.quota))
            } else {
                Err(RpcError::new(
                    "conflict",
                    "session ID already belongs to another interface",
                ))
            };
        }
        if registry.shutting_down {
            return Err(RpcError::new("busy", "agent is stopping"));
        }
        self.reclaim_finished_active(&mut registry)?;
        let (quota, source) = self.prepare_capture(&mut registry, &args.session_id, || {
            if !self.allowed_interface(&args.interface) {
                return Err(RpcError::new(
                    "unsupported",
                    "interface is outside the service capture scope",
                ));
            }
            let ip = match parse_windows_interface_id(&args.interface) {
                Ok(WindowsInterfaceId::Raw(ip)) => ip,
                Ok(WindowsInterfaceId::Pktmon(_)) => {
                    return Err(RpcError::new(
                        "unsupported",
                        "Windows agent live capture supports raw:<ipv4> interfaces",
                    ));
                }
                Err(message) => return Err(RpcError::invalid(message)),
            };
            let known =
                list_raw_interfaces().map_err(|error| RpcError::new("capture_error", error))?;
            if !known.iter().any(|interface| interface.id == args.interface) {
                return Err(RpcError::new(
                    "unsupported",
                    "selected interface is unavailable",
                ));
            }
            WindowsRawCapture::start(ip, "").map_err(|error| {
                if error.kind == WindowsErrorKind::PermissionDenied {
                    RpcError::new("permission_denied", error.message)
                } else {
                    RpcError::new("capture_error", error.message)
                }
            })
        })?;
        let id = args.session_id;
        let mut session = Session::running(id.clone(), args.interface, quota, None);
        session.linktype = LINKTYPE_RAW;
        session.backend = "windows-raw-ip".into();
        session.timestamp_source = "windows-filetime-utc".into();
        session.generation = Some(new_generation()?);
        let path = self.root.join(&id);
        // Exclusively create the ID. A damaged/orphaned ID remains reserved for inspection.
        create_exclusive_private_dir(&path).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                RpcError::new("conflict", "session ID is already reserved on disk")
            } else {
                error.into()
            }
        })?;
        if let Err(error) = persist(&path, &session) {
            registry.detached_usage = registry
                .detached_usage
                .and_then(|used| used.checked_add(SESSION_BUDGET));
            return Err(error);
        }
        registry.sessions.insert(id.clone(), session.clone());
        let store = match Store::open_with_linktype(
            path.join("records"),
            quota,
            self.limits.segment.min(quota),
            session.linktype,
        ) {
            Ok(store) => store,
            Err(error) => {
                let error = RpcError::from(error);
                fail_start(&path, &mut registry, &id, &error);
                return Err(error);
            }
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker_registry = Arc::clone(&self.registry);
        let worker_path = path.clone();
        let worker_session = session.clone();
        let worker = match thread::Builder::new()
            .name("agent-capture".into())
            .spawn(move || {
                capture_windows(
                    worker_path,
                    worker_session,
                    store,
                    source,
                    worker_cancel,
                    worker_registry,
                );
            }) {
            Ok(worker) => worker,
            Err(error) => {
                let error = RpcError::new(
                    "capture_error",
                    format!("cannot start capture worker: {error}"),
                );
                fail_start(&path, &mut registry, &id, &error);
                return Err(error);
            }
        };
        registry.active = Some(Active { id, cancel, worker });
        Ok(session.wire(registry.usage(), self.limits.quota))
    }

    #[cfg(target_os = "linux")]
    fn start(&self, args: StartArgs) -> Result<Value, RpcError> {
        use protocol_analyzer_core::linux::PacketSocket;
        if !valid_id(&args.session_id) || !valid_interface(&args.interface) {
            return Err(RpcError::invalid("invalid session ID or interface name"));
        }
        let mut registry = lock(&self.registry)?;
        if let Some(existing) = registry.sessions.get(&args.session_id) {
            return if existing.interface == args.interface {
                Ok(existing.wire(registry.usage(), self.limits.quota))
            } else {
                Err(RpcError::new(
                    "conflict",
                    "session ID already belongs to another interface",
                ))
            };
        }
        if registry.shutting_down {
            return Err(RpcError::new("busy", "agent is stopping"));
        }
        self.reclaim_finished_active(&mut registry)?;
        let (quota, source) = self.prepare_capture(&mut registry, &args.session_id, || {
            if !self.allowed_interface(&args.interface) {
                return Err(RpcError::new(
                    "unsupported",
                    "interface is outside the service capture scope",
                ));
            }
            let known = protocol_analyzer_core::linux::list_interfaces()
                .map_err(|error| RpcError::new("capture_error", error))?;
            if !known
                .iter()
                .any(|interface| interface.name == args.interface && interface.supported)
            {
                return Err(RpcError::new(
                    "unsupported",
                    "selected interface is unavailable or has an unsupported link type",
                ));
            }
            PacketSocket::buffered(&args.interface, CAPTURE_RCVBUF).map_err(|error| {
                if error.kind() == io::ErrorKind::PermissionDenied {
                    RpcError::new(
                        "permission_denied",
                        format!("AF_PACKET capture requires permission: {error}"),
                    )
                } else {
                    RpcError::new("capture_error", format!("AF_PACKET: {error}"))
                }
            })
        })?;
        let id = args.session_id;
        let mut session = Session::running(
            id.clone(),
            args.interface,
            quota,
            source.receive_buffer_bytes().ok(),
        );
        if source.uses_rx_ring() {
            session.backend = "linux-af-packet-tpacket-v3".into();
            session.timestamp_source = "kernel-tpacket-v3-realtime-ns".into();
        }
        session.generation = Some(new_generation()?);
        let path = self.root.join(&id);
        // Exclusively create the ID. A damaged/orphaned ID remains reserved for inspection.
        create_exclusive_private_dir(&path).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                RpcError::new("conflict", "session ID is already reserved on disk")
            } else {
                error.into()
            }
        })?;
        if let Err(error) = persist(&path, &session) {
            registry.detached_usage = registry
                .detached_usage
                .and_then(|used| used.checked_add(SESSION_BUDGET));
            return Err(error);
        }
        registry.sessions.insert(id.clone(), session.clone());
        let store = match Store::open_with_linktype(
            path.join("records"),
            quota,
            self.limits.segment.min(quota),
            session.linktype,
        ) {
            Ok(store) => store,
            Err(error) => {
                let error = RpcError::from(error);
                fail_start(&path, &mut registry, &id, &error);
                return Err(error);
            }
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker_registry = Arc::clone(&self.registry);
        let worker_path = path.clone();
        let worker_session = session.clone();
        let worker = match thread::Builder::new()
            .name("agent-capture".into())
            .spawn(move || {
                capture(
                    worker_path,
                    worker_session,
                    store,
                    source,
                    worker_cancel,
                    worker_registry,
                );
            }) {
            Ok(worker) => worker,
            Err(error) => {
                let error = RpcError::new(
                    "capture_error",
                    format!("cannot start capture worker: {error}"),
                );
                fail_start(&path, &mut registry, &id, &error);
                return Err(error);
            }
        };
        registry.active = Some(Active { id, cancel, worker });
        Ok(session.wire(registry.usage(), self.limits.quota))
    }

    fn stop(&self, args: SessionArgs) -> Result<Value, RpcError> {
        if let Some(generation) = args.generation.as_deref() {
            if !valid_generation(generation) {
                return Err(RpcError::invalid("invalid generation"));
            }
            let session = self.session(&args.session_id)?;
            self.check_generation(&args.session_id, generation, &session)?;
        }
        let mut registry = lock(&self.registry)?;
        if let Some(generation) = args.generation.as_deref() {
            if find(&registry, &args.session_id)?.generation.as_deref() != Some(generation) {
                return Err(RpcError::new(
                    "stale_generation",
                    "recording generation changed",
                ));
            }
        }
        if find(&registry, &args.session_id)?.state.active() {
            let active = registry
                .active
                .as_ref()
                .filter(|active| active.id == args.session_id)
                .ok_or_else(|| RpcError::new("capture_error", "capture worker no longer exists"))?;
            active.cancel.store(true, Ordering::Release);
            registry.sessions.get_mut(&args.session_id).unwrap().state = State::Stopping;
        }
        Ok(find(&registry, &args.session_id)?.wire(registry.usage(), self.limits.quota))
    }

    pub fn shutdown(&self) -> Result<(), RpcError> {
        let worker = {
            let mut registry = lock(&self.registry)?;
            registry.shutting_down = true;
            registry.active.take()
        };
        if let Some(active) = worker {
            active.cancel.store(true, Ordering::Release);
            active
                .worker
                .join()
                .map_err(|_| RpcError::new("capture_error", "capture worker panicked"))?;
        }
        #[cfg(unix)]
        self.save_last_index();
        Ok(())
    }

    #[cfg(unix)]
    fn save_last_index(&self) {
        // Holding the registry until the nonblocking query reservation mirrors
        // query_session. Do not wait for a client or a long backlog on exit.
        let Ok(registry) = self.registry.lock() else { return };
        let Ok(_worker) = self.indexed_query.try_lock() else { return };
        let Ok(mut cache) = self.analysis.try_lock() else { return };
        let Some((id, generation)) = cache.last_source() else { return };
        let Some(session) = registry.sessions.get(id) else { return };
        if !session.reusable_projection()
            || self.check_generation(id, generation, session).is_err() { return }
        #[cfg(any(target_os="linux",test))]
        if ensure_free(&self.root, 0).is_err() { return }
        let records = self.capture_path(id);
        cache.finish(&records, session, self.limits.index_budget());
    }
}

fn lock(registry: &Mutex<Registry>) -> Result<MutexGuard<'_, Registry>, RpcError> {
    registry
        .lock()
        .map_err(|_| RpcError::new("capture_error", "session manager unavailable"))
}

fn try_query_slot(slot: &Mutex<()>) -> Result<MutexGuard<'_, ()>, RpcError> {
    slot.try_lock()
        .map_err(|_| RpcError::new("busy", "another data query is active; retry"))
}

fn find<'a>(registry: &'a Registry, id: &str) -> Result<&'a Session, RpcError> {
    if !valid_id(id) {
        return Err(RpcError::invalid("invalid session ID"));
    }
    registry
        .sessions
        .get(id)
        .ok_or_else(|| RpcError::new("not_found", "session not found"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoArgs {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionPage {
    after_session_id: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionArgs {
    session_id: String,
    #[serde(default)]
    generation: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartArgs {
    session_id: String,
    interface: String,
}

pub fn from_args<T: serde::de::DeserializeOwned>(args: Map<String, Value>) -> Result<T, RpcError> {
    serde_json::from_value(Value::Object(args)).map_err(RpcError::invalid)
}

pub fn bounded(value: Option<usize>, max: usize) -> Result<usize, RpcError> {
    let value = value.unwrap_or(max);
    if value == 0 || value > max {
        return Err(RpcError::invalid(format!("limit must be in 1..={max}")));
    }
    Ok(value)
}

pub fn valid_interface(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
}

#[cfg(unix)]
fn private_dir(path: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(error)
            if error.kind() == io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(path)?.is_dir() =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

#[cfg(windows)]
fn private_dir(path: &Path) -> io::Result<()> {
    match fs::create_dir(path) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    wire::ensure_windows_regular_dir(path)?;
    wire::harden_windows_owner_only_acl(path)?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn create_exclusive_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(windows)]
    {
        fs::create_dir(path)?;
        wire::ensure_windows_regular_dir(path)?;
        wire::harden_windows_owner_only_acl(path)?;
        Ok(())
    }
}

#[cfg(unix)]
pub(crate) fn open_readonly_nofollow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

#[cfg(windows)]
pub(crate) fn open_readonly_nofollow(path: &Path) -> io::Result<File> {
    wire::open_windows_regular_file(path, OpenOptions::new().read(true))
}

#[cfg(unix)]
fn open_write_pending_nofollow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(windows)]
fn open_write_pending_nofollow(path: &Path) -> io::Result<File> {
    wire::open_windows_regular_file(path, OpenOptions::new().create_new(true).write(true))
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_nanos()).ok())
        .unwrap_or_default()
}

#[cfg(unix)]
fn hostname() -> String {
    let mut bytes = [0u8; 256];
    if unsafe { libc::gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return "unknown".into();
    }
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(windows)]
fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(any(target_os = "linux", all(unix, test)))]
fn ensure_free(path: &Path, reclaimed: u64) -> Result<(), RpcError> {
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(RpcError::invalid)?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(name.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let stats = unsafe { stats.assume_init() };
    let free = (stats.f_bavail as u128).saturating_mul(stats.f_frsize as u128);
    if free.saturating_add(u128::from(reclaimed)) < u128::from(MIN_FREE_BYTES) {
        return Err(RpcError::new(
            "disk_full",
            "filesystem free-space reserve reached",
        ));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn ensure_free(path: &Path, reclaimed: u64) -> Result<(), RpcError> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            directory_name: *const u16,
            free_bytes_available_to_caller: *mut u64,
            total_number_of_bytes: *mut u64,
            total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free_available = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_available,
            &mut total,
            &mut total_free,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    if free_available.saturating_add(reclaimed) < MIN_FREE_BYTES {
        return Err(RpcError::new(
            "disk_full",
            "filesystem free-space reserve reached",
        ));
    }
    Ok(())
}

fn valid_generation(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn new_generation() -> Result<String, RpcError> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(all(windows, any(target_os = "windows", test)))]
fn new_generation() -> Result<String, RpcError> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut std::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let mut bytes = [0u8; 16];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(RpcError::new(
            "storage_error",
            format!(
                "BCryptGenRandom failed with NTSTATUS 0x{:08x}",
                status as u32
            ),
        ));
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn persist(path: &Path, session: &Session) -> Result<(), RpcError> {
    let bytes =
        serde_json::to_vec(session).map_err(|error| RpcError::new("storage_error", error))?;
    if bytes.len() > (SESSION_BUDGET / 2) as usize {
        return Err(RpcError::new(
            "storage_error",
            "session metadata exceeds its reserve",
        ));
    }
    let pending = path.join("session.pending");
    let mut file = open_write_pending_nofollow(&pending)?;
    let write_result = file.write_all(&bytes).and_then(|()| file.sync_data());
    drop(file);
    let result = write_result.and_then(|()| fs::rename(&pending, path.join("session.json")));
    if result.is_err() {
        let _ = fs::remove_file(&pending);
    }
    result?;
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    Ok(())
}

fn add_bytes(a: u64, b: u64) -> Result<u64, RpcError> {
    a.checked_add(b)
        .ok_or_else(|| RpcError::new("storage_error", "capture storage size overflow"))
}

fn checked_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to use a reparse point as a capture directory",
            ));
        }
    }
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "capture path is not a directory",
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn record_usage(path: &Path) -> Result<u64, RpcError> {
    record_sizes(path).map(|(bytes, _)| bytes)
}

fn record_sizes(path: &Path) -> Result<(u64, u64), RpcError> {
    checked_directory(path)?;
    fs::read_dir(path)?.try_fold((0, 0), |(bytes, reclaimable), item| {
        let metadata = item?.metadata()?;
        if !metadata.is_file() {
            return Err(RpcError::new(
                "storage_error",
                "unexpected entry in capture files",
            ));
        }
        Ok((
            add_bytes(bytes, metadata.len())?,
            add_bytes(reclaimable, reclaimable_file_bytes(&metadata))?,
        ))
    })
}

fn reclaimable_file_bytes(metadata: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() == 1 {
            metadata.blocks().saturating_mul(512)
        } else {
            0
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Sparse, reparse-point and compressed files may use less space than their length.
        if metadata.file_attributes() & (0x200 | 0x400 | 0x800) == 0 {
            metadata.len()
        } else {
            0
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        metadata.len()
    }
}

struct SessionUsage {
    records: u64,
    receipts: u64,
    #[cfg(any(target_os = "linux", target_os = "windows", test))]
    reclaimable: u64,
}

fn inventory(root: &Path) -> Result<BTreeMap<String, SessionUsage>, RpcError> {
    checked_directory(root)?;
    let mut sessions = BTreeMap::new();
    for (index, entry) in fs::read_dir(root)?.enumerate() {
        if index >= MAX_SESSIONS {
            return Err(RpcError::new(
                "storage_error",
                "session directory exceeds capacity",
            ));
        }
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let id = name
            .to_str()
            .filter(|id| valid_id(id))
            .ok_or_else(|| RpcError::new("storage_error", "invalid session directory ID"))?;
        checked_directory(&path)?;
        let mut receipt_bytes = 0;
        let mut other_bytes = 0;
        let mut records = (0, 0);
        let mut reclaimable = 0;
        for item in fs::read_dir(&path)? {
            let item = item?;
            let name = item.file_name();
            if name == "records" {
                records = record_sizes(&item.path())?;
            } else {
                let metadata = item.metadata()?;
                if !metadata.is_file() {
                    return Err(RpcError::new(
                        "storage_error",
                        "unexpected entry in session directory",
                    ));
                }
                if name == "session.json" || name == "session.pending" {
                    receipt_bytes = add_bytes(receipt_bytes, metadata.len())?;
                } else {
                    other_bytes = add_bytes(other_bytes, metadata.len())?;
                }
                reclaimable = add_bytes(reclaimable, reclaimable_file_bytes(&metadata))?;
            }
        }
        sessions.insert(
            id.to_owned(),
            SessionUsage {
                records: records.0,
                receipts: add_bytes(receipt_bytes.max(SESSION_BUDGET), other_bytes)?,
                #[cfg(any(target_os = "linux", target_os = "windows", test))]
                reclaimable: add_bytes(records.1, reclaimable)?,
            },
        );
    }
    Ok(sessions)
}

fn load_session(path: &Path, id: &str, records_bytes: u64) -> Result<Session, RpcError> {
    let mut bytes = Vec::new();
    let receipt = open_readonly_nofollow(&path.join("session.json"))?;
    if !receipt.metadata()?.is_file() {
        return Err(RpcError::new(
            "storage_error",
            "session receipt is not a regular file",
        ));
    }
    receipt
        .take(SESSION_BUDGET / 2 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > (SESSION_BUDGET / 2) as usize {
        return Err(RpcError::new("storage_error", "session metadata too large"));
    }
    let mut session: Session =
        serde_json::from_slice(&bytes).map_err(|error| RpcError::new("storage_error", error))?;
    if session.session_id != id || !valid_interface(&session.interface) {
        return Err(RpcError::new(
            "storage_error",
            "session metadata does not match its storage",
        ));
    }
    session.used_bytes = Some(records_bytes);
    if session.state.active() {
        session.state = State::Interrupted;
        session.stop_reason = Some("interrupted".into());
        session.observed_uncommitted = None;
        session.recovery_state = Some(RecoveryState::Checkpoint);
        session.message = Some("recorder exited without a final receipt; only the last acknowledged checkpoint is available".into());
        // Never extend the queryable prefix using index length. A complete extra entry
        // can have reached the file even when its append or sync returned an error.
        if let Err(error) = reopen_checkpoint(&path.join("records"), &mut session) {
            session.state = State::Failed;
            session.stop_reason = Some("recovery_error".into());
            session.recovery_state = Some(RecoveryState::Unavailable);
            session.message = Some(format!("last checkpoint cannot be reopened: {error}"));
            session.packets = 0;
            session.sealed_segments = 0;
            session.first_ns = None;
            session.last_ns = None;
            session.truncated = None;
        }
        // Startup holds the exclusive state lock. A pending leaf from the previous
        // process was never committed, so discard it before creating a new one.
        #[cfg(windows)]
        let _ = fs::remove_file(path.join("session.pending"));
        // An interrupted receipt remains queryable even if the filesystem is full/read-only.
        if let Err(error) = persist(path, &session) {
            eprintln!("session {id} recovery receipt could not be persisted: {error}");
        }
    }
    Ok(session)
}

fn reopen_checkpoint(path: &Path, session: &mut Session) -> Result<(), RpcError> {
    if session.packets == 0 {
        return Ok(());
    }
    let mut reader = Reader::open_with_linktype(path, session.packets, session.linktype)?;
    reader.packet(session.packets - 1)?;
    // At most the active segment was unsealed at the last checkpoint. The reader
    // limits its export to acknowledged records, leaving any raw tail untouched.
    if reader.segment(session.sealed_segments).is_ok() {
        session.sealed_segments += 1;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn fail_start(path: &Path, registry: &mut Registry, id: &str, error: &RpcError) {
    if let Some(session) = registry.sessions.get_mut(id) {
        session.state = State::Failed;
        session.stop_reason = Some(error.code.into());
        session.message = Some(error.message.clone());
        session.ended_ns = Some(now_ns());
        session.used_bytes = record_usage(&path.join("records")).ok();
        let _ = persist(path, session);
    }
}

#[cfg(target_os = "linux")]
fn capture(
    path: PathBuf,
    mut session: Session,
    mut store: Store,
    source: protocol_analyzer_core::linux::PacketSocket,
    cancel: Arc<AtomicBool>,
    registry: Arc<Mutex<Registry>>,
) {
    let source = match crate::ingress::Ingress::open(source, Arc::clone(&cancel)) {
        Ok(s) => s,
        Err(e) => {
            session.ended_ns = Some(now_ns());
            finalize_capture(&path, &mut session, Err(RpcError::new("capture_error", e)));
            if let Err(error) = persist(&path, &session) {
                session.message = Some(format!("receiver setup and receipt failed: {error}"));
                session.recovery_state = Some(RecoveryState::ReceiptNotPersisted);
            }
            publish(&registry, &session);
            return;
        }
    };
    session.queue_dropped = Some(0);
    let mut resolver = protocol_analyzer_core::linux::LinuxProcessResolver::new();
    let mut persisted = Instant::now();
    let mut batch_started = Instant::now();
    let mut pending_bytes = 0usize;
    let mut committed = session.clone();
    let mut persisted_count = 0u64;
    let mut durable_committed = committed.clone();
    let mut storage_failed = false;
    let mut next_free_check = Instant::now() + Duration::from_secs(1);
    let mut reason = loop {
        let now = Instant::now();
        if now >= next_free_check {
            if let Err(error) = ensure_free(&path, 0) {
                break Err(error);
            }
            next_free_check = now + Duration::from_secs(1);
        }
        let receive_timeout = if store.pending_count() == 0 {
            Duration::from_millis(100)
        } else {
            Duration::from_millis(100).saturating_sub(batch_started.elapsed())
        };
        match source.receive(receive_timeout) {
            Ok(Some(frame)) => {
                let Ok(timestamp) = u64::try_from(frame.timestamp.as_nanos()) else {
                    session.observed_uncommitted = Some(1);
                    break Err(RpcError::new(
                        "capture_error",
                        "packet timestamp outside supported range",
                    ));
                };
                if store.would_rotate(frame.data.len()) {
                    if store.pending_count() > 0 {
                        if let Err(error) = commit_batch(
                            &mut store,
                            &mut session,
                            &mut committed,
                            &mut durable_committed,
                            true,
                        ) {
                            storage_failed = true;
                            session.observed_uncommitted = Some(store.pending_count() as u64 + 1);
                            break Err(error);
                        }
                        publish(&registry, &committed);
                        pending_bytes = 0;
                        batch_started = Instant::now();
                    } else if committed.packets != durable_committed.packets {
                        if let Err(error) = store.sync_committed().map_err(RpcError::from) {
                            storage_failed = true;
                            session.observed_uncommitted = Some(1);
                            break Err(error);
                        }
                        durable_committed.clone_from(&committed);
                    }
                }
                let attribution = resolver.resolve(&frame.data, frame.direction);
                let meta = FrameMeta {
                    pid: attribution
                        .as_ref()
                        .and_then(|a| a.process.as_ref())
                        .and_then(|p| p.pid),
                    process_name: attribution
                        .as_ref()
                        .and_then(|a| a.process.as_ref())
                        .and_then(|p| p.name.clone()),
                    direction: frame.direction,
                };
                if let Err(error) = store.append_buffered_with_meta(
                    timestamp,
                    frame.original_len,
                    &frame.data,
                    (!meta.is_empty()).then_some(meta),
                ) {
                    if matches!(error, StoreError::Quota) && store.pending_count() > 0 {
                        if let Err(commit_error) = commit_batch(
                            &mut store,
                            &mut session,
                            &mut committed,
                            &mut durable_committed,
                            true,
                        ) {
                            storage_failed = true;
                            session.observed_uncommitted = Some(store.pending_count() as u64 + 1);
                            break Err(commit_error);
                        }
                    } else if !matches!(error, StoreError::Quota) {
                        storage_failed = true;
                    }
                    session.observed_uncommitted = Some(store.pending_count() as u64 + 1);
                    break Err(error.into());
                }
                pending_bytes += frame.data.len() + 16;
                session.observe_timestamp(timestamp);
                let truncated = u64::from(frame.data.len() < frame.original_len as usize);
                session.truncated = session.truncated.map(|count| count + truncated);
                #[cfg(test)]
                if TEST_PAUSE_PENDING.load(Ordering::SeqCst) {
                    TEST_PENDING_REACHED.store(true, Ordering::SeqCst);
                    let until = Instant::now() + Duration::from_secs(5);
                    while TEST_PAUSE_PENDING.load(Ordering::SeqCst) && Instant::now() < until {
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            }
            Ok(None) => (),
            Err(()) => break Ok("requested"),
        }
        session.queue_dropped = Some(source.dropped());
        session.peak_queued_frames = Some(source.peak_frames());
        // Stop reading the socket immediately but drain already accepted
        // observations. Small tails are committed by finish_storage.
        let full = store.pending_count() >= 512 || pending_bytes >= 2_097_152;
        if cancel.load(Ordering::Acquire) && !full {
            continue;
        }
        let due_durable = persisted.elapsed() >= Duration::from_millis(500);
        if store.pending_count() > 0
            && (store.pending_count() >= 512
                || pending_bytes >= 2_097_152
                || batch_started.elapsed() >= Duration::from_millis(100)
                || due_durable)
        {
            #[cfg(test)]
            TEST_COMMIT_ROUTE.store(1, Ordering::SeqCst);
            if let Err(error) = commit_batch(
                &mut store,
                &mut session,
                &mut committed,
                &mut durable_committed,
                due_durable,
            ) {
                storage_failed = true;
                session.observed_uncommitted = Some(store.pending_count() as u64);
                break Err(error);
            }

            publish(&registry, &committed);
            pending_bytes = 0;
            batch_started = Instant::now();
        }
        if persisted.elapsed() >= Duration::from_millis(500) && committed.packets != persisted_count
        {
            if committed.packets != durable_committed.packets {
                if let Err(error) = store.sync_committed().map_err(RpcError::from) {
                    storage_failed = true;
                    session.observed_uncommitted = Some(store.pending_count() as u64);
                    break Err(error);
                }
                durable_committed.clone_from(&committed);
            }
            // Only a committed prefix is persisted; a new batch may be in flight.
            let pending = store.pending_count() as u64;
            let mut snapshot = durable_committed.clone();
            snapshot.observed_uncommitted = Some(pending);
            if let Err(error) = persist(&path, &snapshot) {
                storage_failed = true;
                session.observed_uncommitted = Some(pending);
                break Err(error);
            }
            publish(&registry, &snapshot);
            persisted_count = snapshot.packets;
            persisted = Instant::now();
        }
    };
    // Stop observing before terminal disk I/O so final kernel stats do not
    // include arrivals while the final batch is being synced.
    let counts = source.finish();
    if let Some(error) = counts.error {
        if reason.is_ok() {
            reason = Err(RpcError::new("capture_error", error))
        }
    }
    session.observed_uncommitted = session
        .observed_uncommitted
        .and_then(|n| n.checked_add(counts.pending));
    let ended_ns = now_ns();
    reason = finish_storage(
        &path,
        &mut store,
        &mut session,
        &mut committed,
        durable_committed,
        storage_failed,
        reason,
    );
    session.kernel_dropped = counts.kernel;
    session.queue_dropped = counts.queue;
    session.peak_queued_frames = Some(counts.peak_frames);
    session.ended_ns = Some(ended_ns);
    finalize_capture(&path, &mut session, reason);
    if let Err(error) = persist(&path, &session) {
        eprintln!(
            "session {} final receipt failed: {error}",
            session.session_id
        );
        session.state = State::Failed;
        session.stop_reason = Some(error.code.into());
        session.recovery_state = Some(RecoveryState::ReceiptNotPersisted);
        session.message = Some(format!(
            "final receipt could not be persisted: {}",
            error.message
        ));
    }
    publish(&registry, &session);
}

#[cfg(target_os = "windows")]
fn capture_windows(
    path: PathBuf,
    mut session: Session,
    mut store: Store,
    source: protocol_analyzer_core::windows::WindowsRawCapture,
    cancel: Arc<AtomicBool>,
    registry: Arc<Mutex<Registry>>,
) {
    use protocol_analyzer_core::windows::{Outcome as WinOutcome, State as WinState};

    let mut persisted = Instant::now();
    let mut batch_started = Instant::now();
    let mut pending_bytes = 0usize;
    let mut committed = session.clone();
    let mut persisted_count = 0u64;
    let mut durable_committed = committed.clone();
    let mut storage_failed = false;
    let mut next_free_check = Instant::now() + Duration::from_secs(1);

    let mut reason = 'outer: loop {
        let stopping = cancel.load(Ordering::Acquire);
        if stopping {
            source.stop();
            let deadline = Instant::now() + Duration::from_secs(1);
            while !matches!(source.state(), WinState::Finished(_)) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(20));
            }
        }
        let finished = match source.state() {
            WinState::Finished(WinOutcome::Failed(error)) => {
                Some(Err(RpcError::new("capture_error", error.message)))
            }
            WinState::Finished(WinOutcome::Completed) => Some(Ok("completed")),
            WinState::Finished(WinOutcome::UserStopped) => Some(Ok("requested")),
            _ if stopping => Some(Err(RpcError::new(
                "capture_error",
                "capture thread did not stop before final drain",
            ))),
            _ => None,
        };
        let now = Instant::now();
        if finished.is_none() && now >= next_free_check {
            if let Err(error) = ensure_free(&path, 0) {
                break Err(error);
            }
            next_free_check = now + Duration::from_secs(1);
        }
        let drained = source.drain_observed(if finished.is_some() { usize::MAX } else { 512 });
        if drained.is_empty() && finished.is_none() {
            let sleep_for = if store.pending_count() == 0 {
                Duration::from_millis(5)
            } else {
                Duration::from_millis(100)
                    .saturating_sub(batch_started.elapsed())
                    .min(Duration::from_millis(5))
            };
            if !sleep_for.is_zero() {
                thread::sleep(sleep_for);
            }
        } else {
            let mut iter = drained.into_iter();
            while let Some(frame) = iter.next() {
                let timestamp = frame.observation.timestamp_ticks.unwrap_or_else(now_ns);
                let data = &frame.observation.data;
                if store.would_rotate(data.len()) {
                    if store.pending_count() > 0 {
                        if let Err(error) = commit_batch(
                            &mut store,
                            &mut session,
                            &mut committed,
                            &mut durable_committed,
                            true,
                        ) {
                            storage_failed = true;
                            session.observed_uncommitted =
                                Some(store.pending_count() as u64 + 1 + iter.len() as u64);
                            break 'outer Err(error);
                        }
                        publish(&registry, &committed);
                        pending_bytes = 0;
                        batch_started = Instant::now();
                    } else if committed.packets != durable_committed.packets {
                        if let Err(error) = store.sync_committed().map_err(RpcError::from) {
                            storage_failed = true;
                            session.observed_uncommitted =
                                Some(store.pending_count() as u64 + 1 + iter.len() as u64);
                            break 'outer Err(error);
                        }
                        durable_committed.clone_from(&committed);
                    }
                }
                let meta = FrameMeta {
                    pid: frame
                        .attribution
                        .as_ref()
                        .and_then(|a| a.process.as_ref())
                        .and_then(|p| p.pid),
                    process_name: frame
                        .attribution
                        .as_ref()
                        .and_then(|a| a.process.as_ref())
                        .and_then(|p| p.name.clone()),
                    direction: frame.direction,
                };
                if let Err(error) = store.append_buffered_with_meta(
                    timestamp,
                    frame.observation.original_len,
                    data,
                    (!meta.is_empty()).then_some(meta),
                ) {
                    if matches!(error, StoreError::Quota) && store.pending_count() > 0 {
                        if let Err(commit_error) = commit_batch(
                            &mut store,
                            &mut session,
                            &mut committed,
                            &mut durable_committed,
                            true,
                        ) {
                            storage_failed = true;
                            session.observed_uncommitted =
                                Some(store.pending_count() as u64 + 1 + iter.len() as u64);
                            break 'outer Err(commit_error);
                        }
                    } else if !matches!(error, StoreError::Quota) {
                        storage_failed = true;
                    }
                    session.observed_uncommitted =
                        Some(store.pending_count() as u64 + 1 + iter.len() as u64);
                    break 'outer Err(error.into());
                }
                pending_bytes += data.len() + 16;
                session.observe_timestamp(timestamp);
                let truncated = u64::from(data.len() < frame.observation.original_len as usize);
                session.truncated = session.truncated.map(|count| count + truncated);
            }
        }
        if let Some(result) = finished {
            if result.is_err() {
                session.observed_uncommitted = None;
            }
            break result;
        }
        if cancel.load(Ordering::Acquire) {
            continue;
        }
        let due_durable = persisted.elapsed() >= Duration::from_millis(500);
        if store.pending_count() > 0
            && (store.pending_count() >= 512
                || pending_bytes >= 2_097_152
                || batch_started.elapsed() >= Duration::from_millis(100)
                || due_durable)
        {
            if let Err(error) = commit_batch(
                &mut store,
                &mut session,
                &mut committed,
                &mut durable_committed,
                due_durable,
            ) {
                storage_failed = true;
                session.observed_uncommitted = Some(store.pending_count() as u64);
                break Err(error);
            }

            publish(&registry, &committed);
            pending_bytes = 0;
            batch_started = Instant::now();
        }
        if persisted.elapsed() >= Duration::from_millis(500) && committed.packets != persisted_count
        {
            if committed.packets != durable_committed.packets {
                if let Err(error) = store.sync_committed().map_err(RpcError::from) {
                    storage_failed = true;
                    session.observed_uncommitted = Some(store.pending_count() as u64);
                    break Err(error);
                }
                durable_committed.clone_from(&committed);
            }
            let pending = store.pending_count() as u64;
            let mut snapshot = durable_committed.clone();
            snapshot.observed_uncommitted = Some(pending);
            if let Err(error) = persist(&path, &snapshot) {
                storage_failed = true;
                session.observed_uncommitted = Some(pending);
                break Err(error);
            }
            publish(&registry, &snapshot);
            persisted_count = snapshot.packets;
            persisted = Instant::now();
        }
    };

    source.stop();
    let stats = source.stats();
    let final_kernel_dropped = stats.kernel_dropped.and_then(|n| u32::try_from(n).ok());
    drop(source);
    let ended_ns = now_ns();
    reason = finish_storage(
        &path,
        &mut store,
        &mut session,
        &mut committed,
        durable_committed,
        storage_failed,
        reason,
    );
    session.queue_dropped = Some(stats.queue_dropped);
    session.kernel_dropped = final_kernel_dropped;
    session.ended_ns = Some(ended_ns);
    finalize_capture(&path, &mut session, reason);
    if let Err(error) = persist(&path, &session) {
        eprintln!(
            "session {} final receipt failed: {error}",
            session.session_id
        );
        session.state = State::Failed;
        session.stop_reason = Some(error.code.into());
        session.recovery_state = Some(RecoveryState::ReceiptNotPersisted);
        session.message = Some(format!(
            "final receipt could not be persisted: {}",
            error.message
        ));
    }
    publish(&registry, &session);
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn recover_failed_prefix(
    path: &Path,
    session: &mut Session,
    reason: Result<&'static str, RpcError>,
) -> Result<&'static str, RpcError> {
    // Do not retry the failed sync. A failure to validate the newest prefix
    // must not erase independently sealed earlier segment IDs.
    if let Err(recovery_error) = reopen_checkpoint(&path.join("records"), session) {
        return Err(match reason {
            Err(previous) => RpcError::new(
                previous.code,
                format!(
                    "{}; committed prefix unavailable: {}",
                    previous.message, recovery_error.message
                ),
            ),
            Ok(_) => recovery_error,
        });
    }
    reason
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn finish_storage(
    path: &Path,
    store: &mut Store,
    session: &mut Session,
    committed: &mut Session,
    mut durable: Session,
    mut storage_failed: bool,
    mut reason: Result<&'static str, RpcError>,
) -> Result<&'static str, RpcError> {
    if !storage_failed && store.pending_count() > 0 {
        #[cfg(all(test, target_os = "linux"))]
        TEST_COMMIT_ROUTE.store(2, Ordering::SeqCst);
        let observed = session.observed_uncommitted;
        if let Err(error) = commit_batch(store, session, committed, &mut durable, true) {
            storage_failed = true;
            session.observed_uncommitted = observed.map(|n| n + store.pending_count() as u64);
            reason = Err(error);
        } else {
            session.observed_uncommitted = observed;
        }
    }
    if !storage_failed {
        match store.seal() {
            Ok(()) => {
                update_storage(session, store);
                return reason;
            }
            Err(error) => reason = Err(error.into()),
        }
    }
    let uncommitted = session
        .observed_uncommitted
        .map(|n| n + (store.count() - durable.packets));
    *session = durable;
    session.observed_uncommitted = uncommitted;
    recover_failed_prefix(path, session, reason)
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn commit_batch(
    store: &mut Store,
    session: &mut Session,
    committed: &mut Session,
    durable_committed: &mut Session,
    sync: bool,
) -> Result<(), RpcError> {
    store.commit_buffered(sync).map_err(RpcError::from)?;
    update_storage(session, store);
    session.observed_uncommitted = Some(0);
    committed.clone_from(session);
    if sync {
        durable_committed.clone_from(committed);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn update_storage(session: &mut Session, store: &Store) {
    session.packets = store.count();
    session.used_bytes = Some(store.used_bytes());
    session.sealed_segments = store.sealed_segments();
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn finalize_capture(path: &Path, session: &mut Session, result: Result<&str, RpcError>) {
    let result = match record_usage(&path.join("records")) {
        Ok(bytes) => {
            session.used_bytes = Some(bytes);
            result
        }
        Err(error) => {
            session.used_bytes = None;
            let message = match result {
                Ok(_) => format!("could not audit retained capture files: {}", error.message),
                Err(previous) => format!(
                    "{}; could not audit retained capture files: {}",
                    previous.message, error.message
                ),
            };
            Err(RpcError::new(error.code, message))
        }
    };
    match result {
        Ok(reason) => {
            session.state = State::Stopped;
            session.stop_reason = Some(reason.into());
        }
        Err(error) => {
            session.state = if error.code == "quota" && session.used_bytes.is_some() {
                State::Stopped
            } else {
                State::Failed
            };
            session.stop_reason = Some(error.code.into());
            session.message = Some(error.message);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn publish(registry: &Mutex<Registry>, session: &Session) {
    if let Ok(mut registry) = registry.lock() {
        if let Some(old) = registry.sessions.get_mut(&session.session_id) {
            let was_stopping = old.state == State::Stopping;
            *old = session.clone();
            if was_stopping && old.state == State::Running {
                old.state = State::Stopping;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ordering_proof_excludes_uncommitted_and_recovered_frames() {
        let mut session = super::Session::running("a".into(), "lo".into(), 1024, None);
        assert_eq!(session.ordered_after(), None);
        for (n, (stamp, floor)) in [(20, 0), (20, 0), (45, 0), (30, 4),
                                    (44, 5), (45, 5), (46, 5)].into_iter().enumerate() {
            session.observe_timestamp(stamp);
            assert!(session.wire(None, 1024)["ordered_after"].is_null());
            session.packets = n as u64 + 1;
            assert_eq!(session.ordered_after(), Some(floor));
            assert_eq!(session.wire(None, 1024)["ordered_after"], floor.to_string());
        }
        let recovered: super::Session =
            serde_json::from_value(serde_json::to_value(&session).unwrap()).unwrap();
        assert_eq!(recovered.ordered_after(), None);
    }

    use super::*;
    use protocol_analyzer_core::Capture;

    fn request(agent: &Agent, op: &str, args: Value) -> Result<Value, RpcError> {
        agent.dispatch(op, args.as_object().unwrap().clone())
    }

    fn full_quota_fixture(auto_prune_stopped: bool) -> (PathBuf, Agent) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temp = std::env::temp_dir().join(format!(
            "pa-prune-{}-{}-{seq}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let limits = Limits {
            quota: 168_000,
            segment: 80_000,
            auto_prune_stopped,
            #[cfg(unix)]
            keep_stopped_index: true,
        };
        let root = temp.join("sessions");
        private_dir(&root).unwrap();
        for (id, started_ns, bytes) in [
            ("z-oldest", 1, 20_000),
            ("m-older", 2, 20_000),
            ("a-newest", 3, 48_000),
        ] {
            let dir = root.join(id);
            private_dir(&dir).unwrap();
            let mut store = Store::open(dir.join("records"), limits.quota, limits.segment).unwrap();
            store
                .append(started_ns, bytes as u32, &vec![0; bytes])
                .unwrap();
            let mut session = Session::running(id.into(), "lo".into(), limits.quota, None);
            session.generation = Some("a".repeat(32));
            session.started_ns = started_ns;
            update_storage(&mut session, &store);
            drop(store);
            finalize_capture(&dir, &mut session, Ok("requested"));
            persist(&dir, &session).unwrap();
        }
        let agent = Agent::open(&temp, limits, vec!["lo".into()]).unwrap();
        (temp, agent)
    }

    #[test]
    fn packet_details_use_the_reserved_slot_while_bulk_queries_are_busy() {
        let (temp, agent) = full_quota_fixture(false);
        let (session, bulk) = agent.query_session("z-oldest", "range_rows").unwrap();
        let generation = session.generation.unwrap();
        let detail = json!({"session_id":"z-oldest", "packet_id":"1"});
        let snapshot = json!({"session_id":"z-oldest", "packet_id":"1", "through_id":"1"});
        let mut v2 = snapshot.clone();
        v2["generation"] = json!(generation);

        let result = request(&agent, "packet", detail.clone()).unwrap();
        assert_eq!(result["row"]["packet_id"], "1");
        assert_eq!(result["raw_hex"], "00".repeat(20_000));
        let result_at = request(&agent, "packet_at", snapshot).unwrap();
        assert_eq!(result_at["raw_hex"], result["raw_hex"]);
        assert_eq!(result_at["snapshot_last_id"], "1");
        let result_v2 = request(&agent, "packet_at_v2", v2.clone()).unwrap();
        assert_eq!(result_v2["raw_hex"], result["raw_hex"]);
        assert_eq!(result_v2["snapshot_last_id"], "1");
        assert_eq!(result_v2["generation"], generation);

        let range = json!({"session_id":"z-oldest", "start_ns":"0", "end_ns":"2"});
        assert_eq!(
            request(&agent, "range_rows", range.clone())
                .unwrap_err()
                .code,
            "busy"
        );
        drop(bulk);
        let (_, reserved) = agent.query_session("z-oldest", "packet").unwrap();
        assert_eq!(request(&agent, "packet", detail).unwrap_err().code, "busy");
        assert_eq!(
            request(&agent, "packet_at_v2", v2).unwrap_err().code,
            "busy"
        );
        assert_eq!(
            request(&agent, "range_rows", range).unwrap()["rows"][0]["packet_id"],
            "1"
        );
        drop(reserved);
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn indexed_catchup_does_not_starve_legacy_range_reads() {
        let (temp, agent) = full_quota_fixture(false);
        let (_, _scan) = agent.query_session("z-oldest", "workbench_v2").unwrap();
        let (_, _range) = agent.query_session("z-oldest", "range_rows").unwrap();
        let (_, _detail) = agent.query_session("z-oldest", "packet_at_v2").unwrap();
        for op in ["range_buckets", "workbench_v2", "packet"] {
            assert!(matches!(agent.query_session("z-oldest",op), Err(err) if err.code=="busy"));
        }
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn retention_retries_until_all_query_slots_are_free() {
        let (temp, agent) = full_quota_fixture(true);
        let oldest_path = agent.root.join("z-oldest");
        for op in ["range_rows", "packet_at_v2", "workbench_v2"] {
            let (_, reader) = agent.query_session("z-oldest", op).unwrap();
            let mut registry = lock(&agent.registry).unwrap();
            let err = agent
                .prepare_capture(&mut registry, "next", || Ok(()))
                .unwrap_err();
            assert_eq!(err.code, "busy");
            assert_eq!(registry.sessions.len(), 3);
            assert!(oldest_path.join("session.json").is_file());
            assert!(oldest_path.join("records/index").is_file());
            drop(reader);
        }
        let mut registry = lock(&agent.registry).unwrap();
        agent
            .prepare_capture(&mut registry, "next", || Ok(()))
            .unwrap();
        assert!(!oldest_path.exists());
        assert_eq!(registry.sessions.len(), 1);
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn capture_start_prunes_oldest_until_a_full_segment_fits() {
        let (temp, agent) = full_quota_fixture(true);
        let (quota, retained) = {
            let mut registry = lock(&agent.registry).unwrap();
            let err = agent
                .prepare_capture(&mut registry, "next", || {
                    Err::<(), _>(RpcError::new("permission_denied", "capture unavailable"))
                })
                .unwrap_err();
            assert_eq!(err.code, "permission_denied");
            assert_eq!(registry.sessions.len(), 3);

            let (quota, ()) = agent
                .prepare_capture(&mut registry, "next", || Ok(()))
                .unwrap();
            (quota, registry.usage().unwrap())
        };
        assert!(quota >= agent.limits.segment);
        assert_eq!(quota + retained + SESSION_BUDGET, agent.limits.quota);
        assert!(!agent.root.join("z-oldest").exists());
        assert!(!agent.root.join("m-older").exists());

        let listed = request(&agent, "sessions", json!({})).unwrap();
        let sessions = listed["sessions"].as_array().unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0]["session_id"], "a-newest");
        assert_eq!(sessions[0]["project_used_bytes"], retained.to_string());
        let reopened = Agent::open(&temp, agent.limits, Vec::new()).unwrap();
        assert_eq!(request(&reopened, "sessions", json!({})).unwrap(), listed);
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn capture_start_preserves_stopped_sessions_when_orphan_prevents_pruning() {
        let (temp, agent) = full_quota_fixture(true);
        let orphan = agent.root.join("orphan");
        private_dir(&orphan).unwrap();
        File::create(orphan.join("data"))
            .unwrap()
            .set_len(agent.limits.quota)
            .unwrap();

        #[cfg(any(target_os = "linux", target_os = "windows"))]
        let error = request(
            &agent,
            "start",
            json!({"session_id":"next","interface":"lo"}),
        )
        .unwrap_err();
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let error = agent
            .prepare_capture::<()>(&mut lock(&agent.registry).unwrap(), "next", || {
                panic!("quota must reject before opening capture")
            })
            .unwrap_err();

        assert_eq!(error.code, "quota");
        let registry = lock(&agent.registry).unwrap();
        assert_eq!(registry.sessions.len(), 3);
        for id in ["z-oldest", "m-older", "a-newest"] {
            assert!(registry.sessions[id].state == State::Stopped);
            assert!(agent.root.join(id).join("session.json").is_file());
            assert!(agent.root.join(id).join("records/index").is_file());
        }
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn capture_start_keeps_strict_quota_with_pruning_disabled() {
        assert!(!Limits::default().auto_prune_stopped);
        let (temp, agent) = full_quota_fixture(false);
        let mut registry = lock(&agent.registry).unwrap();
        let error = agent
            .prepare_capture::<()>(&mut registry, "next", || {
                panic!("quota must reject before opening capture")
            })
            .unwrap_err();
        assert_eq!(error.code, "quota");
        assert_eq!(error.message, "project capture quota reached");
        assert_eq!(registry.sessions.len(), 3);
        assert_eq!(inventory(&agent.root).unwrap().len(), 3);
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn capture_start_pruning_preserves_running_and_stopping_sessions() {
        let (temp, agent) = full_quota_fixture(true);
        let mut registry = lock(&agent.registry).unwrap();
        registry.sessions.get_mut("z-oldest").unwrap().state = State::Running;
        registry.sessions.get_mut("m-older").unwrap().state = State::Stopping;
        let (quota, ()) = agent
            .prepare_capture(&mut registry, "next", || Ok(()))
            .unwrap();
        assert!(quota >= agent.limits.segment);
        assert!(registry.sessions["z-oldest"].state == State::Running);
        assert!(registry.sessions["m-older"].state == State::Stopping);
        assert!(agent.root.join("z-oldest/session.json").is_file());
        assert!(agent.root.join("m-older/session.json").is_file());
        assert!(!registry.sessions.contains_key("a-newest"));
        assert!(!agent.root.join("a-newest").exists());
        fs::remove_dir_all(temp).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn capture_start_does_not_prune_through_a_session_symlink() {
        let (temp, agent) = full_quota_fixture(true);
        let old_path = agent.root.join("z-oldest");
        let outside = temp.join("outside");
        fs::rename(&old_path, &outside).unwrap();
        std::os::unix::fs::symlink(&outside, &old_path).unwrap();
        let mut registry = lock(&agent.registry).unwrap();
        let error = agent
            .prepare_capture::<()>(&mut registry, "next", || {
                panic!("unsafe inventory must reject capture")
            })
            .unwrap_err();
        assert_eq!(error.code, "storage_error");
        assert!(outside.join("session.json").is_file());
        assert_eq!(registry.sessions.len(), 3);
        fs::remove_dir_all(temp).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires an isolated network namespace with loopback and packet socket permission"]
    fn start_rpc_reopens_capture_after_pruning() {
        let (temp, agent) = full_quota_fixture(true);
        let started = request(
            &agent,
            "start",
            json!({"session_id":"next","interface":"lo"}),
        )
        .unwrap();
        assert_eq!(started["state"], "running");
        assert!(!agent.root.join("z-oldest").exists());
        assert!(!agent.root.join("m-older").exists());
        assert!(agent.root.join("a-newest/session.json").is_file());
        agent.shutdown().unwrap();
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn terminal_receipt_excludes_page_cache_only_frames() {
        let path =
            std::env::temp_dir().join(format!("pa-durable-{}-{}", std::process::id(), now_ns()));
        private_dir(&path).unwrap();
        let mut store = Store::open(path.join("records"), 1_000_000, 100_000).unwrap();
        let mut session = Session::running("test".into(), "fixture".into(), 1_000_000, None);
        let mut committed = session.clone();
        let mut durable = session.clone();
        for (timestamp, sync) in [(1, true), (2, false)] {
            store.append_buffered(timestamp, 1, &[0]).unwrap();
            commit_batch(&mut store, &mut session, &mut committed, &mut durable, sync).unwrap();
        }
        assert_eq!((committed.packets, durable.packets), (2, 1));
        let reason = Err(RpcError::new("storage_error", "sync failed"));
        assert!(finish_storage(
            &path,
            &mut store,
            &mut session,
            &mut committed,
            durable,
            true,
            reason
        )
        .is_err());
        assert_eq!(
            (session.packets, session.observed_uncommitted),
            (1, Some(1))
        );
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn failed_newest_prefix_preserves_prior_sealed_segment() {
        let temp = std::env::temp_dir().join(format!(
            "pa-older-sealed-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let root = temp.join("sessions");
        let path = root.join("older");
        private_dir(&root).unwrap();
        private_dir(&path).unwrap();
        let limits = Limits {
            quota: 300_000,
            segment: MIN_SEGMENT,
            ..Limits::default()
        };
        let mut store = Store::open(
            path.join("records"),
            limits.quota - SESSION_BUDGET,
            limits.segment,
        )
        .unwrap();
        store.append(1, 40_000, &[1; 40_000]).unwrap();
        store.append(2, 40_000, &[2; 40_000]).unwrap();
        assert_eq!(store.sealed_segments(), 1);
        let mut session = Session::running(
            "older".into(),
            "lo".into(),
            limits.quota - SESSION_BUDGET,
            None,
        );
        session.packets = store.count();
        session.sealed_segments = store.sealed_segments();
        drop(store);
        let broken = path.join("records/segment-0000000000000001.pcap");
        let len = fs::metadata(&broken).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(broken)
            .unwrap()
            .set_len(len - 1)
            .unwrap();
        let reason = recover_failed_prefix(
            &path,
            &mut session,
            Err(RpcError::new("storage_error", "original failure")),
        );
        assert_eq!(session.sealed_segments, 1);
        let error = reason.unwrap_err();
        assert_eq!(error.code, "storage_error");
        assert!(error.message.contains("original failure"));
        assert!(error.message.contains("committed prefix unavailable"));
        finalize_capture(&path, &mut session, Err(error));
        persist(&path, &session).unwrap();
        let agent = Agent::open(&temp, limits, Vec::new()).unwrap();
        let segments = request(&agent, "segments", json!({"session_id":"older"})).unwrap();
        assert_eq!(segments["segments"].as_array().unwrap().len(), 1);
        let old = request(
            &agent,
            "export_chunk",
            json!({"session_id":"older","segment":1,"offset":"0","limit":31}),
        )
        .unwrap();
        assert_eq!(old["offset"], "0");
        assert!(request(
            &agent,
            "segments",
            json!({"session_id":"older", "after_segment":1})
        )
        .unwrap()["segments"]
            .as_array()
            .unwrap()
            .is_empty());
        agent.shutdown().unwrap();
        fs::remove_dir_all(temp).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires an isolated network namespace with loopback and packet socket permission"]
    fn stop_with_pending_index_sync_failure_preserves_checkpoint_on_restart() {
        sync_failure_preserves_checkpoint(true);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires an isolated network namespace with loopback and packet socket permission"]
    fn running_index_sync_failure_preserves_checkpoint_on_restart() {
        sync_failure_preserves_checkpoint(false);
    }

    #[cfg(target_os = "linux")]
    fn sync_failure_preserves_checkpoint(stop_first: bool) {
        use std::net::UdpSocket;
        let temp =
            std::env::temp_dir().join(format!("pa-stop-fault-{}-{}", std::process::id(), now_ns()));
        private_dir(&temp).unwrap();
        let limits = Limits {
            quota: 1_048_576,
            segment: 65_600,
            ..Limits::default()
        };
        let agent = Agent::open(&temp, limits, vec!["lo".into()]).unwrap();
        let args = json!({"session_id":"stop-fault"});
        let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        request(
            &agent,
            "start",
            json!({"session_id":"stop-fault","interface":"lo"}),
        )
        .unwrap();
        sender
            .send_to(b"committed-before-failure", listener.local_addr().unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if request(&agent, "status", args.clone()).unwrap()["packets"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 0
            {
                break;
            }
            assert!(Instant::now() < deadline, "no committed baseline");
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(700));
        let baseline = request(&agent, "status", args.clone()).unwrap();
        let watermark = baseline["packets"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        let record_dir = temp.join("sessions/stop-fault/records");
        let before_bytes = record_usage(&record_dir).unwrap();
        let original_index = fs::read(record_dir.join("index")).unwrap();
        let original_segment = fs::read(record_dir.join("segment-0000000000000000.pcap")).unwrap();
        let original_packet = request(
            &agent,
            "packet",
            json!({"session_id":"stop-fault","packet_id":"1"}),
        )
        .unwrap()["raw_hex"]
            .clone();
        TEST_PENDING_REACHED.store(false, Ordering::SeqCst);
        TEST_COMMIT_ROUTE.store(0, Ordering::SeqCst);
        TEST_PAUSE_PENDING.store(true, Ordering::SeqCst);
        sender
            .send_to(b"pending-stop-failure", listener.local_addr().unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !TEST_PENDING_REACHED.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "pending hook not reached");
            thread::sleep(Duration::from_millis(1));
        }
        crate::storage::TEST_FAIL_INDEX_SYNC.store(true, Ordering::SeqCst);
        if stop_first {
            assert_eq!(
                request(&agent, "stop", args.clone()).unwrap()["state"],
                "stopping"
            );
        }
        TEST_PAUSE_PENDING.store(false, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(5);
        let failed = loop {
            let status = request(&agent, "status", args.clone()).unwrap();
            if status["state"] == "failed" {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "capture failed to stop: {status}"
            );
            thread::sleep(Duration::from_millis(5));
        };
        crate::storage::TEST_FAIL_INDEX_SYNC.store(false, Ordering::SeqCst);
        assert_eq!(
            TEST_COMMIT_ROUTE.load(Ordering::SeqCst),
            if stop_first { 2 } else { 1 }
        );
        assert_eq!(failed["stop_reason"], "storage_error");
        assert!(failed["message"]
            .as_str()
            .unwrap()
            .contains("injected index sync failure"));
        assert_eq!(failed["packets"], watermark.to_string());
        assert!(
            failed["observed_uncommitted"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                >= 1
        );
        assert!(record_usage(&record_dir).unwrap() > before_bytes);
        let retained_bytes = record_usage(&record_dir).unwrap();
        assert_eq!(failed["used_bytes"], retained_bytes.to_string());
        assert_eq!(
            failed["project_used_bytes"],
            (retained_bytes + SESSION_BUDGET).to_string()
        );
        assert!(fs::read(record_dir.join("index"))
            .unwrap()
            .starts_with(&original_index));
        assert!(fs::read(record_dir.join("segment-0000000000000000.pcap"))
            .unwrap()
            .starts_with(&original_segment));
        assert_eq!(
            request(
                &agent,
                "packet",
                json!({"session_id":"stop-fault","packet_id":"1"})
            )
            .unwrap()["raw_hex"],
            original_packet
        );
        assert!(request(
            &agent,
            "packet",
            json!({"session_id":"stop-fault","packet_id":(watermark+1).to_string()})
        )
        .is_err());
        let segments = request(&agent, "segments", args.clone()).unwrap();
        assert_eq!(
            segments["segments"][0]["bytes"],
            original_segment.len().to_string()
        );
        let chunk = |encoding: &str, limit: usize| {
            request(
                &agent,
                "export_chunk",
                json!({"session_id":"stop-fault","segment":1,"encoding":encoding,"limit":limit}),
            )
        };
        let encoded = chunk("b64", query::MAX_B64_CHUNK).unwrap();
        assert!(encoded.get("bytes_hex").is_none());
        assert!(encoded["next_offset"].is_null());
        let expected = original_segment
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_eq!(chunk("hex", 256 * 1024).unwrap()["bytes_hex"], expected);
        assert_eq!(encoded["bytes_b64"], query::encode_b64(&original_segment));
        assert!(chunk("b64", query::MAX_B64_CHUNK + 1).is_err());
        assert!(chunk("gzip", 10).is_err());
        assert!(chunk("hex", query::MAX_B64_CHUNK).is_err());
        let mut bytes = Vec::new();
        let mut offset = Some("0".to_string());
        while let Some(next) = offset {
            let chunk = request(
                &agent,
                "export_chunk",
                json!({"session_id":"stop-fault","segment":1,"offset":next,"limit":31}),
            )
            .unwrap();
            for pair in chunk["bytes_hex"]
                .as_str()
                .unwrap()
                .as_bytes()
                .chunks_exact(2)
            {
                bytes.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
            }
            offset = chunk["next_offset"].as_str().map(str::to_owned);
        }
        assert_eq!(bytes, original_segment);
        agent.shutdown().unwrap();
        drop(agent);
        let recovered = Agent::open(&temp, limits, vec!["lo".into()]).unwrap();
        let after = request(&recovered, "status", args).unwrap();
        assert_eq!(after["state"], "failed");
        assert_eq!(after["packets"], watermark.to_string());
        assert_eq!(
            request(
                &recovered,
                "packet",
                json!({"session_id":"stop-fault","packet_id":"1"})
            )
            .unwrap()["raw_hex"],
            original_packet
        );
        assert!(
            after["used_bytes"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > before_bytes
        );
        assert_eq!(after["used_bytes"], retained_bytes.to_string());
        assert_eq!(
            after["project_used_bytes"],
            (retained_bytes + SESSION_BUDGET).to_string()
        );
        assert!(request(
            &recovered,
            "packet",
            json!({"session_id":"stop-fault","packet_id":(watermark+1).to_string()})
        )
        .is_err());
        let restored_segments =
            request(&recovered, "segments", json!({"session_id":"stop-fault"})).unwrap();
        assert_eq!(
            restored_segments["segments"][0]["bytes"],
            original_segment.len().to_string()
        );
        let full = request(
            &recovered,
            "export_chunk",
            json!({"session_id":"stop-fault","segment":1,"offset":"0","limit":32768}),
        )
        .unwrap();
        let restored: Vec<u8> = full["bytes_hex"]
            .as_str()
            .unwrap()
            .as_bytes()
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(restored, original_segment);
        eprintln!("fault stop_first={stop_first} watermark={watermark} before_bytes={before_bytes} failed_used={} observed_uncommitted={} restart_state={} restart_packets={} restart_used={} beyond=not_found prefix_export=equal", failed["used_bytes"], failed["observed_uncommitted"], after["state"], after["packets"], after["used_bytes"]);
        recovered.shutdown().unwrap();
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn desktop_projection_pins_a_generation_and_never_expands_the_commit_prefix() {
        use protocol_analyzer_paged_history::{
            investigation::{Operation, Request, Response, Window},
            topology::{Rank, View},
        };
        let temp =
            std::env::temp_dir().join(format!("pa-projection-{}-{}", std::process::id(), now_ns()));
        private_dir(&temp).unwrap();
        private_dir(&temp.join("sessions")).unwrap();
        let folder = temp.join("sessions/fixture");
        private_dir(&folder).unwrap();
        let mut session = Session::running("fixture".into(), "test0".into(), 100_000_000, None);
        let generation = new_generation().unwrap();
        session.generation = Some(generation.clone());
        let original = Capture::open(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap"),
        )
        .unwrap();
        let mut store =
            Store::open(folder.join("records"), session.quota_bytes, MIN_SEGMENT).unwrap();
        for (n, packet) in original.packets.iter().take(5).enumerate() {
            store
                .append(10 + n as u64, packet.original_len, &packet.data)
                .unwrap();
        }
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        persist(&folder, &session).unwrap();
        drop(store);
        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();
        let query = |n, op: Operation, g: &str| {
            let req = Request {
                through_id: n,
                operation: op,
                window: Window {
                    from: 0,
                    to: 100,
                    section: 0,
                    expression: None,
                },
            };
            request(
                &agent,
                "workbench_v2",
                json!({"generation":g,"session_id":"fixture","request":req}),
            )
            .map(|value| {
                assert_eq!(value["generation"], g);
                assert_eq!(value["binding"], req.binding("fixture", g).unwrap());
                assert_eq!(value["through_id"], n);
                assert_eq!(value["phase"], "ready");
                serde_json::from_value::<Response>(value["result"].clone()).unwrap()
            })
        };
        let full = session.packets;
        assert!(full >= 3);
        let map = Operation::Map(Box::new(View {
            interval: (0, 100),
            edges_ns: vec![0, 11, 20, 100],
            through: None,
            focus: None,
            rank: Rank::Bytes,
            mode: Default::default(),
            cards: [5, 5],
            search: String::new(),
            page: 0,
        }));
        let Response::Map(summary) = query(full, map.clone(), &generation).unwrap() else {
            panic!()
        };
        assert_eq!(summary.frames, full);
        assert_eq!(summary.unknown_direction, full);
        let Response::Map(summary) = query(2, map, &generation).unwrap() else {
            panic!()
        };
        assert_eq!(summary.frames, 2);
        let Response::Frame(detail) =
            query(2, Operation::Frame { packet_id: 2 }, &generation).unwrap()
        else {
            panic!()
        };
        assert_eq!(detail.raw, original.packets[1].data);
        assert_eq!(detail.ticks, Some(11));
        assert!(query(full + 1, Operation::Count { through: None }, &generation).is_err());
        assert!(query(2, Operation::Frame { packet_id: 3 }, &generation).is_err());
        assert!(query(
            1,
            Operation::Rows { before: None },
            &new_generation().unwrap()
        )
        .is_err());
        assert!(query(2, Operation::Buckets { width_ns: 0 }, &generation).is_err());
        #[cfg(unix)]
        {
            let raw = folder.join("records/segment-0000000000000000.pcap");
            let hidden = raw.with_extension("out");
            std::fs::rename(&raw, &hidden).unwrap();
            assert!(query(full, Operation::Count { through: None }, &generation).is_err());
            std::fs::rename(&hidden, &raw).unwrap();
            assert!(query(full, Operation::Count { through: None }, &generation).is_ok());
            let index = folder.join("records/index");
            let replacement = index.with_extension("temp");
            std::fs::copy(&index, &replacement).unwrap();
            std::fs::rename(replacement, index).unwrap();
            assert!(query(2, Operation::Count { through: None }, &generation).is_err());
        }
        drop(agent);
        assert_eq!(std::fs::read_dir(&temp).unwrap().count(), 1);
        assert!(folder.join("records").is_dir());
        std::fs::remove_dir_all(&temp).unwrap();
    }

    #[test]
    fn interrupted_recording_reopens_with_stable_ids_filters_and_lossless_segment_download() {
        let temp =
            std::env::temp_dir().join(format!("pa-agent-test-{}-{}", std::process::id(), now_ns()));
        private_dir(&temp).unwrap();
        let limits = Limits {
            quota: 160_000,
            segment: MIN_SEGMENT,
            ..Limits::default()
        };
        let session_dir = temp.join("sessions").join("fixture");
        private_dir(&temp.join("sessions")).unwrap();
        private_dir(&session_dir).unwrap();
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
        let original = Capture::open(fixture).unwrap();
        let mut session = Session::running(
            "fixture".into(),
            "test0".into(),
            limits.quota - SESSION_BUDGET,
            None,
        );
        let mut store = Store::open(
            session_dir.join("records"),
            session.quota_bytes,
            limits.segment,
        )
        .unwrap();
        for packet in &original.packets {
            store
                .append(
                    packet.timestamp_ns.unwrap() as u64,
                    packet.original_len,
                    &packet.data,
                )
                .unwrap();
        }
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        persist(&session_dir, &session).unwrap();
        drop(store);
        let agent = Agent::open(&temp, limits, Vec::new()).unwrap();
        let status = request(&agent, "status", json!({"session_id":"fixture"})).unwrap();
        assert_eq!(status["state"], "interrupted");
        assert!(status["kernel_dropped"].is_null());
        assert_eq!(status["packets"], original.packets.len().to_string());
        let rows = request(&agent, "rows", json!({"session_id":"fixture","limit":2})).unwrap();
        assert_eq!(rows["rows"][0]["packet_id"], "1");
        assert_eq!(rows["next_after_id"], "2");
        let rows = request(
            &agent,
            "rows",
            json!({
                "session_id":"fixture", "after_id":"1", "through_id": rows["snapshot_last_id"],
                "filter":{"protocol":"icmpv4"}
            }),
        )
        .unwrap();
        assert!(rows["rows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["protocol"] == "ICMP"));
        assert!(!rows["rows"].as_array().unwrap().is_empty());
        let packet = request(
            &agent,
            "packet",
            json!({"session_id":"fixture","packet_id":"1"}),
        )
        .unwrap();
        assert_eq!(
            packet["raw_hex"].as_str().unwrap().len(),
            original.packets[0].data.len() * 2
        );
        assert_eq!(
            packet["row"]["time_ns"],
            original.packets[0].timestamp_ns.unwrap().to_string()
        );
        let first = original
            .packets
            .iter()
            .filter_map(|p| p.timestamp_ns)
            .min()
            .unwrap();
        let last = original
            .packets
            .iter()
            .filter_map(|p| p.timestamp_ns)
            .max()
            .unwrap();
        let bins = request(&agent, "buckets", json!({
            "session_id":"fixture", "start_ns": first.to_string(), "end_ns": (last+1).to_string(),
            "width_ns": (last-first+1).to_string()
        })).unwrap();
        assert_eq!(bins["buckets"][0]["count"], original.packets.len());
        let segments = request(&agent, "segments", json!({"session_id":"fixture"})).unwrap();
        assert_eq!(segments["segments"][0]["format"], "pcap");
        let mut exported = Vec::new();
        let mut offset = Some("0".to_owned());
        while let Some(next) = offset {
            let result = request(
                &agent,
                "export_chunk",
                json!({"session_id":"fixture","segment":1,"offset":next,"limit":31}),
            )
            .unwrap();
            for pair in result["bytes_hex"]
                .as_str()
                .unwrap()
                .as_bytes()
                .chunks_exact(2)
            {
                exported.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
            }
            offset = result["next_offset"].as_str().map(str::to_owned);
        }
        let copy = temp.join("download.pcap");
        fs::write(&copy, exported).unwrap();
        let reopened = Capture::open(copy).unwrap();
        assert_eq!(reopened.packets.len(), original.packets.len());
        for (expected, actual) in original.packets.iter().zip(&reopened.packets) {
            assert_eq!(actual.timestamp_ns, expected.timestamp_ns);
            assert_eq!(actual.original_len, expected.original_len);
            assert_eq!(actual.data, expected.data);
        }
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn frames_batch_reads_only_the_fixed_committed_prefix_with_exact_metadata() {
        let temp = std::env::temp_dir().join(format!(
            "pa-frames-fixture-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let session_dir = temp.join("sessions").join("frame-fixture");
        private_dir(&temp.join("sessions")).unwrap();
        private_dir(&session_dir).unwrap();
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
        let original = Capture::open(fixture).unwrap();
        let mut session =
            Session::running("frame-fixture".into(), "fixture0".into(), 100_000_000, None);
        let mut store = Store::open(session_dir.join("records"), 100_000_000, MIN_SEGMENT).unwrap();
        for packet in &original.packets {
            store
                .append(
                    packet.timestamp_ns.unwrap() as u64,
                    packet.original_len,
                    &packet.data,
                )
                .unwrap();
        }
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        session.sealed_segments = store.sealed_segments();
        let snapshot = session.packets;
        persist(&session_dir, &session).unwrap();

        // The recovered (interrupted) session and an explicitly stopped session
        // use the same committed count. Appending after this cursor cannot leak in.
        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();
        let first_batch = request(
            &agent,
            "frames",
            json!({"session_id":"frame-fixture", "limit":2}),
        )
        .unwrap();
        assert_eq!(first_batch["snapshot_last_id"], snapshot.to_string());
        assert_eq!(first_batch["next_after_id"], "2");
        for (ordinal, actual) in first_batch["frames"].as_array().unwrap().iter().enumerate() {
            let expected = &original.packets[ordinal];
            assert_eq!(actual["packet_id"], (ordinal + 1).to_string());
            assert_eq!(
                actual["time_ns"],
                expected.timestamp_ns.unwrap().to_string()
            );
            assert_eq!(actual["linktype"], 1);
            assert_eq!(actual["captured_len"], expected.data.len());
            assert_eq!(actual["original_len"], expected.original_len);
            let expected_hex: String = expected.data.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(actual["raw_hex"], expected_hex);
        }
        let tail = request(&agent, "frames", json!({
            "session_id":"frame-fixture", "after_id":"1", "through_id":snapshot.to_string(), "limit":2
        })).unwrap();
        assert_eq!(tail["frames"][0]["packet_id"], "2");
        assert_eq!(tail["snapshot_last_id"], snapshot.to_string());
        let ordinary = request(
            &agent,
            "frames",
            json!({"session_id":"frame-fixture", "limit":query::MAX_FRAMES}),
        )
        .unwrap();
        assert_eq!(
            ordinary["frames"].as_array().unwrap().len(),
            original.packets.len()
        );
        assert_eq!(ordinary["next_after_id"], Value::Null);
        assert!(request(
            &agent,
            "frames",
            json!({"session_id":"frame-fixture", "after_id":u64::MAX.to_string()})
        )
        .is_err());
        assert!(request(
            &agent,
            "frames",
            json!({"session_id":"frame-fixture", "after_id":"2", "through_id":"1"})
        )
        .is_err());
        assert!(request(
            &agent,
            "frames",
            json!({"session_id":"frame-fixture", "through_id":(snapshot + 1).to_string()})
        )
        .is_err());
        assert!(request(
            &agent,
            "frames",
            json!({"session_id":"frame-fixture", "limit":query::MAX_FRAMES + 1})
        )
        .is_err());
        let empty = request(&agent, "frames", json!({
            "session_id":"frame-fixture", "after_id":snapshot.to_string(), "through_id":snapshot.to_string()
        })).unwrap();
        assert!(empty["frames"].as_array().unwrap().is_empty());

        // An append after the session's published count is invisible, and a
        // repeat request against the same explicit endpoint is byte stable.
        let _ = store.append(999_999_999, 1, &[0xaa]).unwrap();
        let repeated = request(&agent, "frames", json!({
            "session_id":"frame-fixture", "after_id":"0", "through_id":snapshot.to_string(), "limit":2
        })).unwrap();
        assert_eq!(repeated, first_batch);
        let mut active_view = agent.session("frame-fixture").unwrap().clone();
        active_view.state = State::Running;
        let mut stopped_view = active_view.clone();
        stopped_view.state = State::Stopped;
        let args = json!({"session_id":"frame-fixture", "limit":2})
            .as_object()
            .unwrap()
            .clone();
        let active_result = query::dispatch(
            "frames",
            args.clone(),
            &session_dir.join("records"),
            &active_view,
        )
        .unwrap();
        let stopped_result =
            query::dispatch("frames", args, &session_dir.join("records"), &stopped_view).unwrap();
        assert_eq!(active_result, stopped_result);

        let response_bytes = serde_json::to_vec(&first_batch).unwrap().len();
        assert!(response_bytes + 256 < wire::MAX_RESPONSE);
        agent.shutdown().unwrap();
        drop(store);
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn frames_batch_caps_worst_case_hex_before_v1_response_limit() {
        let temp =
            std::env::temp_dir().join(format!("pa-frames-max-{}-{}", std::process::id(), now_ns()));
        private_dir(&temp).unwrap();
        let session_dir = temp.join("sessions").join("max-fixture");
        private_dir(&temp.join("sessions")).unwrap();
        private_dir(&session_dir).unwrap();
        let mut session =
            Session::running("max-fixture".into(), "fixture0".into(), 40_000_000, None);
        let mut store = Store::open(session_dir.join("records"), 40_000_000, 4_000_000).unwrap();
        let bytes = vec![0x5a; 65_535];
        let cap_frames = (wire::MAX_RESPONSE / bytes.len()) + 4;
        for i in 0..cap_frames {
            if store.pending_count() > 0 && store.would_rotate(bytes.len()) {
                store.commit().unwrap();
            }
            store
                .append_buffered(1_700_000_000_000_000_000 + i as u64, 65_535, &bytes)
                .unwrap();
        }
        store.commit().unwrap();
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        session.sealed_segments = store.sealed_segments();
        persist(&session_dir, &session).unwrap();
        drop(store);
        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();
        let result = request(
            &agent,
            "frames",
            json!({"session_id":"max-fixture", "limit":query::MAX_FRAMES}),
        )
        .unwrap();
        let returned = result["frames"].as_array().unwrap().len();
        assert!(returned > 0 && returned < query::MAX_FRAMES);
        assert_eq!(result["next_after_id"], returned.to_string());
        assert!(serde_json::to_vec(&result).unwrap().len() + 256 < 1024 * 1024);
        let b64 = request(
            &agent,
            "frames",
            json!({"session_id":"max-fixture", "limit":query::MAX_FRAMES, "encoding":"b64"}),
        )
        .unwrap();
        let size = serde_json::to_vec(&b64).unwrap().len() + 256;
        assert!((1024 * 1024..wire::MAX_RESPONSE).contains(&size));
        assert!(
            request(
                &agent,
                "packet",
                json!({"session_id":"max-fixture", "packet_id":"1"})
            )
            .unwrap()["raw_hex"]
                .as_str()
                .unwrap()
                .len()
                < wire::MAX_RESPONSE
        );
        agent.shutdown().unwrap();
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn range_views_preserve_snapshot_time_range_and_reverse_cursors() {
        let temp = std::env::temp_dir().join(format!(
            "pa-range-fixture-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let session_dir = temp.join("sessions").join("range-fixture");
        private_dir(&temp.join("sessions")).unwrap();
        private_dir(&session_dir).unwrap();
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
        let original = Capture::open(fixture).unwrap();
        let mut session =
            Session::running("range-fixture".into(), "fixture0".into(), 100_000_000, None);
        let mut store = Store::open(session_dir.join("records"), 100_000_000, MIN_SEGMENT).unwrap();
        for packet in &original.packets {
            store
                .append(
                    packet.timestamp_ns.unwrap() as u64,
                    packet.original_len,
                    &packet.data,
                )
                .unwrap();
        }
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        session.sealed_segments = store.sealed_segments();
        let snapshot = session.packets;
        persist(&session_dir, &session).unwrap();
        drop(store);

        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();
        let hello = request(&agent, "hello", json!({})).unwrap();
        assert_eq!(hello["range_view"], 1);
        assert_eq!(hello["range_bucket_protocols"], 1);
        assert_eq!(hello["process_attribution"], 1);
        assert_eq!(hello["frames_b64"], 1);
        assert_eq!(hello["export_b64_max"], query::MAX_B64_CHUNK);
        assert_eq!(hello["frames_head"], 1);
        assert_eq!(hello["max_frames"], query::MAX_FRAMES);
        assert_eq!(hello["max_response_bytes"], wire::MAX_RESPONSE);

        let times: Vec<i128> = original
            .packets
            .iter()
            .map(|packet| i128::from(packet.timestamp_ns.unwrap()))
            .collect();
        let start = *times.iter().min().unwrap();
        let end = *times.iter().max().unwrap() + 1;
        let span = end - start;
        let width = (span + 2) / 3;
        let range = json!({
            "session_id":"range-fixture", "through_id":snapshot.to_string(),
            "start_ns":start.to_string(), "end_ns":end.to_string()
        });
        // Derive the oracle from the source fixture. The legacy `rows` API is
        // independently capped and may return only its first page, so it
        // cannot establish complete coverage for this paginated range query.
        let expected_desc: Vec<String> = (1..=snapshot).rev().map(|id| id.to_string()).collect();

        let mut before = (snapshot + 1).to_string();
        let mut actual_desc = Vec::new();
        let mut page_count = 0;
        loop {
            page_count += 1;
            assert!(page_count < 10);
            let result = request(
                &agent,
                "range_rows",
                json!({
                    "session_id":"range-fixture", "through_id":snapshot.to_string(),
                    "start_ns":start.to_string(), "end_ns":end.to_string(),
                    "before_id":before, "limit":3
                }),
            )
            .unwrap();
            assert_eq!(result["snapshot_last_id"], snapshot.to_string());
            for row in result["rows"].as_array().unwrap() {
                actual_desc.push(row["packet_id"].as_str().unwrap().to_owned());
                let id = row["packet_id"].as_str().unwrap().parse::<usize>().unwrap();
                assert_eq!(
                    row["time_ns"],
                    original.packets[id - 1].timestamp_ns.unwrap().to_string()
                );
            }
            match result["next_before_id"].as_str() {
                Some(next) => {
                    assert!(next.parse::<u64>().unwrap() < before.parse::<u64>().unwrap());
                    before = next.to_owned();
                }
                None => break,
            }
        }
        assert_eq!(actual_desc, expected_desc);

        let mut filtered_before = (snapshot + 1).to_string();
        let mut filtered_actual_ids = Vec::new();
        let mut filtered_pages = 0;
        loop {
            filtered_pages += 1;
            assert!(filtered_pages < 10);
            let filtered_actual = request(
                &agent,
                "range_rows",
                json!({
                    "session_id":"range-fixture", "through_id":snapshot.to_string(),
                    "start_ns":start.to_string(), "end_ns":end.to_string(),
                    "before_id":filtered_before, "limit":128, "filter":{"protocol":"icmpv4"}
                }),
            )
            .unwrap();
            for row in filtered_actual["rows"].as_array().unwrap() {
                filtered_actual_ids.push(row["packet_id"].clone());
            }
            match filtered_actual["next_before_id"].as_str() {
                Some(next) => {
                    assert!(next.parse::<u64>().unwrap() < filtered_before.parse::<u64>().unwrap());
                    filtered_before = next.to_owned();
                }
                None => break,
            }
        }
        let filtered_expected_desc: Vec<_> = original
            .packets
            .iter()
            .enumerate()
            .filter(|(_, packet)| packet.protocol == "ICMP")
            .map(|(index, _)| json!((index + 1).to_string()))
            .rev()
            .collect();
        assert_eq!(filtered_actual_ids, filtered_expected_desc);

        let range_bucket_args = json!({
            "session_id":"range-fixture", "through_id":snapshot.to_string(),
            "start_ns":start.to_string(), "end_ns":end.to_string(),
            "width_ns":width.to_string(), "filter":{"protocol":"icmpv4"}
        });
        let old_buckets = request(
            &agent,
            "buckets",
            json!({
                "session_id":"range-fixture", "start_ns":start.to_string(),
                "end_ns":end.to_string(), "width_ns":width.to_string(),
                "filter":{"protocol":"icmpv4"}
            }),
        )
        .unwrap();
        let mut range_buckets_sum: std::collections::BTreeMap<i128, u64> =
            std::collections::BTreeMap::new();
        let mut bucket_after: Option<String> = None;
        let mut bucket_slices = 0;
        loop {
            bucket_slices += 1;
            assert!(bucket_slices < 10);
            let mut slice_args = range_bucket_args.clone();
            if let Some(after) = &bucket_after {
                slice_args["after_id"] = json!(after);
            }
            let slice = request(&agent, "range_buckets", slice_args).unwrap();
            for item in slice["buckets"].as_array().unwrap() {
                let ts: i128 = item["start_ns"].as_str().unwrap().parse().unwrap();
                let count = item["count"].as_u64().unwrap();
                *range_buckets_sum.entry(ts).or_insert(0) += count;
            }
            match slice["next_after_id"].as_str() {
                Some(next) => bucket_after = Some(next.to_owned()),
                None => break,
            }
        }
        let merged_buckets: Vec<_> = range_buckets_sum
            .into_iter()
            .map(|(ts, count)| json!({"start_ns": ts.to_string(), "count": count}))
            .collect();
        assert_eq!(json!(merged_buckets), old_buckets["buckets"]);
        let old_unfiltered = request(
            &agent,
            "buckets",
            json!({
                "session_id":"range-fixture", "start_ns":start.to_string(),
                "end_ns":end.to_string(), "width_ns":width.to_string()
            }),
        )
        .unwrap();
        let new_unfiltered = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "start_ns":start.to_string(),
                "end_ns":end.to_string(), "width_ns":width.to_string()
            }),
        )
        .unwrap();
        assert_eq!(new_unfiltered["buckets"], old_unfiltered["buckets"]);
        let with_protocols = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "through_id":snapshot.to_string(),
                "start_ns":start.to_string(), "end_ns":end.to_string(),
                "width_ns":width.to_string(), "include_protocols":true
            }),
        )
        .unwrap();
        assert!(with_protocols["next_after_id"].is_null());
        for bucket in with_protocols["buckets"].as_array().unwrap() {
            let bucket_start = bucket["start_ns"]
                .as_str()
                .unwrap()
                .parse::<i128>()
                .unwrap();
            let mut expected = std::collections::BTreeMap::<String, u64>::new();
            for packet in &original.packets {
                let time = i128::from(packet.timestamp_ns.unwrap());
                if time >= bucket_start && time < (bucket_start + width).min(end) {
                    *expected.entry(packet.protocol.clone()).or_default() += 1;
                }
            }
            let actual = bucket["protocol_counts"].as_object().unwrap();
            assert_eq!(
                actual.values().map(|v| v.as_u64().unwrap()).sum::<u64>(),
                bucket["count"].as_u64().unwrap()
            );
            assert_eq!(bucket["protocol_counts"], json!(expected));
        }
        assert!(new_unfiltered["buckets"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b.get("protocol_counts").is_none()));
        let filtered_protocols = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "through_id":snapshot.to_string(),
                "start_ns":start.to_string(), "end_ns":end.to_string(),
                "width_ns":width.to_string(), "include_protocols":true,
                "filter":{"protocol":"icmpv4"}
            }),
        )
        .unwrap();
        for bucket in filtered_protocols["buckets"].as_array().unwrap() {
            assert_eq!(bucket["protocol_counts"], json!({"ICMP":bucket["count"]}));
        }
        let explicit_false = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "through_id":snapshot.to_string(),
                "start_ns":start.to_string(), "end_ns":end.to_string(),
                "width_ns":width.to_string(), "include_protocols":false
            }),
        )
        .unwrap();
        assert_eq!(explicit_false["buckets"], new_unfiltered["buckets"]);

        let after_first = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "through_id":snapshot.to_string(),
                "after_id":"1", "start_ns":start.to_string(), "end_ns":end.to_string(),
                "width_ns":width.to_string(), "filter":{"protocol":"icmpv4"}
            }),
        )
        .unwrap();
        let old_after_first = request(
            &agent,
            "buckets",
            json!({
                "session_id":"range-fixture", "after_id":"1", "through_id":snapshot.to_string(),
                "start_ns":start.to_string(), "end_ns":end.to_string(),
                "width_ns":width.to_string(), "filter":{"protocol":"icmpv4"}
            }),
        )
        .unwrap();
        assert_eq!(after_first["buckets"], old_after_first["buckets"]);
        assert!(after_first["next_after_id"].is_null());

        let empty_start = end + 100;
        let empty = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "start_ns":empty_start.to_string(),
                "end_ns":(empty_start + 10).to_string(), "width_ns":"10"
            }),
        )
        .unwrap();
        assert!(empty["buckets"].as_array().unwrap().is_empty());
        assert!(empty["next_after_id"].is_null());
        let empty_protocols = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "start_ns":empty_start.to_string(),
                "end_ns":(empty_start + 10).to_string(), "width_ns":"10",
                "include_protocols":true
            }),
        )
        .unwrap();
        assert!(empty_protocols["buckets"].as_array().unwrap().is_empty());
        assert!(empty_protocols["next_after_id"].is_null());
        assert!(request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "start_ns":start.to_string(),
                "end_ns":end.to_string(), "width_ns":width.to_string(), "include_protocols":"true"
            })
        )
        .is_err());
        assert!(request(
            &agent,
            "range_rows",
            json!({"session_id":"range-fixture", "before_id":"0", "start_ns":start.to_string(), "end_ns":end.to_string()})
        )
        .is_err());
        assert!(request(
            &agent,
            "range_rows",
            json!({"session_id":"range-fixture", "limit":129, "start_ns":start.to_string(), "end_ns":end.to_string()})
        )
        .is_err());
        assert!(request(
            &agent,
            "range_buckets",
            json!({"session_id":"range-fixture", "through_id":(snapshot + 1).to_string(), "start_ns":start.to_string(), "end_ns":end.to_string(), "width_ns":width.to_string()})
        )
        .is_err());
        assert!(request(&agent, "range_buckets", range).is_err());
        agent.shutdown().unwrap();
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn range_views_resume_across_raw_byte_slices() {
        let temp = std::env::temp_dir().join(format!(
            "pa-range-budget-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let session_dir = temp.join("sessions").join("range-budget");
        private_dir(&temp.join("sessions")).unwrap();
        private_dir(&session_dir).unwrap();
        let mut session =
            Session::running("range-budget".into(), "fixture0".into(), 100_000_000, None);
        let mut store = Store::open(session_dir.join("records"), 100_000_000, 500_000).unwrap();
        let base = 1_700_000_000_000_000_000u64;
        let small_frame = [0u8; 64];
        for i in 0..600u64 {
            // Non-monotonic timestamp order exercises arrival-ID versus time order.
            let timestamp = base + ((i * 73) % 600) * 1_000;
            store
                .append(timestamp, small_frame.len() as u32, &small_frame)
                .unwrap();
        }
        let large_frame = vec![0u8; 20_000];
        for i in 0..128u64 {
            store
                .append(
                    base + 1_000_000_000 + i * 1_000,
                    large_frame.len() as u32,
                    &large_frame,
                )
                .unwrap();
        }
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        session.sealed_segments = store.sealed_segments();
        let snapshot = session.packets;
        persist(&session_dir, &session).unwrap();
        drop(store);
        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();

        // Protocol buckets are page contributions at one fixed snapshot. The
        // first range has out-of-order timestamps; the second hits the raw cap.
        for (range_start, range_end, expected) in [
            (base, base + 600_000, 600u64),
            (base + 1_000_000_000, base + 1_000_128_000, 128u64),
        ] {
            let mut cursor = "0".to_owned();
            let mut total = 0u64;
            let mut pages = 0;
            loop {
                pages += 1;
                assert!(pages as u64 <= snapshot);
                let result = request(&agent, "range_buckets", json!({
                    "session_id":"range-budget", "through_id":snapshot.to_string(),
                    "after_id":cursor, "start_ns":range_start.to_string(),
                    "end_ns":range_end.to_string(), "width_ns":(range_end-range_start).to_string(),
                    "include_protocols":true
                })).unwrap();
                assert_eq!(result["snapshot_last_id"], snapshot.to_string());
                for bucket in result["buckets"].as_array().unwrap() {
                    let n = bucket["count"].as_u64().unwrap();
                    assert_eq!(
                        bucket["protocol_counts"]
                            .as_object()
                            .unwrap()
                            .values()
                            .map(|v| v.as_u64().unwrap())
                            .sum::<u64>(),
                        n
                    );
                    total += n;
                }
                if let Some(next) = result["next_after_id"].as_str() {
                    assert!(next.parse::<u64>().unwrap() > cursor.parse::<u64>().unwrap());
                    cursor = next.to_owned();
                } else {
                    break;
                }
            }
            if expected == 128 {
                assert!(pages > 1);
            }
            assert_eq!(total, expected);
        }

        // 2 MiB permits 104 of these 20,000-byte frames; the unconsumed packet
        // remains behind next_before_id, then pagination returns every ID once.
        let large_start = base + 1_000_000_000;
        let large_end = large_start + 128_000;
        let mut before = (snapshot + 1).to_string();
        let mut ids = Vec::new();
        let mut pages = 0;
        loop {
            pages += 1;
            assert!(pages as u64 <= snapshot);
            let page = request(
                &agent,
                "range_rows",
                json!({
                    "session_id":"range-budget", "before_id":before,
                    "start_ns":large_start.to_string(), "end_ns":large_end.to_string()
                }),
            )
            .unwrap();
            let rows = page["rows"].as_array().unwrap();
            assert!(rows.len() <= 104);
            for row in rows {
                ids.push(row["packet_id"].as_str().unwrap().parse::<u64>().unwrap());
                assert_eq!(row["captured_len"], large_frame.len());
            }
            match page["next_before_id"].as_str() {
                Some(next) => {
                    assert!(next.parse::<u64>().unwrap() < before.parse::<u64>().unwrap());
                    before = next.to_owned();
                }
                None => break,
            }
        }
        let expected: Vec<u64> = (601..=728).rev().collect();
        assert_eq!(ids, expected);
        agent.shutdown().unwrap();
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn fresh_quota_accounts_raw_tail_and_recovery_preserves_only_acknowledged_packets() {
        let temp = std::env::temp_dir().join(format!(
            "pa-agent-failed-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let limits = Limits {
            quota: 160_000,
            segment: MIN_SEGMENT,
            ..Limits::default()
        };
        let root = temp.join("sessions");
        let session_dir = root.join("fault");
        let records = session_dir.join("records");
        private_dir(&root).unwrap();
        private_dir(&session_dir).unwrap();
        let mut session = Session::running(
            "fault".into(),
            "test0".into(),
            limits.quota - SESSION_BUDGET,
            None,
        );
        let mut store = Store::open(&records, session.quota_bytes, limits.segment).unwrap();
        store.append(1, 16, &[1; 16]).unwrap();
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        persist(&session_dir, &session).unwrap();
        let agent = Agent::open(&temp, limits, Vec::new()).unwrap();
        let (disk, charged) = lock(&agent.registry).unwrap().audit_usage(&root).unwrap();
        assert!(available_capture_quota(limits.quota, charged, disk.len()).is_ok());

        // Model an index fdatasync failure after all bytes reached the filesystem.
        // The storage can be read physically, but no second packet ACK was delivered.
        let raw = records.join("segment-0000000000000000.pcap");
        let acknowledged_bytes = fs::metadata(&raw).unwrap().len();
        store.append(2, 16, &[2; 16]).unwrap();
        drop(store);
        OpenOptions::new()
            .append(true)
            .open(&raw)
            .unwrap()
            .write_all(&[3; 90_000])
            .unwrap();
        let actual =
            fs::metadata(&raw).unwrap().len() + fs::metadata(records.join("index")).unwrap().len();
        let (disk, charged) = lock(&agent.registry).unwrap().audit_usage(&root).unwrap();
        assert_eq!(
            available_capture_quota(limits.quota, charged, disk.len())
                .unwrap_err()
                .code,
            "quota"
        );
        let status = request(&agent, "status", json!({"session_id":"fault"})).unwrap();
        assert_eq!(status["used_bytes"], actual.to_string());
        assert_eq!(
            status["project_used_bytes"],
            (actual + SESSION_BUDGET).to_string()
        );

        // Re-run from the pre-failure checkpoint to simulate loss of the final receipt.
        persist(&session_dir, &session).unwrap();
        let recovered = Agent::open(&temp, limits, Vec::new()).unwrap();
        let status = request(&recovered, "status", json!({"session_id":"fault"})).unwrap();
        assert_eq!(status["recovery_state"], "checkpoint");
        assert_eq!(status["packets"], "1");
        assert_eq!(status["used_bytes"], actual.to_string());
        assert_eq!(
            request(
                &recovered,
                "packet",
                json!({"session_id":"fault","packet_id":"2"})
            )
            .unwrap_err()
            .code,
            "not_found"
        );
        let segments = request(&recovered, "segments", json!({"session_id":"fault"})).unwrap();
        assert_eq!(
            segments["segments"][0]["bytes"],
            acknowledged_bytes.to_string()
        );

        // An explicitly failed receipt also retains its packet watermark across restart.
        finalize_capture(
            &session_dir,
            &mut session,
            Err(RpcError::new(
                "storage_error",
                "injected index sync failure",
            )),
        );
        assert_eq!(session.used_bytes, Some(actual));
        assert_eq!(session.packets, 1);
        persist(&session_dir, &session).unwrap();
        let failed = Agent::open(&temp, limits, Vec::new()).unwrap();
        let status = request(&failed, "status", json!({"session_id":"fault"})).unwrap();
        assert_eq!(status["state"], "failed");
        assert_eq!(status["packets"], "1");
        assert_eq!(status["storage_usage_basis"], "filesystem_snapshot");
        assert_eq!(
            fs::metadata(&raw).unwrap().len() + fs::metadata(records.join("index")).unwrap().len(),
            actual
        );
        fs::remove_dir_all(temp).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn quota_audit_rejects_symlinks_and_marks_totals_unknown() {
        let temp = std::env::temp_dir().join(format!(
            "pa-agent-audit-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let limits = Limits::default();
        let agent = Agent::open(&temp, limits, Vec::new()).unwrap();
        let session_dir = agent.root.join("orphan");
        private_dir(&session_dir).unwrap();
        let records = session_dir.join("records");
        std::os::unix::fs::symlink(&temp, &records).unwrap();
        let mut registry = lock(&agent.registry).unwrap();
        assert!(
            matches!(registry.audit_usage(&agent.root), Err(error) if error.code == "storage_error")
        );
        assert!(registry.usage().is_none());
        let mut session = Session::running("orphan".into(), "test0".into(), limits.quota, None);
        finalize_capture(
            &session_dir,
            &mut session,
            Err(RpcError::new("quota", "requested quota reached")),
        );
        assert_eq!(
            session.wire(registry.usage(), limits.quota)["storage_usage_basis"],
            "unknown"
        );
        assert!(session.used_bytes.is_none());
        assert!(matches!(session.state, State::Failed));
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn hostile_or_out_of_range_query_arguments_fail_before_storage_reads() {
        let temp = std::env::temp_dir().join(format!(
            "pa-agent-bounds-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();
        assert_eq!(
            request(
                &agent,
                "packet",
                json!({"session_id":"../name", "packet_id":"1"})
            )
            .unwrap_err()
            .code,
            "invalid_request"
        );
        assert_eq!(
            request(&agent, "hello", json!({"extra":true}))
                .unwrap_err()
                .code,
            "invalid_request"
        );
        assert_eq!(
            request(&agent, "sessions", json!({"limit":33}))
                .unwrap_err()
                .code,
            "invalid_request"
        );
        fs::remove_dir_all(temp).unwrap();
    }

    /// Isolated offline storage/query workload. Run explicitly with
    /// `cargo test -p protocol-analyzer-agent --features offline-growth-harness isolated_offline_growth_harness -- --ignored --nocapture`.
    /// This never opens a capture interface or socket; the frames are generated below.
    #[test]
    #[ignore = "manual memory and query growth benchmark"]
    fn isolated_offline_growth_harness() {
        use std::time::{Duration, Instant};
        let harness_started = Instant::now();

        const SESSION_ID: &str = "offline-growth";
        const INITIAL: u64 = 500_000;
        let growth_seconds = std::env::var("PA_GROWTH_SECONDS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(60);
        let pps = std::env::var("PA_GROWTH_PPS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(900);
        assert!(growth_seconds >= 60 && pps > 0);
        let temp = std::env::temp_dir().join(format!(
            "pa-offline-growth-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let root = temp.join("sessions");
        private_dir(&root).unwrap();
        let session_dir = root.join(SESSION_ID);
        private_dir(&session_dir).unwrap();
        let record_dir = session_dir.join("records");
        let mut store = Store::open(&record_dir, 1024 * 1024 * 1024, 32 * 1024 * 1024).unwrap();
        let base_ns = 1_700_000_000_000_000_000u64;
        let mut session = Session::running(
            SESSION_ID.into(),
            "offline".into(),
            1024 * 1024 * 1024,
            None,
        );

        let mut frame = vec![0u8; 42];
        frame[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&28u16.to_be_bytes());
        frame[22] = 64;
        frame[23] = 17;
        frame[26..30].copy_from_slice(&[192, 0, 2, 1]);
        frame[30..34].copy_from_slice(&[192, 0, 2, 2]);
        frame[34..36].copy_from_slice(&12_345u16.to_be_bytes());
        frame[36..38].copy_from_slice(&53u16.to_be_bytes());
        frame[38..40].copy_from_slice(&8u16.to_be_bytes());

        for first in (0..INITIAL).step_by(1024) {
            let end = (first + 1024).min(INITIAL);
            for id in first..end {
                store
                    .append_buffered(base_ns + id * 1_111_111, frame.len() as u32, &frame)
                    .unwrap();
            }
            store.commit().unwrap();
        }
        session.packets = store.count();
        session.first_ns = Some(base_ns);
        session.last_ns = Some(base_ns + (INITIAL - 1) * 1_111_111);
        session.used_bytes = Some(store.used_bytes());
        session.sealed_segments = store.sealed_segments();
        persist(&session_dir, &session).unwrap();
        let agent = std::sync::Arc::new(Agent::open(&temp, Limits::default(), Vec::new()).unwrap());
        eprintln!(
            "HARNESS_READY {{\"elapsed_s\":{:.3},\"frames\":{},\"disk_bytes\":{}}}",
            harness_started.elapsed().as_secs_f64(),
            store.count(),
            store.used_bytes()
        );
        std::thread::sleep(Duration::from_secs(4));
        eprintln!(
            "HARNESS_LOADED_STEADY {{\"elapsed_s\":{:.3},\"frames\":{},\"disk_bytes\":{}}}",
            harness_started.elapsed().as_secs_f64(),
            store.count(),
            store.used_bytes()
        );

        let live_started = Instant::now();
        eprintln!(
            "HARNESS_GROWTH_START {{\"elapsed_s\":{:.3},\"target_pps\":{}}}",
            harness_started.elapsed().as_secs_f64(),
            pps
        );
        let published = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(INITIAL));
        let published_elapsed_ns = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let writer_agent = agent.clone();
        let writer_count = published.clone();
        let writer_elapsed = published_elapsed_ns.clone();
        let writer = std::thread::spawn(move || {
            let start = Instant::now();
            let final_id = INITIAL + growth_seconds * pps;
            let mut next_id = INITIAL;
            while next_id < final_id {
                let elapsed_ns = start.elapsed().as_nanos();
                let due = ((elapsed_ns * u128::from(pps)) / 1_000_000_000) as u64;
                let target = (INITIAL + due).min(final_id);
                if next_id < target {
                    let batch_end = (next_id + 256).min(target);
                    for id in next_id..batch_end {
                        if store.would_rotate(frame.len()) {
                            store.commit().unwrap();
                        }
                        store
                            .append_buffered(base_ns + id * 1_111_111, frame.len() as u32, &frame)
                            .unwrap();
                    }
                    store.commit().unwrap();
                    next_id = batch_end;
                    session.packets = store.count();
                    session.last_ns = Some(base_ns + (next_id - 1) * 1_111_111);
                    session.used_bytes = Some(store.used_bytes());
                    if let Ok(mut registry) = writer_agent.registry.lock() {
                        registry.sessions.insert(SESSION_ID.into(), session.clone());
                    }
                    writer_count.store(next_id, std::sync::atomic::Ordering::Release);
                    writer_elapsed.store(
                        start.elapsed().as_nanos() as u64,
                        std::sync::atomic::Ordering::Release,
                    );
                } else {
                    std::thread::sleep(Duration::from_micros(100));
                }
            }
            store.seal().unwrap();
            store
        });

        let interval = Duration::from_secs(1);
        let mut next_tick = live_started + interval;
        let mut query_rows = Vec::new();
        let mut query_buckets = Vec::new();
        let mut append_query_ms = Vec::new();
        let mut samples = 0u64;
        let final_id = INITIAL + growth_seconds * pps;
        while live_started.elapsed() < Duration::from_secs(growth_seconds)
            || published.load(std::sync::atomic::Ordering::Acquire) < final_id
        {
            if Instant::now() < next_tick {
                std::thread::sleep(next_tick - Instant::now());
            }
            let through = published.load(std::sync::atomic::Ordering::Acquire);
            if through <= INITIAL {
                next_tick += interval;
                continue;
            }
            let end_ns = base_ns + (through - 1) * 1_111_111 + 1;
            let start_ns = end_ns - 30_000_000_000;
            let row_started = Instant::now();
            let mut before_id = through + 1;
            let mut row_count = 0;
            while row_count < 64 {
                let page = request(
                    &agent,
                    "range_rows",
                    json!({
                        "session_id": SESSION_ID, "through_id": through.to_string(),
                        "before_id": before_id.to_string(), "start_ns": start_ns.to_string(),
                        "end_ns": end_ns.to_string(), "limit": 64 - row_count
                    }),
                )
                .unwrap();
                row_count += page["rows"].as_array().unwrap().len();
                let Some(next) = page["next_before_id"].as_str() else {
                    break;
                };
                let next = next.parse().unwrap();
                assert!(next < before_id);
                before_id = next;
            }
            let row_ms = row_started.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(row_count, 64, "query must return 64 visible synthetic rows");
            let bucket_started = Instant::now();
            let mut after_id = 0;
            let mut bucket_count = 0u64;
            loop {
                let page = request(
                    &agent,
                    "range_buckets",
                    json!({
                        "session_id": SESSION_ID, "through_id": through.to_string(),
                        "after_id": after_id.to_string(), "start_ns": start_ns.to_string(),
                        "end_ns": end_ns.to_string(), "width_ns": "5000000000"
                    }),
                )
                .unwrap();
                bucket_count += page["buckets"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|b| b["count"].as_u64().unwrap())
                    .sum::<u64>();
                let Some(next) = page["next_after_id"].as_str() else {
                    break;
                };
                let next = next.parse().unwrap();
                assert!(next > after_id);
                after_id = next;
            }
            let bucket_ms = bucket_started.elapsed().as_secs_f64() * 1000.0;
            let first_id =
                ((start_ns.saturating_sub(base_ns) + 1_111_110) / 1_111_111).min(through);
            let expected = through - first_id;
            assert_eq!(
                bucket_count, expected,
                "aggregate must cover every generated row in range"
            );
            query_rows.push(row_ms);
            query_buckets.push(bucket_ms);
            let published_at = published_elapsed_ns.load(std::sync::atomic::Ordering::Acquire);
            append_query_ms.push(
                (live_started.elapsed().as_nanos() as u64).saturating_sub(published_at) as f64
                    / 1_000_000.0,
            );
            samples += 1;
            eprintln!("HARNESS_SAMPLE {{\"elapsed_s\":{},\"through\":{},\"rows\":{},\"aggregate_rows\":{},\"expected_rows\":{},\"row_ms\":{:.3},\"bucket_ms\":{:.3},\"append_to_query_ms\":{:.3}}}",
                live_started.elapsed().as_secs_f64(), through, row_count, bucket_count, expected, row_ms, bucket_ms,
                append_query_ms.last().unwrap());
            next_tick += interval;
        }
        let store = writer.join().unwrap();
        let total = store.count();
        let disk_bytes = store.used_bytes();
        assert_eq!(total, INITIAL + (growth_seconds * pps));
        eprintln!("HARNESS_DONE {{\"initial_frames\":{},\"growth_seconds\":{},\"live_elapsed_s\":{:.3},\"pps\":{},\"appended_frames\":{},\"total_frames\":{},\"query_samples\":{},\"disk_bytes\":{},\"row_ms\":{:?},\"bucket_ms\":{:?},\"append_to_query_ms\":{:?}}}",
            INITIAL, growth_seconds, live_started.elapsed().as_secs_f64(), pps, total - INITIAL, total, samples, disk_bytes, query_rows, query_buckets, append_query_ms);
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
            let status = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
            assert_eq!(status, 0);
            // Linux reports KiB, Darwin reports bytes. Keep the output unit
            // identical for the two platforms measured by this harness.
            let peak_rss_bytes = u64::try_from(usage.ru_maxrss).unwrap();
            #[cfg(target_os = "linux")]
            let peak_rss_bytes = peak_rss_bytes.checked_mul(1024).unwrap();
            eprintln!("HARNESS_RUSAGE {{\"peak_rss_bytes\":{peak_rss_bytes}}}");
        }
        drop(agent);
        drop(store);
        fs::remove_dir_all(temp).unwrap();
    }
    #[test]
    fn valid_interface_accepts_linux_and_windows_ids_and_rejects_unsafe_names() {
        assert!(valid_interface("eth0"));
        assert!(valid_interface("lo"));
        assert!(valid_interface("enp0s3.100"));
        assert!(valid_interface("raw:192.168.100.200"));
        assert!(valid_interface("pktmon:12"));
        assert!(valid_interface(&"a".repeat(64)));
        assert!(!valid_interface(""));
        assert!(!valid_interface(&"a".repeat(65)));
        assert!(!valid_interface("."));
        assert!(!valid_interface(".."));
        assert!(!valid_interface("eth0/1"));
        assert!(!valid_interface("raw:192.168.1.1\\bad"));
        assert!(!valid_interface("raw:192.168.1.1 (Wi-Fi)"));
        assert!(!valid_interface("eth0\n"));
    }

    #[test]
    fn panicked_capture_worker_reclaims_busy_state_and_persists_failed_receipt() {
        let temp = std::env::temp_dir().join(format!(
            "pa-panic-recover-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let limits = Limits {
            quota: 168_000,
            segment: 80_000,
            auto_prune_stopped: true,
            #[cfg(unix)]
            keep_stopped_index: true,
        };
        let agent = Agent::open(&temp, limits, vec!["lo".into()]).unwrap();
        let dir = agent.root.join("panicked-cap");
        private_dir(&dir).unwrap();
        let records = dir.join("records");
        let _store = Store::open(&records, limits.quota, limits.segment).unwrap();
        drop(_store);

        let mut session = Session::running("panicked-cap".into(), "lo".into(), limits.quota, None);
        session.generation = Some(new_generation().unwrap());
        persist(&dir, &session).unwrap();

        // 1. While a worker is still running, reclaim_finished_active must return "busy".
        let release = Arc::new(AtomicBool::new(false));
        let release_worker = Arc::clone(&release);
        let running_worker = std::thread::spawn(move || {
            while !release_worker.load(Ordering::Acquire) {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            panic!("simulated capture worker panic");
        });
        {
            let mut registry = lock(&agent.registry).unwrap();
            registry.sessions.insert("panicked-cap".into(), session);
            registry.active = Some(Active {
                id: "panicked-cap".into(),
                cancel: Arc::new(AtomicBool::new(false)),
                worker: running_worker,
            });
            assert_eq!(
                agent.reclaim_finished_active(&mut registry).unwrap_err().code,
                "busy"
            );
        }

        // 2. Let the worker panic and finish, then verify recovery clears "busy" and persists Failed.
        release.store(true, Ordering::Release);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let finished = lock(&agent.registry)
                .unwrap()
                .active
                .as_ref()
                .is_some_and(|active| active.worker.is_finished());
            if finished {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "panicking worker did not finish in time"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        {
            let mut registry = lock(&agent.registry).unwrap();
            agent.reclaim_finished_active(&mut registry).unwrap();
            assert!(registry.active.is_none());
            let failed = registry.sessions.get("panicked-cap").unwrap();
            assert!(failed.state == State::Failed);
            assert_eq!(failed.stop_reason.as_deref(), Some("capture_error"));
            assert_eq!(failed.message.as_deref(), Some("capture worker panicked"));
            assert_eq!(failed.observed_uncommitted, None);
            assert!(failed.ended_ns.is_some());
        }

        let persisted: Session =
            serde_json::from_slice(&fs::read(dir.join("session.json")).unwrap()).unwrap();
        assert!(persisted.state == State::Failed);
        assert_eq!(persisted.message.as_deref(), Some("capture worker panicked"));

        drop(agent);
        fs::remove_dir_all(temp).unwrap();
    }
}

#[cfg(test)]
mod snapshot_detail_protocol_tests {
    use super::*;

    #[test]
    fn new_detail_is_prefix_bound_and_legacy_packet_is_unchanged() {
        let temp = std::env::temp_dir().join(format!(
            "pa-detail-contract-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let root = temp.join("sessions");
        let path = root.join("contract");
        private_dir(&root).unwrap();
        private_dir(&path).unwrap();
        let mut store = Store::open(path.join("records"), 100_000_000, MIN_SEGMENT).unwrap();
        let frame = [0u8; 42];
        for i in 0..3 {
            store
                .append_buffered(1000 + i, frame.len() as u32, &frame)
                .unwrap();
        }
        store.commit().unwrap();
        let mut session = Session::running("contract".into(), "fixture0".into(), 100_000_000, None);
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        persist(&path, &session).unwrap();
        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();
        let call = |op: &str, args: Value| agent.dispatch(op, args.as_object().unwrap().clone());
        assert_eq!(call("hello", json!({})).unwrap()["packet_snapshot"], 1);
        let old = call("packet", json!({"session_id":"contract","packet_id":"2"})).unwrap();
        assert!(old.get("snapshot_last_id").is_none());
        let new = call(
            "packet_at",
            json!({"session_id":"contract","packet_id":"2","through_id":"2"}),
        )
        .unwrap();
        assert_eq!(new["snapshot_last_id"], "2");
        for key in ["row", "raw_hex", "fields", "truncated_fields"] {
            assert_eq!(new[key], old[key]);
        }
        assert_eq!(
            call("packet", json!({"session_id":"contract","packet_id":"3"})).unwrap()["row"]
                ["packet_id"],
            "3"
        );
        for (packet, through, expected) in [
            ("3", "2", "not_found"),
            ("0", "2", "not_found"),
            ("1", "0", "not_found"),
            ("1", "4", "invalid_request"),
            ("1", "bad", "invalid_request"),
        ] {
            assert_eq!(
                call(
                    "packet_at",
                    json!({"session_id":"contract","packet_id":packet,"through_id":through})
                )
                .unwrap_err()
                .code,
                expected
            );
        }
        assert_eq!(
            call(
                "packet_at",
                json!({"session_id":"contract","packet_id":"1"})
            )
            .unwrap_err()
            .code,
            "invalid_request"
        );
        assert_eq!(
            call(
                "packet",
                json!({"session_id":"contract","packet_id":"1","through_id":"2"})
            )
            .unwrap_err()
            .code,
            "invalid_request"
        );
        drop(agent);
        drop(store);
        fs::remove_dir_all(temp).unwrap();
    }
}

#[cfg(test)]
mod generation_protocol_tests {
    use super::*;
    #[test]
    fn replacement_with_same_id_is_rejected_before_and_after_restart() {
        let temp =
            std::env::temp_dir().join(format!("pa-generation-{}-{}", std::process::id(), now_ns()));
        private_dir(&temp).unwrap();
        let sessions = temp.join("sessions");
        private_dir(&sessions).unwrap();
        let make = |dir: &Path, byte: u8| {
            private_dir(dir).unwrap();
            let mut store = Store::open(dir.join("records"), 100_000_000, MIN_SEGMENT).unwrap();
            store.append_buffered(1000, 42, &[byte; 42]).unwrap();
            store.commit().unwrap();
            let mut session = Session::running("same".into(), "fixture0".into(), 100_000_000, None);
            session.generation = Some(new_generation().unwrap());
            session.packets = store.count();
            session.used_bytes = Some(store.used_bytes());
            persist(dir, &session).unwrap();
            drop(store);
            session.generation.unwrap()
        };
        let path = sessions.join("same");
        let gen_a = make(&path, 1);
        let gen_b = make(&temp.join("replacement"), 2);
        assert_ne!(gen_a, gen_b);
        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();
        let call = |agent: &Agent, op: &str, args: Value| {
            agent.dispatch(op, args.as_object().unwrap().clone())
        };
        let args = |generation: &str| json!({"session_id":"same","packet_id":"1","through_id":"1","generation":generation});
        let original = call(&agent, "packet_at_v2", args(&gen_a)).unwrap();
        assert_eq!(original["generation"], gen_a);
        assert_eq!(original["raw_hex"], "01".repeat(42));
        let rows = || json!({"session_id":"same","through_id":"1","generation":gen_a,"start_ns":"1000","end_ns":"1001","limit":1});
        let buckets = || json!({"session_id":"same","through_id":"1","generation":gen_a,"start_ns":"1000","end_ns":"1001","width_ns":"1"});
        assert_eq!(
            call(&agent, "range_rows_v2", rows()).unwrap()["generation"],
            gen_a
        );
        assert_eq!(
            call(&agent, "range_buckets_v2", buckets()).unwrap()["generation"],
            gen_a
        );
        assert_eq!(
            call(
                &agent,
                "packet_at_v2",
                json!({"session_id":"same","packet_id":"1","through_id":"2","generation":gen_a})
            )
            .unwrap_err()
            .code,
            "invalid_request"
        );
        fs::rename(&path, temp.join("old")).unwrap();
        fs::rename(temp.join("replacement"), &path).unwrap();
        assert_eq!(
            call(&agent, "range_rows_v2", rows()).unwrap_err().code,
            "stale_generation"
        );
        assert_eq!(
            call(&agent, "range_buckets_v2", buckets())
                .unwrap_err()
                .code,
            "stale_generation"
        );
        assert_eq!(
            call(&agent, "packet_at_v2", args(&gen_a)).unwrap_err().code,
            "stale_generation"
        );
        assert_eq!(
            call(&agent, "packet_at_v2", args(&gen_b)).unwrap_err().code,
            "stale_generation"
        );
        drop(agent);
        let reopened = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();
        assert_eq!(
            call(&reopened, "status", json!({"session_id":"same"})).unwrap()["generation"],
            gen_b
        );
        assert_eq!(
            call(&reopened, "packet_at_v2", args(&gen_a))
                .unwrap_err()
                .code,
            "stale_generation"
        );
        let current = call(&reopened, "packet_at_v2", args(&gen_b)).unwrap();
        assert_eq!(current["generation"], gen_b);
        assert_eq!(current["raw_hex"], "02".repeat(42));
        assert_eq!(
            call(
                &reopened,
                "packet",
                json!({"session_id":"same","packet_id":"1"})
            )
            .unwrap()["row"]["packet_id"],
            "1"
        );
        drop(reopened);
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn optional_generation_guards_segments_export_chunk_frames_stop_and_status() {
        let temp = std::env::temp_dir().join(format!(
            "pa-generation-opt-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let sessions = temp.join("sessions");
        private_dir(&sessions).unwrap();
        let make = |dir: &Path, byte: u8| {
            private_dir(dir).unwrap();
            let mut store = Store::open(dir.join("records"), 100_000_000, MIN_SEGMENT).unwrap();
            store.append(1000, 42, &[byte; 42]).unwrap();
            store.seal().unwrap();
            let mut session = Session::running("same".into(), "fixture0".into(), 100_000_000, None);
            session.state = State::Stopped;
            session.generation = Some(new_generation().unwrap());
            session.packets = store.count();
            session.sealed_segments = store.sealed_segments();
            session.used_bytes = Some(store.used_bytes());
            persist(dir, &session).unwrap();
            drop(store);
            session.generation.unwrap()
        };
        let path = sessions.join("same");
        let gen_a = make(&path, 1);
        let gen_b = make(&temp.join("replacement"), 2);
        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();
        let call = |op: &str, args: Value| agent.dispatch(op, args.as_object().unwrap().clone());

        // Matching generation succeeds on all guarded ops.
        assert_eq!(
            call("status", json!({"session_id":"same","generation":gen_a})).unwrap()["generation"],
            gen_a
        );
        assert_eq!(
            call("stop", json!({"session_id":"same","generation":gen_a})).unwrap()["generation"],
            gen_a
        );
        assert_eq!(
            call("segments", json!({"session_id":"same","generation":gen_a})).unwrap()
                ["generation"],
            gen_a
        );
        assert_eq!(
            call(
                "export_chunk",
                json!({"session_id":"same","segment":1,"generation":gen_a})
            )
            .unwrap()["generation"],
            gen_a
        );
        assert_eq!(
            call("frames", json!({"session_id":"same","generation":gen_a})).unwrap()["generation"],
            gen_a
        );

        // Omitting generation remains backward compatible.
        assert!(call("segments", json!({"session_id":"same"})).is_ok());
        assert!(call("export_chunk", json!({"session_id":"same","segment":1})).is_ok());
        assert!(call("frames", json!({"session_id":"same"})).is_ok());
        assert!(call("stop", json!({"session_id":"same"})).is_ok());
        assert!(call("status", json!({"session_id":"same"})).is_ok());

        // Invalid generation format fails with invalid_request.
        for (op, args) in [
            ("segments", json!({"session_id":"same","generation":"bad"})),
            (
                "export_chunk",
                json!({"session_id":"same","segment":1,"generation":"bad"}),
            ),
            ("frames", json!({"session_id":"same","generation":"bad"})),
            ("stop", json!({"session_id":"same","generation":"bad"})),
            ("status", json!({"session_id":"same","generation":"bad"})),
        ] {
            assert_eq!(call(op, args).unwrap_err().code, "invalid_request");
        }

        // Replace session directory on disk so gen_a becomes stale.
        fs::rename(&path, temp.join("old")).unwrap();
        fs::rename(temp.join("replacement"), &path).unwrap();

        for (op, args) in [
            ("segments", json!({"session_id":"same","generation":gen_a})),
            (
                "export_chunk",
                json!({"session_id":"same","segment":1,"generation":gen_a}),
            ),
            ("frames", json!({"session_id":"same","generation":gen_a})),
            ("stop", json!({"session_id":"same","generation":gen_a})),
            ("status", json!({"session_id":"same","generation":gen_a})),
            ("segments", json!({"session_id":"same","generation":gen_b})),
            ("stop", json!({"session_id":"same","generation":gen_b})),
        ] {
            assert_eq!(
                call(op, args).unwrap_err().code,
                "stale_generation",
                "expected stale_generation for {op}"
            );
        }

        drop(agent);
        fs::remove_dir_all(temp).unwrap();
    }
}
