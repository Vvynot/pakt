//! The capture service is owned by the status application, never by eframe.
//! The PKTAP reader and index writer already run off-thread. Menu ticks only
//! pick the latest commit off their single-slot mailbox.
use super::{library::Target, now_ns, Command, MenuBarStyle, Phase, Publication, Snapshot};
use crate::{
    live_tail::{merge_tail_rows, IPC_TAIL_BATCH_LIMIT},
    live_telemetry::{
        compile_watch_rule, ErrorCounts, TelemetrySnapshot, TimelineBin, WatchLiveSample,
        WatchRule, MAX_STATUS_WATCHES, WATCH_SPARK_SLOTS,
    },
    local_viewport::{ActiveRecording, ActiveWindow},
    platform::{CaptureController, CaptureEvent},
};
use protocol_analyzer_core::StopReason;
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};

const MAX_WATCHES_FILE_BYTES: u64 = 256 * 1024;
const MAX_UNPINNED_WATCH_IDS: usize = 32;
static WATCH_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Default)]
struct WatchHistory {
    id: String,
    last_down: u64,
    last_up: u64,
    last_other: u64,
    last_frames: u64,
    down_bps: u64,
    up_bps: u64,
    other_bps: u64,
    pps: u64,
    total_bytes: u64,
    total_frames: u64,
    errors: u64,
    sparkline: VecDeque<u64>,
}

fn status_watches_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("PROTOCOL_ANALYZER_WORKBENCH_PREFERENCES") {
        let path = PathBuf::from(path);
        if !path.is_absolute() || path.file_name().is_none() {
            return None;
        }
        return Some(path.with_file_name("status-watches-v1.json"));
    }
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())?;
    Some(home.join("Library/Application Support/Protocol Analyzer/status-watches-v1.json"))
}

fn normalize_watches(watches: Vec<WatchRule>) -> Vec<WatchRule> {
    let mut out = Vec::with_capacity(watches.len().min(MAX_STATUS_WATCHES));
    for watch in watches {
        if watch.id.is_empty() || watch.matcher.groups.is_empty() {
            continue;
        }
        if out.iter().any(|existing: &WatchRule| existing.id == watch.id) {
            continue;
        }
        out.push(watch);
        if out.len() >= MAX_STATUS_WATCHES {
            break;
        }
    }
    out
}

fn load_watches_from_path(path: &Path) -> Vec<WatchRule> {
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    if !meta.is_file()
        || meta.len() > MAX_WATCHES_FILE_BYTES
        || meta.uid() != unsafe { libc::geteuid() }
    {
        return Vec::new();
    }
    let Ok(parsed) = serde_json::from_reader::<_, Vec<WatchRule>>(file.take(MAX_WATCHES_FILE_BYTES))
    else {
        return Vec::new();
    };
    normalize_watches(parsed)
}

fn save_watches_to_path(path: &Path, watches: &[WatchRule]) -> io::Result<()> {
    let normalized = normalize_watches(watches.to_vec());
    let bytes = serde_json::to_vec(&normalized)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if bytes.len() as u64 > MAX_WATCHES_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "status watches file exceeds size cap",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing watches parent dir"))?;
    match fs::symlink_metadata(parent) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "watches parent path is not a directory",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(parent)?;
        }
        Err(e) => return Err(e),
    }
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "watches target must be a regular file",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing watches file name"))?
        .to_string_lossy();
    for _ in 0..32 {
        let tmp = parent.join(format!(
            ".{file_name}.{}.{}.tmp",
            std::process::id(),
            WATCH_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let write_result = (|| -> io::Result<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate temporary watches file",
    ))
}

pub(super) fn load_saved_watches() -> Vec<WatchRule> {
    if cfg!(test) {
        return Vec::new();
    }
    let Some(path) = status_watches_path() else {
        return Vec::new();
    };
    load_watches_from_path(&path)
}

pub(super) fn save_watches(watches: &[WatchRule]) {
    if cfg!(test) {
        return;
    }
    let Some(path) = status_watches_path() else {
        return;
    };
    let _ = save_watches_to_path(&path, watches);
}

type PublicationResult = Result<(PathBuf, Option<String>), String>;
type Lease = (Arc<ActiveRecording>, ActiveWindow);
struct PreviousTelemetry {
    samples: VecDeque<[u64; 3]>,
    pps_samples: VecDeque<u64>,
    timeline: VecDeque<TimelineBin>,
    last: [u64; 3],
    last_frames: u64,
    last_err_frames: u64,
    last_warn_frames: u64,
    dropped_baseline: u64,
    mark_in_current_sec: bool,
    last_telemetry: TelemetrySnapshot,
    watch_history: Vec<WatchHistory>,
    peak_bps: u64,
    peak_pps: u64,
    stopped_elapsed: Option<Duration>,
    last_free_bytes: Option<u64>,
    local_ip: Option<String>,
    started: Instant,
}
use crate::recording_marks::{self, MAX_MARKS};
pub(super) struct Recorder {
    capture: CaptureController,
    pub(super) wake: Option<Arc<dyn Fn() + Send + Sync>>,
    pub state: Snapshot,
    lease: Option<Lease>,
    previous: Option<(Snapshot, Lease)>,
    previous_telemetry: Option<PreviousTelemetry>,
    retired_previous: Vec<(String, Lease)>,
    save_after_stop: bool,
    discarded_autosave: bool,
    previous_discarded_autosave: bool,
    marker_ack: u64,
    saving: Option<mpsc::Receiver<PublicationResult>>,
    target: Option<Target>,
    pub speed: bool,
    pub style: MenuBarStyle,
    pub show_menu_bar: bool,
    reserve_gib: u8,
    pub samples: VecDeque<[u64; 3]>,
    pub pps_samples: VecDeque<u64>,
    pub timeline: VecDeque<TimelineBin>,
    pub peak_bps: u64,
    pub peak_pps: u64,
    pub stopped_elapsed: Option<Duration>,
    pub last_free_bytes: Option<u64>,
    pub local_ip: Option<String>,
    pub started: Instant,
    sampled: Instant,
    disk_check: Instant,
    last: [u64; 3],
    last_frames: u64,
    last_err_frames: u64,
    last_warn_frames: u64,
    pub dropped_baseline: u64,
    mark_in_current_sec: bool,
    last_telemetry: TelemetrySnapshot,
    pub watches: Vec<WatchRule>,
    watch_history: Vec<WatchHistory>,
    pub quit_when_closed: bool,
}
impl Default for Recorder {
    fn default() -> Self {
        let now = Instant::now();
        let mut capture = CaptureController::default();
        let _ = capture.refresh();
        let local_ip = lookup_interface_ip(&capture.interface);
        let watches = load_saved_watches();
        let watch_history = watches
            .iter()
            .map(|w| WatchHistory {
                id: w.id.clone(),
                ..Default::default()
            })
            .collect();
        Self {
            capture,
            wake: None,
            state: Default::default(),
            lease: None,
            previous: None,
            previous_telemetry: None,
            retired_previous: Vec::new(),
            save_after_stop: false,
            discarded_autosave: false,
            previous_discarded_autosave: false,
            marker_ack: 0,
            saving: None,
            target: None,
            reserve_gib: 1,
            speed: true,
            style: MenuBarStyle::TotalRate,
            show_menu_bar: true,
            samples: VecDeque::new(),
            pps_samples: VecDeque::new(),
            timeline: VecDeque::new(),
            peak_bps: 0,
            peak_pps: 0,
            stopped_elapsed: None,
            last_free_bytes: None,
            local_ip,
            started: now,
            sampled: now,
            disk_check: now,
            last: [0; 3],
            last_frames: 0,
            last_err_frames: 0,
            last_warn_frames: 0,
            dropped_baseline: 0,
            mark_in_current_sec: false,
            last_telemetry: TelemetrySnapshot::default(),
            watches,
            watch_history,
            quit_when_closed: false,
        }
    }
}
impl Recorder {
    #[cfg(feature = "qa-resident")]
    pub(super) fn prepare_fixture(
        &mut self,
        root: &std::path::Path,
    ) -> std::io::Result<(Arc<crate::platform::pktap::Recording>, std::fs::File)> {
        if root.join("managed").is_dir() {
            let target = Target::reserve(crate::recording_staging::RecordingStorageConfig {
                selected_parent: root.join("managed"),
                retention: Default::default(),
                automatic_retention: false,
            })?;
            let stream = crate::platform::pktap::managed_recording(&target.reservation)?;
            self.target = Some(target);
            Ok(stream)
        } else {
            Ok(crate::platform::pktap::test_recording())
        }
    }

    fn snapshot_telemetry(&self) -> PreviousTelemetry {
        PreviousTelemetry {
            samples: self.samples.clone(),
            pps_samples: self.pps_samples.clone(),
            timeline: self.timeline.clone(),
            last: self.last,
            last_frames: self.last_frames,
            last_err_frames: self.last_err_frames,
            last_warn_frames: self.last_warn_frames,
            dropped_baseline: self.dropped_baseline,
            mark_in_current_sec: self.mark_in_current_sec,
            last_telemetry: self.last_telemetry.clone(),
            watch_history: self.watch_history.clone(),
            peak_bps: self.peak_bps,
            peak_pps: self.peak_pps,
            stopped_elapsed: self.stopped_elapsed,
            last_free_bytes: self.last_free_bytes,
            local_ip: self.local_ip.clone(),
            started: self.started,
        }
    }
    fn reset_telemetry(&mut self, initial_free: Option<u64>) {
        self.samples.clear();
        self.pps_samples.clear();
        self.timeline.clear();
        self.last = [0; 3];
        self.last_frames = 0;
        self.last_err_frames = 0;
        self.last_warn_frames = 0;
        self.dropped_baseline = 0;
        self.mark_in_current_sec = false;
        self.last_telemetry = TelemetrySnapshot::default();
        self.reset_watch_counters();
        self.peak_bps = 0;
        self.peak_pps = 0;
        self.stopped_elapsed = None;
        self.last_free_bytes = initial_free;
        self.local_ip = lookup_interface_ip(&self.state.interface);
        self.started = Instant::now();
        self.sampled = self.started;
        self.disk_check = self.started;
    }
    #[allow(dead_code)]
    pub fn available_interfaces(&mut self) -> Vec<String> {
        if !self.busy() {
            let _ = self.capture.refresh();
        }
        self.capture.interfaces.clone()
    }
    #[allow(dead_code)]
    pub fn cycle_interface(&mut self) {
        if self.state.phase != Phase::Idle {
            return;
        }
        let _ = self.capture.refresh();
        if self.capture.interfaces.is_empty() {
            return;
        }
        let next = match self
            .capture
            .interfaces
            .iter()
            .position(|iface| iface == &self.state.interface)
        {
            Some(idx) => {
                self.capture.interfaces[(idx + 1) % self.capture.interfaces.len()].clone()
            }
            None => self.capture.interfaces[0].clone(),
        };
        self.state.interface = next.clone();
        self.capture.interface = next.clone();
        self.local_ip = lookup_interface_ip(&next);
    }
    pub fn start_default(&mut self) {
        if self.busy() {
            return;
        }
        if let Err(e) = self.capture.refresh() {
            self.state.warn = Some(format!("未找到可监控的网络接口。{e}"));
            return;
        }
        let preferred = self.state.interface.trim();
        let iface = if !preferred.is_empty()
            && self.capture.interfaces.iter().any(|i| i == preferred)
        {
            preferred.to_owned()
        } else if !self.capture.interface.trim().is_empty() {
            self.capture.interface.clone()
        } else if let Some(first) = self.capture.interfaces.first() {
            first.clone()
        } else {
            self.state.warn = Some("未找到可监控的网络接口。".into());
            return;
        };
        let req = self.state.request;
        self.start(iface, String::new(), req, None);
    }

    fn start(&mut self, interface: String, filter: String, request: u64, folder: Option<PathBuf>) {
        if self.busy() {
            self.state.request = request;
            self.state.warn = Some("已有录制正在进行。".into());
            return;
        }
        // The old session stays readable until the replacement actually
        // publishes. A canceled prompt must not orphan a stopped recording.
        let prior = std::mem::take(&mut self.state);
        self.state = Snapshot {
            interface: interface.clone(),
            request,
            session: format!("menu-{}-{}", std::process::id(), now_ns()),
            marker_ack: self.marker_ack,
            stop_ack: prior.stop_ack,
            forgotten: prior.forgotten,
            suspended: prior.suspended,
            front: prior.front,
            minute: prior.minute,
            quit: prior.quit,
            open_page: prior.open_page.clone(),
            open_page_seq: prior.open_page_seq,
            focus_watch_rule: prior.focus_watch_rule.clone(),
            focus_watch_seq: prior.focus_watch_seq,
            unpinned_watch_ids: prior.unpinned_watch_ids.clone(),
            unpin_watch_seq: prior.unpin_watch_seq,
            menu_pinned_rules: prior.menu_pinned_rules.clone(),
            pin_watch_seq: prior.pin_watch_seq,
            style: prior.style,
            style_seq: prior.style_seq,
            ..Default::default()
        };
        self.previous = self.lease.take().map(|lease| (prior, lease));
        self.previous_telemetry = self.previous.as_ref().map(|_| self.snapshot_telemetry());
        self.previous_discarded_autosave = self.discarded_autosave;
        self.local_ip = lookup_interface_ip(&interface);
        self.target = None;
        self.save_after_stop = false;
        self.discarded_autosave = false;
        self.capture.interface = interface.clone();
        self.capture.filter = filter;
        let mut initial_free = None;
        let result = self.capture.refresh().and_then(|_| {
            if self.capture.interface != interface {
                return Err("选中的接口已经离线，请刷新接口。".into());
            }
            let temp_free = free_bytes(&std::env::temp_dir());
            if temp_free.is_some_and(|v| v < reserve_bytes(self.reserve_gib) + 128 * 1024 * 1024) {
                return Err("临时索引空间低于预留值，未开始录制。".into());
            }
            if let Some(folder) = folder {
                let folder_free = free_bytes(&folder);
                if folder_free
                    .is_some_and(|v| v < reserve_bytes(self.reserve_gib) + 128 * 1024 * 1024)
                {
                    return Err("录制目录空间不足，未开始录制。".into());
                }
                initial_free = temp_free.into_iter().chain(folder_free).min();
                let target = Target::create(&folder)?;
                let result = self.capture.start_library_paged(&target.reservation);
                self.target = Some(target);
                result
            } else {
                initial_free = temp_free;
                self.capture.start_pktap_temporary(true)
            }
        });
        match result {
            Ok(_) => {
                self.capture.set_pktap_wake(self.wake.clone());
                self.state.phase = Phase::Request;
                self.reset_telemetry(initial_free);
            }
            Err(e) => {
                self.state.failed = Some(e);
                self.restore_if_empty();
            }
        }
    }
    fn restore_if_empty(&mut self) {
        if self.state.publication.is_some() {
            return;
        }
        self.target = None;
        let telemetry = self.previous_telemetry.take();
        let Some((mut prior, lease)) = self.previous.take() else {
            return;
        };
        prior.request = self.state.request;
        prior.forgotten = prior.forgotten.max(self.state.forgotten);
        prior.suspended = prior.suspended.max(self.state.suspended);
        prior.front = self.state.front;
        prior.minute = self.state.minute;
        prior.open_page = self.state.open_page.clone();
        prior.open_page_seq = self.state.open_page_seq;
        prior.focus_watch_rule = self.state.focus_watch_rule.clone();
        prior.focus_watch_seq = prior.focus_watch_seq.max(self.state.focus_watch_seq);
        prior.unpinned_watch_ids = self.state.unpinned_watch_ids.clone();
        prior.unpin_watch_seq = prior.unpin_watch_seq.max(self.state.unpin_watch_seq);
        prior.menu_pinned_rules = self.state.menu_pinned_rules.clone();
        prior.pin_watch_seq = prior.pin_watch_seq.max(self.state.pin_watch_seq);
        prior.quit = self.state.quit;
        prior.marker_ack = self.marker_ack;
        prior.stop_ack = prior.stop_ack.max(self.state.stop_ack);
        if self.state.style_seq >= prior.style_seq {
            prior.style = self.state.style;
            prior.style_seq = self.state.style_seq;
        }
        prior.warn = Some(match self.state.failed.take() {
            Some(error) => format!("未开始新的录制。{error}"),
            None => "没有录到新报文，已保留上一份录制。".to_owned(),
        });
        lease.0.telemetry.set_watches(&self.watches);
        self.lease = Some(lease);
        self.state = prior;
        self.discarded_autosave = self.previous_discarded_autosave;
        if let Some(t) = telemetry {
            self.samples = t.samples;
            self.pps_samples = t.pps_samples;
            self.timeline = t.timeline;
            self.last = t.last;
            self.last_frames = t.last_frames;
            self.last_err_frames = t.last_err_frames;
            self.last_warn_frames = t.last_warn_frames;
            self.dropped_baseline = t.dropped_baseline;
            self.mark_in_current_sec = t.mark_in_current_sec;
            self.last_telemetry = t.last_telemetry;
            self.watch_history = t.watch_history;
            self.reconcile_watch_history();
            self.peak_bps = t.peak_bps;
            self.peak_pps = t.peak_pps;
            self.stopped_elapsed = t.stopped_elapsed;
            self.last_free_bytes = t.last_free_bytes;
            self.local_ip = t.local_ip;
            self.started = t.started;
        }
    }
    pub fn busy(&self) -> bool {
        self.state.phase != Phase::Idle
    }
    pub fn set_style(&mut self, style: MenuBarStyle) {
        self.style = style;
        self.speed = style != MenuBarStyle::IconOnly;
    }
    pub fn set_style_from_menu(&mut self, style: MenuBarStyle) {
        self.set_style(style);
        self.state.style = Some(style);
        self.state.style_seq += 1;
    }
    pub(super) fn clear_retired_previous(&mut self) {
        self.retired_previous.clear();
    }
    pub(super) fn cleanup_for_termination(&mut self) {
        self.capture.stop();
        let _ = std::mem::take(&mut self.capture);
        self.wake = None;
        self.saving = None;
        self.lease = None;
        self.previous = None;
        self.previous_telemetry = None;
        self.retired_previous.clear();
        self.target = None;
        self.state.phase = Phase::Idle;
    }
    pub fn wire_totals(&self) -> [u64; 3] {
        if let Some((recording, _)) = self.lease.as_ref() {
            recording.wire.each_ref().map(|v| v.load(Ordering::Relaxed))
        } else {
            self.last
        }
    }
    #[allow(dead_code)]
    pub fn telemetry_snapshot(&self) -> TelemetrySnapshot {
        if let Some((recording, _)) = self.lease.as_ref() {
            recording.telemetry.snapshot()
        } else {
            self.last_telemetry.clone()
        }
    }

    fn reconcile_watch_history(&mut self) {
        let old = std::mem::take(&mut self.watch_history);
        let mut next = Vec::with_capacity(self.watches.len());
        for watch in &self.watches {
            if let Some(prev) = old.iter().find(|h| h.id == watch.id) {
                next.push(prev.clone());
            } else {
                next.push(WatchHistory {
                    id: watch.id.clone(),
                    ..Default::default()
                });
            }
        }
        self.watch_history = next;
    }

    fn reset_watch_counters(&mut self) {
        self.watch_history = self
            .watches
            .iter()
            .map(|w| WatchHistory {
                id: w.id.clone(),
                ..Default::default()
            })
            .collect();
    }

    fn freeze_watch_rates(&mut self) {
        for h in &mut self.watch_history {
            h.down_bps = 0;
            h.up_bps = 0;
            h.other_bps = 0;
            h.pps = 0;
        }
    }

    fn sync_watch_totals_frozen(&mut self, totals: &[(String, u64, u64, u64, u64, u64)]) {
        for h in &mut self.watch_history {
            if let Some((_, down, up, other, frames, errors)) =
                totals.iter().find(|(id, ..)| id == &h.id)
            {
                h.last_down = *down;
                h.last_up = *up;
                h.last_other = *other;
                h.last_frames = *frames;
                h.total_bytes = down.saturating_add(*up).saturating_add(*other);
                h.total_frames = *frames;
                h.errors = *errors;
            }
            h.down_bps = 0;
            h.up_bps = 0;
            h.other_bps = 0;
            h.pps = 0;
        }
    }

    fn sample_watches(&mut self, dt_secs: f64) {
        let dt_secs = dt_secs.max(0.001);
        let totals = self
            .lease
            .as_ref()
            .map(|(r, _)| r.telemetry.watch_totals())
            .unwrap_or_default();
        for h in &mut self.watch_history {
            if let Some((_, down, up, other, frames, errors)) =
                totals.iter().find(|(id, ..)| id == &h.id)
            {
                let down_bps =
                    (down.saturating_sub(h.last_down) as f64 / dt_secs).round() as u64;
                let up_bps = (up.saturating_sub(h.last_up) as f64 / dt_secs).round() as u64;
                let other_bps =
                    (other.saturating_sub(h.last_other) as f64 / dt_secs).round() as u64;
                let pps = (frames.saturating_sub(h.last_frames) as f64 / dt_secs).round() as u64;
                let total_bps = down_bps
                    .saturating_add(up_bps)
                    .saturating_add(other_bps);
                h.last_down = *down;
                h.last_up = *up;
                h.last_other = *other;
                h.last_frames = *frames;
                h.down_bps = down_bps;
                h.up_bps = up_bps;
                h.other_bps = other_bps;
                h.pps = pps;
                h.total_bytes = down.saturating_add(*up).saturating_add(*other);
                h.total_frames = *frames;
                h.errors = *errors;
                h.sparkline.push_back(total_bps);
                if h.sparkline.len() > WATCH_SPARK_SLOTS {
                    h.sparkline.pop_front();
                }
            } else {
                h.down_bps = 0;
                h.up_bps = 0;
                h.other_bps = 0;
                h.pps = 0;
                h.sparkline.push_back(0);
                if h.sparkline.len() > WATCH_SPARK_SLOTS {
                    h.sparkline.pop_front();
                }
            }
        }
    }

    pub fn watch_samples(&self) -> Vec<WatchLiveSample> {
        let frozen = self.state.phase == Phase::Idle;
        let live_totals = if !frozen {
            self.lease.as_ref().map(|(r, _)| r.telemetry.watch_totals())
        } else {
            None
        };
        self.watches
            .iter()
            .map(|rule| {
                let hist = self.watch_history.iter().find(|h| h.id == rule.id);
                let live = live_totals
                    .as_ref()
                    .and_then(|totals| totals.iter().find(|(id, ..)| id == &rule.id));
                let (total_bytes, total_frames, errors) = if let Some((_, down, up, other, frames, errs)) = live {
                    (down.saturating_add(*up).saturating_add(*other), *frames, *errs)
                } else if let Some(h) = hist {
                    (h.total_bytes, h.total_frames, h.errors)
                } else {
                    (0, 0, 0)
                };
                let (down_bps, up_bps, other_bps, pps) = if frozen {
                    (0, 0, 0, 0)
                } else if let Some(h) = hist {
                    (h.down_bps, h.up_bps, h.other_bps, h.pps)
                } else {
                    (0, 0, 0, 0)
                };
                let sparkline = hist
                    .map(|h| h.sparkline.iter().copied().collect())
                    .unwrap_or_default();
                WatchLiveSample {
                    id: rule.id.clone(),
                    name: rule.name.clone(),
                    color_idx: rule.color_idx,
                    rule_json: rule.rule_json.clone(),
                    down_bps,
                    up_bps,
                    other_bps,
                    pps,
                    total_bytes,
                    total_frames,
                    errors,
                    sparkline,
                }
            })
            .collect()
    }

    pub fn watch_rule_json_at(&self, idx: usize) -> Option<serde_json::Value> {
        self.watches.get(idx).map(|w| w.rule_json.clone())
    }

    pub fn unpin_watch_at(&mut self, idx: usize) {
        if idx >= self.watches.len() {
            return;
        }
        let removed = self.watches.remove(idx);
        self.watch_history.retain(|h| h.id != removed.id);
        save_watches(&self.watches);
        if let Some((recording, _)) = self.lease.as_ref() {
            recording.telemetry.set_watches(&self.watches);
        }
        if let Some(resume) = self.state.resume.as_mut() {
            for lane in &mut resume.lanes {
                let id_matches = serde_json::to_string(&lane.rule)
                    .ok()
                    .as_deref()
                    == Some(removed.id.as_str());
                if id_matches || lane.rule == removed.rule_json {
                    lane.pin_to_status_bar = false;
                }
            }
        }
        self.state
            .menu_pinned_rules
            .retain(|rule| rule.id != removed.id);
        self.state.unpinned_watch_ids.retain(|id| id != &removed.id);
        self.state.unpinned_watch_ids.push(removed.id);
        if self.state.unpinned_watch_ids.len() > MAX_UNPINNED_WATCH_IDS {
            let excess = self.state.unpinned_watch_ids.len() - MAX_UNPINNED_WATCH_IDS;
            self.state.unpinned_watch_ids.drain(0..excess);
        }
        self.state.unpin_watch_seq = self.state.unpin_watch_seq.saturating_add(1);
    }

    #[allow(dead_code)]
    pub fn effective_kernel_dropped(&self) -> u64 {
        self.state
            .kernel_dropped
            .unwrap_or(0)
            .saturating_sub(self.dropped_baseline)
    }

    #[allow(dead_code)]
    pub fn clear_alerts(&mut self) {
        if let Some((recording, _)) = self.lease.as_ref() {
            recording.telemetry.clear_alerts();
        }
        self.last_telemetry.errors = ErrorCounts::default();
        self.last_telemetry.severe_errors = ErrorCounts::default();
        self.last_telemetry.recent_alerts.clear();
        self.last_telemetry.total_error_frames = 0;
        self.last_telemetry.total_warn_frames = 0;
        for app in &mut self.last_telemetry.top_apps {
            app.errors = 0;
        }
        for peer in &mut self.last_telemetry.top_peers {
            peer.errors = 0;
        }
        for link in &mut self.last_telemetry.links {
            link.has_error = false;
        }
        self.last_err_frames = 0;
        self.last_warn_frames = 0;
        self.dropped_baseline = self.state.kernel_dropped.unwrap_or(0);
        for bin in &mut self.timeline {
            bin.errors = 0;
            bin.warnings = 0;
        }
        for h in &mut self.watch_history {
            h.errors = 0;
        }
        self.state.warn = None;
        self.state.failed = None;
        self.state.save_error = None;
    }

    #[allow(dead_code)]
    pub fn reset_peak(&mut self) {
        if self.state.phase == Phase::Idle {
            self.peak_bps = 0;
            self.peak_pps = 0;
            return;
        }
        self.peak_bps = self
            .timeline
            .iter()
            .map(|b| {
                b.down_bps
                    .saturating_add(b.up_bps)
                    .saturating_add(b.other_bps)
            })
            .max()
            .unwrap_or(0);
        self.peak_pps = self.timeline.iter().map(|b| b.pps).max().unwrap_or(0);
    }

    fn next_watch_color(&self) -> u8 {
        (0..MAX_STATUS_WATCHES as u8)
            .find(|&c| !self.watches.iter().any(|w| w.color_idx == c))
            .unwrap_or((self.watches.len() % MAX_STATUS_WATCHES) as u8)
    }

    fn pin_watch_rule(&mut self, rule: WatchRule) -> bool {
        if self.watches.iter().any(|w| w.id == rule.id) {
            return false;
        }
        if self.watches.len() >= MAX_STATUS_WATCHES {
            self.state.warn = Some(format!(
                "状态栏关注规则已达上限（最多 {MAX_STATUS_WATCHES} 条），请先取消固定一条。"
            ));
            return false;
        }
        self.watches.push(rule.clone());
        self.reconcile_watch_history();
        save_watches(&self.watches);
        if let Some((recording, _)) = self.lease.as_ref() {
            recording.telemetry.set_watches(&self.watches);
        }
        if let Some(resume) = self.state.resume.as_mut() {
            for lane in &mut resume.lanes {
                let id_matches = serde_json::to_string(&lane.rule)
                    .ok()
                    .as_deref()
                    == Some(rule.id.as_str());
                if id_matches || lane.rule == rule.rule_json {
                    lane.pin_to_status_bar = true;
                }
            }
        }
        self.state.unpinned_watch_ids.retain(|id| id != &rule.id);
        self.state
            .menu_pinned_rules
            .retain(|existing| existing.id != rule.id);
        self.state.menu_pinned_rules.push(rule);
        if self.state.menu_pinned_rules.len() > MAX_STATUS_WATCHES {
            let excess = self.state.menu_pinned_rules.len() - MAX_STATUS_WATCHES;
            self.state.menu_pinned_rules.drain(0..excess);
        }
        self.state.pin_watch_seq = self.state.pin_watch_seq.saturating_add(1);
        true
    }

    #[allow(dead_code)]
    pub fn pin_topo_app(&mut self, app_name: &str) -> bool {
        use crate::source::packet_filter::{
            FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet,
        };

        let name = app_name.trim();
        if name.is_empty() {
            return false;
        }
        let Ok(filter) = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::ProcessName(name.to_owned()),
            }],
        ) else {
            return false;
        };
        let color = self.next_watch_color();
        let Some(rule) = compile_watch_rule(name.to_owned(), color, &filter) else {
            return false;
        };
        self.pin_watch_rule(rule)
    }

    #[allow(dead_code)]
    pub fn pin_topo_peer(&mut self, peer_label: &str, display_label: &str) -> bool {
        use crate::source::{
            packet_filter::{
                FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet,
            },
            Address, AddressDirection, AddressMatcher,
        };

        let Some((ip, port)) = parse_peer_endpoint(peer_label) else {
            return false;
        };
        let mut conditions = vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Address {
                direction: AddressDirection::Either,
                matcher: AddressMatcher::Exact(Address::Ip(ip)),
            },
        }];
        if let Some(port) = port {
            conditions.push(FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Port {
                    direction: AddressDirection::Either,
                    range: port..=port,
                },
            });
        }
        let Ok(filter) = PacketFilterSet::new(FilterMode::All, conditions) else {
            return false;
        };
        let trimmed_display = display_label.trim();
        let name = if trimmed_display.is_empty() {
            peer_label.trim().to_owned()
        } else {
            trimmed_display.to_owned()
        };
        let color = self.next_watch_color();
        let Some(rule) = compile_watch_rule(name, color, &filter) else {
            return false;
        };
        self.pin_watch_rule(rule)
    }

    #[allow(dead_code)]
    pub fn format_copy_summary(&self) -> String {
        use super::menu::{format_bytes, speed};
        use std::fmt::Write as _;

        let iface = if !self.state.interface.trim().is_empty() {
            self.state.interface.trim()
        } else if !self.capture.interface.trim().is_empty() {
            self.capture.interface.trim()
        } else {
            "未选择"
        };
        let phase_label = match self.state.phase {
            Phase::Live => "监控中",
            Phase::Request => "启动中",
            Phase::Stopping => "停止中",
            Phase::Saving => "保存中",
            Phase::Idle => {
                if self.state.publication.is_some() {
                    "已停止"
                } else {
                    "空闲"
                }
            }
        };
        let (down_bps, up_bps, other_bps, pps) = if self.state.phase == Phase::Idle {
            (0, 0, 0, 0)
        } else if let Some(bin) = self.timeline.back() {
            (bin.down_bps, bin.up_bps, bin.other_bps, bin.pps)
        } else {
            let s = self.samples.back().copied().unwrap_or([0; 3]);
            let p = self.pps_samples.back().copied().unwrap_or(0);
            (s[0], s[1], s[2], p)
        };
        let total_bps = down_bps
            .saturating_add(up_bps)
            .saturating_add(other_bps);

        let telemetry = self.telemetry_snapshot();
        let frames = self.state.publication.as_ref().map_or(0, |p| p.frames);
        let wire = self.wire_totals();
        let wire_bytes = wire[0].saturating_add(wire[1]).saturating_add(wire[2]);
        let total_bytes = if wire_bytes > 0 {
            wire_bytes
        } else {
            self.state.publication.as_ref().map_or(0, |p| p.bytes)
        };
        let drops = self.effective_kernel_dropped();

        let mut out = String::with_capacity(256);
        match self.local_ip.as_deref().filter(|ip| !ip.trim().is_empty()) {
            Some(ip) => {
                let _ = writeln!(out, "接口: {iface} ({ip}) · {phase_label}");
            }
            None => {
                let _ = writeln!(out, "接口: {iface} · {phase_label}");
            }
        }
        let _ = writeln!(
            out,
            "速率: ↑ {} · ↓ {} · 总 {} · 峰值 {} · {} pkt/s (峰值 {} pkt/s)",
            speed(up_bps),
            speed(down_bps),
            speed(total_bps),
            speed(self.peak_bps),
            pps,
            self.peak_pps,
        );
        let _ = writeln!(
            out,
            "活跃: {} 应用 · {} 对端 · {} 流",
            telemetry.active_apps, telemetry.active_peers, telemetry.active_flows,
        );
        let _ = writeln!(
            out,
            "累计: {} 帧 · {} · 丢包 {} · 异常 {} / 提醒 {}",
            frames,
            format_bytes(total_bytes),
            drops,
            telemetry.total_error_frames,
            telemetry.total_warn_frames,
        );

        let watches = self.watch_samples();
        if !watches.is_empty() {
            let _ = writeln!(out, "关注规则 ({}):", watches.len());
            let is_live = self.state.phase != Phase::Idle;
            for w in &watches {
                let name = if w.name.trim().is_empty() {
                    "未命名规则"
                } else {
                    w.name.trim()
                };
                let w_bps = w
                    .down_bps
                    .saturating_add(w.up_bps)
                    .saturating_add(w.other_bps);
                if is_live {
                    let _ = write!(
                        out,
                        "- {name}: {} (↑ {} ↓ {}) · {} 帧 · {}",
                        speed(w_bps),
                        speed(w.up_bps),
                        speed(w.down_bps),
                        w.total_frames,
                        format_bytes(w.total_bytes),
                    );
                } else {
                    let _ = write!(
                        out,
                        "- {name}: {} 帧 · {}",
                        w.total_frames,
                        format_bytes(w.total_bytes),
                    );
                }
                if w.errors > 0 {
                    let _ = write!(out, " · {} 异常", w.errors);
                }
                out.push('\n');
            }
        }
        out.trim_end().to_owned()
    }
    #[cfg(test)]
    pub fn reserve_gib(&self) -> u8 {
        self.reserve_gib
    }
    pub fn elapsed_secs(&self) -> u64 {
        match self.state.phase {
            Phase::Live | Phase::Request => self.started.elapsed().as_secs(),
            Phase::Stopping | Phase::Saving | Phase::Idle => {
                if let Some(elapsed) = self.stopped_elapsed {
                    elapsed.as_secs()
                } else if self.state.publication.is_some() {
                    self.started.elapsed().as_secs()
                } else {
                    0
                }
            }
        }
    }
    pub fn stop(&mut self, save: bool) {
        self.stop_op(save, 0);
    }
    fn stop_op(&mut self, save: bool, op: u64) {
        // Always advance stop_ack (even when already idle) so `send_changed`
        // emits an explicit ack and the viewer never wedges in `Stopping`.
        self.state.stop_ack = self.state.stop_ack.max(op);
        if save {
            self.save_after_stop = true;
            self.discarded_autosave = false;
        } else if !self.save_after_stop {
            self.discarded_autosave = true;
        }
        if self.capture.phase().active() {
            if self.state.phase == Phase::Live && self.stopped_elapsed.is_none() {
                self.stopped_elapsed = Some(self.started.elapsed());
            }
            self.state.phase = Phase::Stopping;
            self.capture.stop()
        } else if self.save_after_stop && self.saving.is_none() {
            self.begin_save()
        }
    }
    fn begin_save(&mut self) {
        let protect = self.save_after_stop;
        self.save_after_stop = false;
        if self.state.saved.is_some() {
            return;
        }
        let Some((recording, window)) = self
            .lease
            .clone()
            .filter(|_| self.state.publication.is_some())
        else {
            return;
        };
        let markers = self.state.markers.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        let complete = window.prefix.is_finished() && self.state.failed.is_none();
        let kernel_dropped = self.state.kernel_dropped.filter(|_| complete);
        let target = self.target.clone();
        match std::thread::Builder::new()
            .name("recording-save".into())
            .spawn(move || {
                let result = match target {
                    Some(target) if complete => {
                        target.publish(&recording, &window, &markers, protect, kernel_dropped)
                    }
                    target => {
                        let root = match target {
                            Some(target) => Ok(target.recovery_root()),
                            None => default_folder(),
                        };
                        root.map_err(|e| e.to_string())
                            .and_then(|root| {
                                save(
                                    &root,
                                    &recording,
                                    &window,
                                    &markers,
                                    complete,
                                    kernel_dropped,
                                )
                            })
                            .map(|p| (p, None))
                    }
                };
                let _ = tx.send(result);
            }) {
            Ok(_) => {
                self.saving = Some(rx);
                self.state.phase = Phase::Saving;
                self.state.save_error = None;
            }
            Err(e) => {
                self.state.save_error = Some(e.to_string());
                self.quit_when_closed = false;
            }
        }
    }
    pub fn mark(&mut self) {
        if self.state.phase != Phase::Live {
            return;
        }
        if self.state.publication.is_none() {
            self.state.warn = Some("收到首帧后即可标记。".into());
            return;
        }
        self.mark_at(now_ns());
    }
    pub(super) fn mark_at(&mut self, ns: u64) {
        if self
            .state
            .markers
            .iter()
            .any(|&existing| existing.abs_diff(ns) < 1_000_000)
        {
            return;
        }
        if self.state.markers.len() >= MAX_MARKS {
            self.state.warn = Some("本次标记已满，请保存这次录制。".into());
            return;
        }
        let pos = self.state.markers.partition_point(|&t| t < ns);
        self.state.markers.insert(pos, ns);
        self.mark_in_current_sec = true;
        if let Some(last) = self.timeline.back_mut() {
            last.marked = true;
        }
    }
    pub(super) fn remove_mark(&mut self, ns: u64) {
        self.state.markers.retain(|&existing| existing != ns);
    }
    pub(super) fn clear_marks(&mut self) {
        self.state.markers.clear();
    }
    pub fn command(&mut self, c: Command) {
        match c {
            Command::Start {
                interface,
                filter,
                request,
                folder,
            } => self.start(interface, filter, request, folder),
            Command::Stop { save, op } => self.stop_op(save, op),
            Command::Preferences {
                speed,
                style,
                show_menu_bar,
                reserve_gib,
                ack_style_seq,
            } => {
                if ack_style_seq >= self.state.style_seq {
                    let effective = style.unwrap_or(if speed {
                        MenuBarStyle::TotalRate
                    } else {
                        MenuBarStyle::IconOnly
                    });
                    self.style = effective;
                    self.speed = effective != MenuBarStyle::IconOnly;
                    self.state.style = Some(effective);
                }
                self.show_menu_bar = show_menu_bar;
                if !self.busy() && matches!(reserve_gib, 1 | 2 | 5 | 10) {
                    self.reserve_gib = reserve_gib;
                }
            }
            Command::Suspend { state, ticket } => {
                self.state.resume = state;
                self.state.suspended = ticket;
            }
            Command::Mark => self.mark(),
            Command::MarkAt { session, ns, op } => {
                self.marker_ack = self.marker_ack.max(op);
                self.state.marker_ack = self.marker_ack;
                if self.state.session == session
                    && self.state.publication.is_some()
                    && self.state.phase != Phase::Saving
                {
                    self.mark_at(ns);
                }
            }
            Command::RemoveMark { session, ns, op } => {
                self.marker_ack = self.marker_ack.max(op);
                self.state.marker_ack = self.marker_ack;
                if self.state.session == session
                    && self.state.publication.is_some()
                    && self.state.phase != Phase::Saving
                {
                    self.remove_mark(ns);
                }
            }
            Command::ClearMarks { session, op } => {
                self.marker_ack = self.marker_ack.max(op);
                self.state.marker_ack = self.marker_ack;
                if self.state.session == session
                    && self.state.publication.is_some()
                    && self.state.phase != Phase::Saving
                {
                    self.clear_marks();
                }
            }
            Command::Front => self.state.front += 1,
            Command::Quit => {
                self.quit_when_closed = true;
                // Auto-save active capture or an un-discarded stopped recording
                // on Quit, but never force-save after an explicit Stop { save: false }.
                let stopping_discard =
                    self.state.phase == Phase::Stopping && self.discarded_autosave;
                let live_or_saving = self.busy() && !stopping_discard;
                let unsaved_pending = self.state.saved.is_none()
                    && self.state.publication.is_some()
                    && !self.discarded_autosave;
                if live_or_saving || unsaved_pending {
                    self.stop(true)
                }
                self.state.quit += 1;
            }
            Command::Forget { session, ticket } => {
                let forgotten = self.state.forgotten.max(ticket);
                if !self.busy() && session == self.state.session {
                    self.lease = None;
                    self.previous = None;
                    self.previous_telemetry = None;
                    self.retired_previous.clear();
                    self.previous_discarded_autosave = false;
                    self.discarded_autosave = false;
                    self.target = None;
                    let open_page_seq = self.state.open_page_seq;
                    let open_file_seq = self.state.open_file_seq;
                    let focus_watch_seq = self.state.focus_watch_seq;
                    let unpin_watch_seq = self.state.unpin_watch_seq;
                    let unpinned_watch_ids = self.state.unpinned_watch_ids.clone();
                    let pin_watch_seq = self.state.pin_watch_seq;
                    let menu_pinned_rules = self.state.menu_pinned_rules.clone();
                    let suspended = self.state.suspended;
                    let front = self.state.front;
                    let minute = self.state.minute;
                    let quit = self.state.quit;
                    let stop_ack = self.state.stop_ack;
                    let style = self.state.style;
                    let style_seq = self.state.style_seq;
                    self.state = Snapshot {
                        forgotten,
                        marker_ack: self.marker_ack,
                        stop_ack,
                        suspended,
                        front,
                        minute,
                        quit,
                        open_page_seq,
                        open_file_seq,
                        focus_watch_seq,
                        unpinned_watch_ids,
                        unpin_watch_seq,
                        menu_pinned_rules,
                        pin_watch_seq,
                        style,
                        style_seq,
                        ..Default::default()
                    };
                    self.samples.clear();
                    self.pps_samples.clear();
                    self.timeline.clear();
                    self.last = [0; 3];
                    self.last_frames = 0;
                    self.last_err_frames = 0;
                    self.last_warn_frames = 0;
                    self.dropped_baseline = 0;
                    self.mark_in_current_sec = false;
                    self.last_telemetry = TelemetrySnapshot::default();
                    self.reset_watch_counters();
                    self.peak_bps = 0;
                    self.peak_pps = 0;
                    self.stopped_elapsed = None;
                    self.last_free_bytes = None;
                    self.local_ip = None;
                } else {
                    self.state.forgotten = forgotten;
                    if self.busy() {
                        self.state.warn = Some("录制仍在进行，无法清理当前会话。".into());
                    }
                }
            }
            Command::CopySaved {
                session,
                frames,
                bytes,
                path,
            } => {
                // A partial or superseded Save As cannot acknowledge the current recording.
                if !self.busy()
                    && self.state.session == session
                    && path.is_absolute()
                    && self
                        .state
                        .publication
                        .as_ref()
                        .is_some_and(|p| p.bytes == bytes && p.frames == frames)
                    && fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && m.len() == bytes)
                {
                    self.state.saved = Some(path);
                    self.state.save_error = None;
                    self.discarded_autosave = false;
                }
            }
            Command::ReleasePrevious { session } => {
                self.retired_previous.retain(|(id, _)| id == &session);
            }
            Command::SyncWatches {
                watches,
                ack_unpin_seq,
                ack_pin_seq,
            } => {
                if ack_unpin_seq < self.state.unpin_watch_seq
                    || ack_pin_seq < self.state.pin_watch_seq
                {
                    return;
                }
                self.watches = normalize_watches(watches);
                self.state.unpinned_watch_ids.clear();
                self.state.menu_pinned_rules.clear();
                save_watches(&self.watches);
                self.reconcile_watch_history();
                if let Some((recording, _)) = self.lease.as_ref() {
                    recording.telemetry.set_watches(&self.watches);
                }
            }
        }
    }
    pub(super) fn publish(
        &mut self,
        recording: Arc<ActiveRecording>,
        window: ActiveWindow,
    ) -> Result<(), String> {
        let location = match &self.state.publication {
            Some(p) => p.location.clone(),
            None => recording.location()?,
        };
        let p = &window.prefix;
        let unsent = self
            .state
            .publication
            .as_ref()
            .map_or(&[][..], |p| p.tail_rows.as_slice());
        let tail_rows = merge_tail_rows(unsent, &window.tail_rows, IPC_TAIL_BATCH_LIMIT);
        self.state.publication = Some(Publication {
            location,
            frames: p.frames(),
            bytes: p.bytes(),
            sealed: p.is_finished(),
            sections: p.sections().to_vec(),
            recent: p.recent_batches().to_vec(),
            tail_rows,
        });
        if self
            .state
            .publication
            .as_ref()
            .is_some_and(|p| p.frames > 0)
            && self.state.warn.as_deref() == Some("收到首帧后即可标记。")
        {
            self.state.warn = None;
        }
        let lease_changed = self
            .lease
            .as_ref()
            .is_none_or(|(existing, _)| !Arc::ptr_eq(existing, &recording));
        if lease_changed {
            recording.telemetry.set_watches(&self.watches);
        }
        self.lease = Some((recording, window));
        if let Some((prior_snap, prior_lease)) = self.previous.take() {
            self.retired_previous.push((prior_snap.session, prior_lease));
        }
        self.previous_telemetry = None;
        self.previous_discarded_autosave = false;
        Ok(())
    }
    pub fn tick(&mut self) {
        let prev_phase = self.state.phase;
        if let Some(receiver) = self.saving.as_ref() {
            let result = match receiver.try_recv() {
                Ok(r) => r,
                Err(mpsc::TryRecvError::Disconnected) => Err("保存任务意外结束，请重试。".into()),
                Err(mpsc::TryRecvError::Empty) => return,
            };
            self.saving = None;
            self.state.phase = Phase::Idle;
            if self.stopped_elapsed.is_none() && self.state.publication.is_some() {
                self.stopped_elapsed = Some(self.started.elapsed());
            }
            match result {
                Ok((path, warn)) => {
                    self.state.saved = Some(path);
                    self.state.save_error = None;
                    self.discarded_autosave = false;
                    if warn.is_some() {
                        self.state.warn = warn;
                    }
                }
                Err(e) => {
                    self.state.save_error = Some(e);
                    self.quit_when_closed = false;
                }
            }
        }
        if !self.capture.phase().active() {
            return;
        }
        for event in self.capture.poll() {
            match event {
                CaptureEvent::CommittedPaged { recording, window } => {
                    if let Err(e) = self.publish(recording, window) {
                        self.state.warn = Some(e);
                        self.stop(false);
                    }
                }
                CaptureEvent::FinishedPaged {
                    reason,
                    kernel_dropped,
                    ..
                } => {
                    self.state.kernel_dropped = kernel_dropped;
                    if let StopReason::Failed(reason) = reason {
                        self.state.failed = Some(reason);
                    }
                    if let Some((recording, _)) = self.lease.as_ref() {
                        self.last = recording.wire.each_ref().map(|v| v.load(Ordering::Relaxed));
                        self.last_telemetry = recording.telemetry.snapshot();
                        self.sync_watch_totals_frozen(&recording.telemetry.watch_totals());
                    } else {
                        self.freeze_watch_rates();
                    }
                    self.state.phase = Phase::Idle;
                    let restored = self.previous.is_some() && self.state.publication.is_none();
                    self.restore_if_empty();
                    if !restored && self.stopped_elapsed.is_none() {
                        self.stopped_elapsed = Some(self.started.elapsed());
                    }
                    if restored && !self.quit_when_closed {
                        self.save_after_stop = false;
                    }
                    if self.save_after_stop || self.target.is_some() {
                        self.begin_save();
                    }
                }
                CaptureEvent::Status(_) => {}
                _ => {
                    self.state.failed = Some("录制进程没有返回可分页的数据。".into());
                    self.stop(false);
                }
            }
        }
        if self.saving.is_none() {
            self.state.phase = self.capture.phase().into();
        }
        if prev_phase != Phase::Idle
            && self.state.phase == Phase::Idle
            && self.stopped_elapsed.is_none()
        {
            self.stopped_elapsed = Some(self.started.elapsed());
        }
        if self.state.phase == Phase::Live && self.disk_check.elapsed() >= Duration::from_secs(2) {
            self.disk_check = Instant::now();
            let temp = free_bytes(&std::env::temp_dir());
            let storage = self
                .target
                .as_ref()
                .and_then(|t| free_bytes(&t.reservation.directory));
            let min_free = temp.into_iter().chain(storage).min();
            self.last_free_bytes = min_free;
            if let Some(n) = min_free {
                if n < reserve_bytes(self.reserve_gib) + 256 * 1024 * 1024 {
                    self.state.warn = Some(format!(
                        "快到预留的 {} GiB，录制即将自动停止。",
                        self.reserve_gib
                    ));
                    if n < reserve_bytes(self.reserve_gib) {
                        self.state.warn = Some("剩余空间不足，已停止并保留已写入的报文。".into());
                        self.stop(true);
                    }
                }
            }
        }
        let dt = self.sampled.elapsed();
        if dt >= Duration::from_secs(1) {
            let dt_secs = dt.as_secs_f64();
            let totals = self.lease.as_ref().map_or([0; 3], |(r, _)| {
                r.wire.each_ref().map(|v| v.load(Ordering::Relaxed))
            });
            let sample = std::array::from_fn(|i| {
                (totals[i].saturating_sub(self.last[i]) as f64 / dt_secs).round() as u64
            });
            let bps = sample[0].saturating_add(sample[1]).saturating_add(sample[2]);
            self.peak_bps = self.peak_bps.max(bps);
            self.samples.push_back(sample);
            self.last = totals;

            let frames = self.state.publication.as_ref().map_or(0, |p| p.frames);
            let pps = (frames.saturating_sub(self.last_frames) as f64 / dt_secs).round() as u64;
            self.peak_pps = self.peak_pps.max(pps);
            self.pps_samples.push_back(pps);
            self.last_frames = frames;

            let (err_total, warn_total) = self
                .lease
                .as_ref()
                .map_or((0, 0), |(r, _)| r.telemetry.error_warn_totals());
            let err_delta = err_total.saturating_sub(self.last_err_frames);
            let warn_delta = warn_total.saturating_sub(self.last_warn_frames);
            self.last_err_frames = err_total;
            self.last_warn_frames = warn_total;
            self.timeline.push_back(TimelineBin {
                down_bps: sample[0],
                up_bps: sample[1],
                other_bps: sample[2],
                pps,
                errors: u32::try_from(err_delta).unwrap_or(u32::MAX),
                warnings: u32::try_from(warn_delta).unwrap_or(u32::MAX),
                marked: std::mem::take(&mut self.mark_in_current_sec),
            });

            self.sampled = Instant::now();
            if self.samples.len() > 60 {
                self.samples.pop_front();
            }
            if self.pps_samples.len() > 60 {
                self.pps_samples.pop_front();
            }
            if self.timeline.len() > 60 {
                self.timeline.pop_front();
            }
            if self.state.phase == Phase::Idle {
                self.freeze_watch_rates();
            } else {
                self.sample_watches(dt_secs);
            }
        }
    }
}
fn parse_peer_endpoint(raw: &str) -> Option<(std::net::IpAddr, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return Some((sock.ip(), Some(sock.port())));
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(ip) = inner.parse::<std::net::IpAddr>() {
            return Some((ip, None));
        }
    }
    trimmed.parse::<std::net::IpAddr>().ok().map(|ip| (ip, None))
}

fn reserve_bytes(gib: u8) -> u64 {
    u64::from(gib.max(1)) << 30
}

#[cfg(unix)]
pub(super) fn lookup_interface_ip(iface: &str) -> Option<String> {
    let iface = iface.trim();
    if iface.is_empty() {
        return None;
    }
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return None;
    }
    struct IfAddrsGuard(*mut libc::ifaddrs);
    impl Drop for IfAddrsGuard {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _guard = IfAddrsGuard(head);

    let mut best_v4: Option<std::net::Ipv4Addr> = None;
    let mut link_local_v4: Option<std::net::Ipv4Addr> = None;
    let mut loopback_v4: Option<std::net::Ipv4Addr> = None;
    let mut best_v6: Option<std::net::Ipv6Addr> = None;
    let mut loopback_v6: Option<std::net::Ipv6Addr> = None;

    let mut cur = head;
    while !cur.is_null() {
        let entry = unsafe { &*cur };
        cur = entry.ifa_next;
        if entry.ifa_name.is_null() || entry.ifa_addr.is_null() {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) };
        if name.to_bytes() != iface.as_bytes() {
            continue;
        }
        let family = i32::from(unsafe { (*entry.ifa_addr).sa_family });
        if family == libc::AF_INET {
            let sin = unsafe { std::ptr::read_unaligned(entry.ifa_addr as *const libc::sockaddr_in) };
            let v4 = std::net::Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            if v4.is_unspecified() {
                continue;
            }
            if v4.is_loopback() {
                loopback_v4.get_or_insert(v4);
            } else if v4.is_link_local() {
                link_local_v4.get_or_insert(v4);
            } else {
                best_v4.get_or_insert(v4);
            }
        } else if family == libc::AF_INET6 {
            let sin6 =
                unsafe { std::ptr::read_unaligned(entry.ifa_addr as *const libc::sockaddr_in6) };
            let v6 = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            if v6.is_unspecified() {
                continue;
            }
            let is_link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            if v6.is_loopback() {
                loopback_v6.get_or_insert(v6);
            } else if !is_link_local {
                best_v6.get_or_insert(v6);
            }
        }
    }

    best_v4
        .map(|ip| ip.to_string())
        .or_else(|| best_v6.map(|ip| ip.to_string()))
        .or_else(|| link_local_v4.map(|ip| ip.to_string()))
        .or_else(|| loopback_v4.map(|ip| ip.to_string()))
        .or_else(|| loopback_v6.map(|ip| ip.to_string()))
}

#[cfg(not(unix))]
pub(super) fn lookup_interface_ip(_iface: &str) -> Option<String> {
    None
}
fn free_bytes(path: &Path) -> Option<u64> {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return None;
    }
    let stat = unsafe { stat.assume_init() };
    Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}
pub fn default_folder() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| io::Error::other("无法定位录制目录"))?;
    Ok(home.join("Library/Application Support/Protocol Analyzer/Recordings"))
}
fn private_directory(root: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(root)?;
    let meta = fs::symlink_metadata(root)?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other("录制目录需要归当前用户独占。"));
    }
    Ok(())
}
fn save(
    root: &Path,
    recording: &ActiveRecording,
    window: &ActiveWindow,
    markers: &[u64],
    complete: bool,
    kernel_dropped: Option<u64>,
) -> Result<PathBuf, String> {
    private_directory(root).map_err(|e| e.to_string())?;
    let dir = root.join(format!("Capture-{}", now_ns()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| e.to_string())?;
    let dst = dir.join(if complete {
        "capture.pcapng"
    } else {
        "partial.pcapng"
    });
    let result = (|| -> Result<(), String> {
        // A sealed recording cannot change. Hard-link only that exact byte
        // range, otherwise stream the durable prefix through the checked saver.
        let original = recording.location()?.original;
        let linked = complete
            && window.prefix.is_finished()
            && fs::symlink_metadata(&original).is_ok_and(|m| {
                m.is_file() && m.len() == window.prefix.bytes() && m.mode() & 0o077 == 0
            })
            && File::open(&original)
                .is_ok_and(|file| window.prefix.identifies(&file).unwrap_or(false))
            && fs::hard_link(&original, &dst).is_ok();
        if !linked {
            recording.save_prefix(&window.prefix, &dst)?;
        }
        let f = File::open(&dst).map_err(|e| e.to_string())?;
        if linked && !window.prefix.identifies(&f).map_err(|e| e.to_string())? {
            return Err("录制文件已被替换，未将它确认为保存结果。".into());
        }
        f.sync_all().map_err(|e| e.to_string())?;
        let meta = f.metadata().map_err(|e| e.to_string())?;
        recording_marks::write(
            &dir.join("markers.json"),
            &meta,
            Some(window.prefix.frames()),
            Some(complete),
            markers,
            kernel_dropped,
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })();
    if let Err(e) = result {
        // Do not discard a valid raw copy just because the metadata failed.
        if !dst.exists() {
            let _ = fs::remove_dir(&dir);
        }
        return Err(format!("录制未完整保存到 {}。{e}", dir.display()));
    }
    Ok(dst)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::pktap::test_recording;
    use protocol_analyzer_core::{FileCaptureStream, SourceMetadata};
    use protocol_analyzer_paged_history::workbench::LocalHistory;
    use std::io::Write;

    #[test]
    fn independently_owned_readers_rejoin_without_deleting_capture_or_index() {
        let bytes = include_bytes!("../../../../fixtures/coursework_attribution.pcapng");
        let (file, mut w) = test_recording();
        w.write_all(bytes).unwrap();
        let meta = SourceMetadata {
            backend: "Apple PKTAP / tcpdump".into(),
            interface: Some("lo0".into()),
            clock: None,
        };
        let mut recorder = Recorder::default();
        recorder.state.session = "rejoin".into();
        recorder.state.interface = "lo0".into();
        recorder.state.phase = Phase::Live;
        let (owner, mut index) =
            ActiveRecording::prepare(file, w, recorder.state.id(), meta).unwrap();
        let mut src = FileCaptureStream::new(std::io::Cursor::new(bytes.as_slice())).unwrap();
        let mut frame = 0;
        let location = owner.location().unwrap();
        let mut wrong = location.clone();
        wrong.file_id.1 += 1;
        assert!(ActiveRecording::rejoin(&wrong, recorder.state.id()).is_err());
        let mut refs = Vec::new();
        while let Some(packet) = src.next_frame().unwrap() {
            frame += 1;
            let p = index.commit(vec![packet]).unwrap();
            recorder
                .publish(owner.clone(), ActiveWindow::new(p).unwrap())
                .unwrap();
            let stamp = frame * 1_000_000;
            recorder.mark_at(stamp);
            recorder.mark_at(stamp);
            let snapshot = &recorder.state;
            let pubn = snapshot.publication.as_ref().unwrap();
            let (lease, mut cursor) = ActiveRecording::rejoin(&location, snapshot.id()).unwrap();
            let prefix = cursor
                .publish(pubn.frames, pubn.bytes, pubn.sections.clone(), pubn.sealed)
                .unwrap();
            let view = LocalHistory::open_active(prefix.clone()).unwrap();
            assert!(view.detail(frame).is_ok());
            assert!(view.detail(frame + 1).is_err());
            if frame == 1 || frame == 4 {
                refs.push(view);
            }
            drop(lease);
            drop(cursor);
            assert!(location.scratch.is_dir() && location.original.is_file());
        }
        assert_eq!(frame, 7);
        assert_eq!(recorder.state.markers.len(), 7);
        let p = index.finish(&src.metadata().unwrap()).unwrap();
        assert!(p.is_finished());
        assert!(refs[0].detail(2).is_err());
        assert!(refs[1].detail(5).is_err());
        let window = ActiveWindow::new(p).unwrap();
        let tmp = crate::source::background_save_tests::TestDirectory::new();
        let dst = save(
            &tmp.0.join("verified"),
            &owner,
            &window,
            &recorder.state.markers,
            true,
            Some(0),
        )
        .unwrap();
        assert_eq!(fs::read(&dst).unwrap(), bytes);
        let sidecar: serde_json::Value =
            serde_json::from_slice(&fs::read(dst.with_file_name("markers.json")).unwrap()).unwrap();
        assert_eq!(sidecar["markers_ns"].as_array().unwrap().len(), 7);
        assert_eq!(
            recording_marks::open(&dst).markers_ns,
            recorder.state.markers
        );
        assert_eq!(recording_marks::open(&dst).kernel_dropped, Some(0));
        recorder.publish(owner.clone(), window.clone()).unwrap();
        recorder.state.phase = Phase::Idle;
        let published = recorder.state.clone();
        recorder.previous = Some((published.clone(), recorder.lease.take().unwrap()));
        recorder.state = Snapshot {
            session: "canceled".into(),
            request: 9876,
            failed: Some("取消授权".into()),
            ..Default::default()
        };
        recorder.restore_if_empty();
        assert_eq!(recorder.state.request, 9876);
        assert_eq!(recorder.state.publication, published.publication);
        assert_eq!(recorder.state.session, published.session);
        assert_eq!(recorder.state.markers, published.markers);
        assert!(recorder.state.failed.is_none());
        assert!(recorder.state.warn.as_ref().unwrap().contains("取消授权"));
        let copied = |frames| Command::CopySaved {
            session: published.session.clone(),
            bytes: bytes.len() as u64,
            frames,
            path: dst.clone(),
        };
        recorder.command(copied(4));
        assert!(recorder.state.saved.is_none());
        recorder.command(copied(7));
        assert_eq!(recorder.state.saved.as_ref(), Some(&dst));
        recorder.command(Command::Forget {
            session: "stale".into(),
            ticket: 6,
        });
        assert!(recorder.lease.is_some());
        recorder.command(Command::Forget {
            session: published.session,
            ticket: 7,
        });
        assert!(recorder.lease.is_none());
        assert_eq!(recorder.state.forgotten, 7);
        assert!(recorder.state.markers.is_empty());
        drop(refs);
        drop(window);
        drop(recorder);
        drop(owner);
        assert!(!location.scratch.exists());
        assert!(!location.original.exists());
        assert_eq!(fs::read(&dst).unwrap(), bytes);
    }
    #[test]
    fn saved_recording_root_must_be_private_and_not_a_link() {
        let tmp = crate::source::background_save_tests::TestDirectory::new();
        let root = tmp.0.join("private");
        private_directory(&root).unwrap();
        let alias = tmp.0.join("alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        assert!(private_directory(&alias).is_err());
        assert_eq!(fs::symlink_metadata(&root).unwrap().mode() & 0o077, 0);
    }

    #[test]
    fn stop_without_save_followed_by_quit_does_not_autosave() {
        let bytes = include_bytes!("../../../../fixtures/coursework_attribution.pcapng");
        let (file, mut w) = test_recording();
        w.write_all(bytes).unwrap();
        let meta = SourceMetadata {
            backend: "Apple PKTAP / tcpdump".into(),
            interface: Some("lo0".into()),
            clock: None,
        };
        let mut recorder = Recorder::default();
        recorder.state.session = "discard-quit".into();
        recorder.state.interface = "lo0".into();
        recorder.state.phase = Phase::Live;
        let (owner, mut index) =
            ActiveRecording::prepare(file, w, recorder.state.id(), meta).unwrap();
        let mut src = FileCaptureStream::new(std::io::Cursor::new(bytes.as_slice())).unwrap();
        let mut frames = Vec::new();
        while let Some(packet) = src.next_frame().unwrap() {
            frames.push(packet);
        }
        let _ = index.commit(frames).unwrap();
        let prefix = index.finish(&src.metadata().unwrap()).unwrap();
        let window = ActiveWindow::new(prefix).unwrap();
        recorder.publish(owner, window).unwrap();

        // Explicit Stop { save: false } marks the recording as opted out of Quit autosave.
        recorder.state.phase = Phase::Stopping;
        recorder.command(Command::Stop { save: false, op: 1 });
        assert_eq!(recorder.state.stop_ack, 1);
        assert!(recorder.discarded_autosave);
        assert!(!recorder.save_after_stop);

        // Even if Quit arrives while still stopping, it must not arm save_after_stop.
        recorder.command(Command::Quit);
        assert!(recorder.quit_when_closed);
        assert!(!recorder.save_after_stop);
        assert!(recorder.saving.is_none());

        // Once stopped to Idle with unsaved publication, Quit must still not begin_save().
        recorder.quit_when_closed = false;
        recorder.state.phase = Phase::Idle;
        recorder.command(Command::Quit);
        assert!(recorder.quit_when_closed);
        assert!(!recorder.save_after_stop);
        assert!(recorder.saving.is_none());
        assert_eq!(recorder.state.phase, Phase::Idle);
        assert!(recorder.state.saved.is_none());

        // Forgetting the session resets the discard flag cleanly.
        recorder.command(Command::Forget {
            session: "discard-quit".into(),
            ticket: 9,
        });
        assert!(!recorder.discarded_autosave);
    }

    #[test]
    fn bookmark_ipc_commands_sync_and_persist_to_markers_json() {
        let bytes = include_bytes!("../../../../fixtures/coursework_attribution.pcapng");
        let (file, mut w) = test_recording();
        w.write_all(bytes).unwrap();
        let meta = SourceMetadata {
            backend: "Apple PKTAP / tcpdump".into(),
            interface: Some("lo0".into()),
            clock: None,
        };
        let mut recorder = Recorder::default();
        recorder.state.session = "bm-sync".into();
        recorder.state.interface = "lo0".into();
        recorder.state.phase = Phase::Live;
        let (owner, mut index) =
            ActiveRecording::prepare(file, w, recorder.state.id(), meta).unwrap();
        let mut src = FileCaptureStream::new(std::io::Cursor::new(bytes.as_slice())).unwrap();
        let mut frames = Vec::new();
        while let Some(packet) = src.next_frame().unwrap() {
            frames.push(packet);
        }
        let _ = index.commit(frames).unwrap();
        let prefix = index.finish(&src.metadata().unwrap()).unwrap();
        let window = ActiveWindow::new(prefix).unwrap();
        recorder.publish(owner.clone(), window.clone()).unwrap();

        // Out-of-order timeline MarkAt inserts sorted and deduplicates within 1ms.
        recorder.command(Command::MarkAt {
            session: "bm-sync".into(),
            ns: 30_000_000,
            op: 1,
        });
        recorder.command(Command::MarkAt {
            session: "bm-sync".into(),
            ns: 10_000_000,
            op: 2,
        });
        recorder.command(Command::MarkAt {
            session: "bm-sync".into(),
            ns: 10_500_000,
            op: 3,
        });
        assert_eq!(recorder.state.markers, vec![10_000_000, 30_000_000]);
        assert_eq!(recorder.state.marker_ack, 3);

        // Stale-session command does not mutate current marks but still advances marker_ack.
        recorder.command(Command::RemoveMark {
            session: "stale-session".into(),
            ns: 10_000_000,
            op: 4,
        });
        assert_eq!(recorder.state.markers, vec![10_000_000, 30_000_000]);
        assert_eq!(recorder.state.marker_ack, 4);

        // Add middle mark, then remove it via RemoveMark; verify markers.json matches.
        recorder.command(Command::MarkAt {
            session: "bm-sync".into(),
            ns: 20_000_000,
            op: 5,
        });
        recorder.command(Command::RemoveMark {
            session: "bm-sync".into(),
            ns: 20_000_000,
            op: 6,
        });
        assert_eq!(recorder.state.markers, vec![10_000_000, 30_000_000]);
        assert_eq!(recorder.state.marker_ack, 6);

        let tmp = crate::source::background_save_tests::TestDirectory::new();
        let dst = save(
            &tmp.0.join("saved-marks"),
            &owner,
            &window,
            &recorder.state.markers,
            true,
            None,
        )
        .unwrap();
        assert_eq!(
            recording_marks::open(&dst).markers_ns,
            vec![10_000_000, 30_000_000]
        );

        // ClearMarks empties daemon marks and persists an empty markers.json.
        recorder.command(Command::ClearMarks {
            session: "bm-sync".into(),
            op: 7,
        });
        assert!(recorder.state.markers.is_empty());
        assert_eq!(recorder.state.marker_ack, 7);

        let dst_cleared = save(
            &tmp.0.join("cleared-marks"),
            &owner,
            &window,
            &recorder.state.markers,
            true,
            None,
        )
        .unwrap();
        assert!(recording_marks::open(&dst_cleared).markers_ns.is_empty());
    }

    fn make_published_recording(
        session: &str,
    ) -> (Arc<ActiveRecording>, ActiveWindow, super::super::Location) {
        let bytes = include_bytes!("../../../../fixtures/coursework_attribution.pcapng");
        let (file, mut w) = test_recording();
        w.write_all(bytes).unwrap();
        let meta = SourceMetadata {
            backend: "Apple PKTAP / tcpdump".into(),
            interface: Some("lo0".into()),
            clock: None,
        };
        let snap = Snapshot {
            session: session.into(),
            interface: "lo0".into(),
            ..Default::default()
        };
        let (owner, mut index) = ActiveRecording::prepare(file, w, snap.id(), meta).unwrap();
        let location = owner.location().unwrap();
        let mut src = FileCaptureStream::new(std::io::Cursor::new(bytes.as_slice())).unwrap();
        let mut frames = Vec::new();
        while let Some(packet) = src.next_frame().unwrap() {
            frames.push(packet);
        }
        let _ = index.commit(frames).unwrap();
        let prefix = index.finish(&src.metadata().unwrap()).unwrap();
        let window = ActiveWindow::new(prefix).unwrap();
        (owner, window, location)
    }

    #[test]
    fn wire_totals_reads_live_lease_and_cancelled_restart_restores_telemetry() {
        let mut recorder = Recorder::default();
        let (owner, window, _loc) = make_published_recording("prior-session");
        owner.account([4096, 1024, 256]);
        recorder.state.session = "prior-session".into();
        recorder.state.interface = "lo0".into();
        recorder.state.phase = Phase::Live;
        recorder.publish(owner, window).unwrap();

        // Even during the first second before tick() updates `self.last`, wire_totals()
        // reads the live atomic counters directly so Card 2 never shows 0 B.
        assert_eq!(recorder.last, [0, 0, 0]);
        assert_eq!(recorder.wire_totals(), [4096, 1024, 256]);

        recorder.state.phase = Phase::Idle;
        recorder.last = [4096, 1024, 256];
        recorder.last_frames = 7;
        recorder.samples.push_back([2000, 500, 0]);
        recorder.samples.push_back([2096, 524, 256]);
        recorder.pps_samples.push_back(4);
        recorder.pps_samples.push_back(3);
        recorder.peak_bps = 2876;
        recorder.peak_pps = 4;
        recorder.stopped_elapsed = Some(Duration::from_secs(75));
        recorder.last_free_bytes = Some(12_345_678_900);
        let original_started = recorder.started;
        let expected_samples = recorder.samples.clone();
        let expected_pps = recorder.pps_samples.clone();

        // Synchronous start() failure (e.g. offline interface) restores everything cleanly.
        recorder.command(Command::Start {
            interface: "nonexistent-pa-iface-999".into(),
            filter: String::new(),
            request: 111,
            folder: None,
        });
        assert_eq!(recorder.state.session, "prior-session");
        assert_eq!(recorder.state.request, 111);
        assert_eq!(recorder.stopped_elapsed, Some(Duration::from_secs(75)));
        assert_eq!(recorder.elapsed_secs(), 75);
        assert_eq!(recorder.wire_totals(), [4096, 1024, 256]);
        assert_eq!(recorder.samples, expected_samples);
        assert_eq!(recorder.pps_samples, expected_pps);
        assert_eq!(recorder.peak_bps, 2876);
        assert_eq!(recorder.peak_pps, 4);
        assert_eq!(recorder.last_free_bytes, Some(12_345_678_900));
        assert_eq!(recorder.started, original_started);

        // Simulated cancelled authorization after reset_telemetry() still restores frozen elapsed,
        // live wire totals, and 60s samples when restore_if_empty() runs.
        let prior = std::mem::take(&mut recorder.state);
        recorder.state = Snapshot {
            interface: "lo0".into(),
            request: 222,
            session: "canceled-auth".into(),
            marker_ack: recorder.marker_ack,
            ..Default::default()
        };
        recorder.previous = recorder.lease.take().map(|lease| (prior, lease));
        recorder.previous_telemetry = recorder.previous.as_ref().map(|_| recorder.snapshot_telemetry());
        recorder.reset_telemetry(None);
        assert!(recorder.stopped_elapsed.is_none());
        assert!(recorder.samples.is_empty());
        assert_eq!(recorder.wire_totals(), [0, 0, 0]);

        recorder.state.failed = Some("用户取消了授权".into());
        recorder.restore_if_empty();
        assert_eq!(recorder.state.session, "prior-session");
        assert_eq!(recorder.state.request, 222);
        assert_eq!(recorder.stopped_elapsed, Some(Duration::from_secs(75)));
        assert_eq!(recorder.elapsed_secs(), 75);
        assert_eq!(recorder.wire_totals(), [4096, 1024, 256]);
        assert_eq!(recorder.samples, expected_samples);
        assert_eq!(recorder.pps_samples, expected_pps);
        assert_eq!(recorder.peak_bps, 2876);
        assert_eq!(recorder.peak_pps, 4);
        assert_eq!(recorder.last_free_bytes, Some(12_345_678_900));
        assert_eq!(recorder.started, original_started);
        assert!(recorder.previous_telemetry.is_none());
    }

    #[test]
    fn superseded_previous_lease_stays_alive_until_release_previous_or_clear() {
        let mut recorder = Recorder::default();

        // Publish session A.
        let (owner_a, window_a, loc_a) = make_published_recording("session-a");
        recorder.state.session = "session-a".into();
        recorder.state.interface = "lo0".into();
        recorder.state.phase = Phase::Live;
        recorder.publish(owner_a, window_a).unwrap();
        recorder.state.phase = Phase::Idle;
        assert!(loc_a.scratch.is_dir() && loc_a.original.is_file());

        // Start session B (stashing A in `previous`) and publish B.
        let prior_a = std::mem::take(&mut recorder.state);
        recorder.previous = recorder.lease.take().map(|lease| (prior_a, lease));
        recorder.state.session = "session-b".into();
        recorder.state.interface = "lo0".into();
        recorder.state.phase = Phase::Live;
        let (owner_b, window_b, loc_b) = make_published_recording("session-b");
        recorder.publish(owner_b, window_b).unwrap();
        assert!(recorder.previous.is_none());
        assert_eq!(recorder.retired_previous.len(), 1);
        assert_eq!(recorder.retired_previous[0].0, "session-a");
        assert!(
            loc_a.scratch.is_dir() && loc_a.original.is_file(),
            "superseded session A scratch must remain readable until viewer switches"
        );

        // Rapidly start session C and publish C before viewer releases A/B.
        recorder.state.phase = Phase::Idle;
        let prior_b = std::mem::take(&mut recorder.state);
        recorder.previous = recorder.lease.take().map(|lease| (prior_b, lease));
        recorder.state.session = "session-c".into();
        recorder.state.interface = "lo0".into();
        recorder.state.phase = Phase::Live;
        let (owner_c, window_c, loc_c) = make_published_recording("session-c");
        recorder.publish(owner_c, window_c).unwrap();
        assert_eq!(recorder.retired_previous.len(), 2);
        assert!(loc_a.scratch.is_dir() && loc_b.scratch.is_dir() && loc_c.scratch.is_dir());

        // Viewer confirms it switched to session B: session A is dropped, session B stays alive.
        recorder.command(Command::ReleasePrevious {
            session: "session-b".into(),
        });
        assert!(!loc_a.scratch.exists() && !loc_a.original.exists());
        assert_eq!(recorder.retired_previous.len(), 1);
        assert_eq!(recorder.retired_previous[0].0, "session-b");
        assert!(loc_b.scratch.is_dir() && loc_b.original.is_file());

        // Child exits: clear_retired_previous() drops session B while keeping active session C.
        recorder.clear_retired_previous();
        assert!(recorder.retired_previous.is_empty());
        assert!(!loc_b.scratch.exists() && !loc_b.original.exists());
        assert!(loc_c.scratch.is_dir() && loc_c.original.is_file());

        drop(recorder);
        assert!(!loc_c.scratch.exists() && !loc_c.original.exists());
    }

    #[test]
    fn preferences_command_handles_explicit_style_and_legacy_speed_fallback() {
        let mut recorder = Recorder::default();
        assert_eq!(recorder.style, MenuBarStyle::TotalRate);
        assert!(recorder.speed);
        assert!(recorder.show_menu_bar);

        recorder.command(Command::Preferences {
            speed: true,
            style: Some(MenuBarStyle::DualRate),
            show_menu_bar: false,
            reserve_gib: 5,
            ack_style_seq: 0,
        });
        assert_eq!(recorder.style, MenuBarStyle::DualRate);
        assert!(recorder.speed);
        assert!(!recorder.show_menu_bar);
        assert_eq!(recorder.reserve_gib(), 5);

        // Legacy payload without `style` or `show_menu_bar` deserializes `style: None`
        // and `show_menu_bar: true`, falling back to `speed`.
        let legacy: Command = serde_json::from_value(serde_json::json!({
            "Preferences": { "speed": false, "reserve_gib": 2 }
        }))
        .unwrap();
        recorder.command(legacy);
        assert_eq!(recorder.style, MenuBarStyle::IconOnly);
        assert!(!recorder.speed);
        assert!(recorder.show_menu_bar);
        assert_eq!(recorder.reserve_gib(), 2);

        recorder.command(Command::Preferences {
            speed: true,
            style: None,
            show_menu_bar: true,
            reserve_gib: 1,
            ack_style_seq: 0,
        });
        assert_eq!(recorder.style, MenuBarStyle::TotalRate);
        assert!(recorder.speed);
        assert!(recorder.show_menu_bar);
    }

    #[test]
    fn telemetry_snapshot_timeline_marks_and_restore_survive_cancelled_restart_and_reset_on_forget() {
        let mut recorder = Recorder::default();
        let (owner, window, _loc) = make_published_recording("telemetry-session");
        // Feed a real frame from the fixture into recording telemetry.
        let bytes = include_bytes!("../../../../fixtures/coursework_attribution.pcapng");
        let mut src = FileCaptureStream::new(std::io::Cursor::new(bytes.as_slice())).unwrap();
        let mut frames = Vec::new();
        while let Some(packet) = src.next_frame().unwrap() {
            frames.push(packet);
        }
        owner.observe_batch(&frames);
        let expected_snap = owner.telemetry.snapshot();
        assert!(expected_snap.protocol_mix.total() > 0);

        recorder.state.session = "telemetry-session".into();
        recorder.state.interface = "lo0".into();
        recorder.state.phase = Phase::Live;
        recorder.state.open_page = Some("topology".into());
        recorder.state.open_page_seq = 3;
        recorder.publish(owner, window).unwrap();

        assert_eq!(recorder.telemetry_snapshot(), expected_snap);

        // Push a timeline bin and verify mark_at marks it immediately and sets mark_in_current_sec.
        recorder.timeline.push_back(TimelineBin {
            down_bps: 1000,
            up_bps: 500,
            other_bps: 0,
            pps: 10,
            errors: 1,
            warnings: 2,
            marked: false,
        });
        recorder.mark_at(10_000_000);
        assert!(recorder.mark_in_current_sec);
        assert!(recorder.timeline.back().unwrap().marked);

        // Simulate cancelled restart restoring timeline, telemetry, local_ip, and open_page_seq.
        recorder.state.phase = Phase::Idle;
        recorder.local_ip = Some("127.0.0.1".into());
        recorder.last_telemetry = expected_snap.clone();
        let expected_timeline = recorder.timeline.clone();
        recorder.command(Command::Start {
            interface: "nonexistent-pa-iface-999".into(),
            filter: String::new(),
            request: 333,
            folder: None,
        });
        assert_eq!(recorder.state.session, "telemetry-session");
        assert_eq!(recorder.state.open_page_seq, 3);
        assert_eq!(recorder.timeline, expected_timeline);
        assert_eq!(recorder.local_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(recorder.telemetry_snapshot(), expected_snap);

        // Forget clears timeline, local_ip, and last_telemetry while keeping open_page_seq monotonic.
        recorder.command(Command::Forget {
            session: "telemetry-session".into(),
            ticket: 42,
        });
        assert!(recorder.timeline.is_empty());
        assert!(!recorder.mark_in_current_sec);
        assert!(recorder.local_ip.is_none());
        assert_eq!(recorder.telemetry_snapshot(), TelemetrySnapshot::default());
        assert_eq!(recorder.state.open_page_seq, 3);
    }

    #[test]
    fn cleanup_for_termination_releases_active_previous_and_retired_temp_files() {
        let mut recorder = Recorder::default();
        let (owner_active, window_active, loc_active) = make_published_recording("term-active");
        let (owner_prev, window_prev, loc_prev) = make_published_recording("term-prev");
        let (owner_retired, window_retired, loc_retired) = make_published_recording("term-retired");

        recorder.state.session = "term-active".into();
        recorder.state.interface = "lo0".into();
        recorder.state.phase = Phase::Live;
        recorder.publish(owner_active, window_active).unwrap();
        recorder.previous = Some((Snapshot::default(), (owner_prev, window_prev)));
        recorder
            .retired_previous
            .push(("term-retired".into(), (owner_retired, window_retired)));

        assert!(loc_active.scratch.is_dir() && loc_active.original.is_file());
        assert!(loc_prev.scratch.is_dir() && loc_prev.original.is_file());
        assert!(loc_retired.scratch.is_dir() && loc_retired.original.is_file());

        // Simulate NSApplication::terminate: calling cleanup before exit(0) without dropping Recorder.
        recorder.cleanup_for_termination();

        assert!(recorder.lease.is_none());
        assert!(recorder.previous.is_none());
        assert!(recorder.retired_previous.is_empty());
        assert!(recorder.target.is_none());
        assert!(recorder.saving.is_none());
        assert_eq!(recorder.state.phase, Phase::Idle);
        assert!(
            !loc_active.scratch.exists() && !loc_active.original.exists(),
            "active recording scratch and raw capture must be deleted on termination"
        );
        assert!(
            !loc_prev.scratch.exists() && !loc_prev.original.exists(),
            "previous recording scratch and raw capture must be deleted on termination"
        );
        assert!(
            !loc_retired.scratch.exists() && !loc_retired.original.exists(),
            "retired recording scratch and raw capture must be deleted on termination"
        );

        // Idempotent second call must not panic.
        recorder.cleanup_for_termination();
    }

    #[test]
    fn lookup_interface_ip_resolves_loopback_and_rejects_missing_iface() {
        let lo_ip = lookup_interface_ip("lo0");
        assert_eq!(lo_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(lookup_interface_ip(""), None);
        assert_eq!(lookup_interface_ip("nonexistent-pa-iface-999"), None);
    }

    #[test]
    fn cycle_interface_advances_when_idle_and_ignores_active_phase() {
        let mut recorder = Recorder::default();
        let ifaces = recorder.available_interfaces();
        assert!(!ifaces.is_empty(), "expected at least one OS interface");

        // Starting from empty selection picks index 0, then steps through all interfaces and wraps.
        recorder.state.interface.clear();
        recorder.local_ip = None;
        for expected in &ifaces {
            recorder.cycle_interface();
            assert_eq!(&recorder.state.interface, expected);
            assert_eq!(recorder.local_ip, lookup_interface_ip(expected));
            if expected == "lo0" {
                assert_eq!(recorder.local_ip.as_deref(), Some("127.0.0.1"));
            }
        }
        // One more cycle wraps back around to index 0.
        recorder.cycle_interface();
        assert_eq!(recorder.state.interface, ifaces[0]);

        // While active (Phase::Live), cycle_interface must be a no-op.
        let frozen_iface = recorder.state.interface.clone();
        let frozen_ip = recorder.local_ip.clone();
        recorder.state.phase = Phase::Live;
        recorder.cycle_interface();
        assert_eq!(recorder.state.interface, frozen_iface);
        assert_eq!(recorder.local_ip, frozen_ip);
    }

    fn test_watch_rule(id: &str, name: &str, color_idx: u8, proto: &str) -> WatchRule {
        use crate::live_telemetry::{WatchMatcher, WatchPred, WatchTerm};
        WatchRule {
            id: id.to_owned(),
            name: name.to_owned(),
            color_idx,
            rule_json: serde_json::json!({"watch": id, "proto": proto}),
            matcher: WatchMatcher {
                groups: vec![vec![vec![WatchTerm {
                    negated: false,
                    pred: WatchPred::Protocol(proto.to_owned()),
                }]]],
            },
        }
    }

    #[test]
    fn watches_sync_publish_sample_freeze_reset_and_unpin_lifecycle() {
        use protocol_analyzer_core::{Observation, ObservedFrame, PacketDirection};

        let mut recorder = Recorder::default();
        let w_tcp = test_watch_rule("watch-tcp", "TCP Traffic", 0, "TCP");
        let w_udp = test_watch_rule("watch-udp", "UDP Traffic", 1, "UDP");

        // SyncWatches before any recording starts stores watches and prepares history.
        recorder.command(Command::SyncWatches {
            watches: vec![w_tcp.clone(), w_udp.clone()],
            ack_unpin_seq: 0,
            ack_pin_seq: 0,
        });
        assert_eq!(recorder.watches.len(), 2);
        assert_eq!(
            recorder.watch_rule_json_at(0),
            Some(serde_json::json!({"watch": "watch-tcp", "proto": "TCP"}))
        );
        assert_eq!(recorder.watch_rule_json_at(2), None);

        // Publishing a live recording immediately installs persisted watches onto LiveTelemetry.
        let (owner, window, _loc) = make_published_recording("watch-session");
        recorder.state.session = "watch-session".into();
        recorder.state.interface = "lo0".into();
        recorder.state.phase = Phase::Live;
        recorder.publish(owner.clone(), window).unwrap();
        assert_eq!(owner.telemetry.watch_totals().len(), 2);

        // Build a minimal Ethernet + IPv4 + TCP packet (54 bytes) and observe 2 frames (inbound + outbound).
        let mut tcp_pkt = vec![0u8; 54];
        tcp_pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        tcp_pkt[14] = 0x45;
        tcp_pkt[16..18].copy_from_slice(&40u16.to_be_bytes());
        tcp_pkt[22] = 64;
        tcp_pkt[23] = 6; // TCP
        tcp_pkt[26..30].copy_from_slice(&[192, 168, 1, 10]);
        tcp_pkt[30..34].copy_from_slice(&[93, 184, 216, 34]);
        tcp_pkt[34..36].copy_from_slice(&50000u16.to_be_bytes());
        tcp_pkt[36..38].copy_from_slice(&80u16.to_be_bytes());
        tcp_pkt[46] = 0x50;
        let obs = |ts: u64| Observation {
            timestamp_ticks: Some(ts),
            ticks_per_second: Some(1_000_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: tcp_pkt.len() as u32,
            data: tcp_pkt.clone(),
        };
        owner.observe_batch(&[
            ObservedFrame {
                observation: obs(1_000_000_000),
                attribution: None,
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: obs(1_100_000_000),
                attribution: None,
                direction: Some(PacketDirection::Outbound),
            },
        ]);

        // 1-second sampling computes rates, totals, pps, and sparkline.
        recorder.sample_watches(1.0);
        let samples = recorder.watch_samples();
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].id, "watch-tcp");
        assert_eq!(samples[0].down_bps, 54);
        assert_eq!(samples[0].up_bps, 54);
        assert_eq!(samples[0].other_bps, 0);
        assert_eq!(samples[0].pps, 2);
        assert_eq!(samples[0].total_bytes, 108);
        assert_eq!(samples[0].total_frames, 2);
        assert_eq!(samples[0].sparkline, vec![108]);
        assert_eq!(samples[1].total_frames, 0);
        assert_eq!(samples[1].sparkline, vec![0]);

        // SyncWatches renaming a watch preserves its sparkline and accumulated totals.
        let mut w_tcp_renamed = w_tcp.clone();
        w_tcp_renamed.name = "TCP Renamed".into();
        w_tcp_renamed.color_idx = 4;
        recorder.command(Command::SyncWatches {
            watches: vec![w_tcp_renamed, w_udp.clone()],
            ack_unpin_seq: 0,
            ack_pin_seq: 0,
        });
        let renamed_samples = recorder.watch_samples();
        assert_eq!(renamed_samples[0].name, "TCP Renamed");
        assert_eq!(renamed_samples[0].color_idx, 4);
        assert_eq!(renamed_samples[0].sparkline, vec![108]);
        assert_eq!(renamed_samples[0].total_bytes, 108);

        // Sparkline stays bounded to WATCH_SPARK_SLOTS (30).
        for _ in 0..35 {
            recorder.sample_watches(1.0);
        }
        assert_eq!(recorder.watch_samples()[0].sparkline.len(), WATCH_SPARK_SLOTS);

        // Idle / finished state freezes rates to 0 while keeping totals & sparkline intact.
        recorder.sync_watch_totals_frozen(&owner.telemetry.watch_totals());
        recorder.state.phase = Phase::Idle;
        let frozen = recorder.watch_samples();
        assert_eq!(frozen[0].down_bps, 0);
        assert_eq!(frozen[0].up_bps, 0);
        assert_eq!(frozen[0].pps, 0);
        assert_eq!(frozen[0].total_bytes, 108);
        assert_eq!(frozen[0].total_frames, 2);
        assert_eq!(frozen[0].sparkline.len(), WATCH_SPARK_SLOTS);

        // Unpin removes watch, syncs telemetry, appends to unpinned_watch_ids, and bumps seq.
        recorder.state.focus_watch_seq = 5;
        recorder.unpin_watch_at(0);
        assert_eq!(recorder.watches.len(), 1);
        assert_eq!(recorder.watches[0].id, "watch-udp");
        assert_eq!(owner.telemetry.watch_totals().len(), 1);
        assert_eq!(recorder.state.unpinned_watch_ids, vec!["watch-tcp".to_owned()]);
        assert_eq!(recorder.state.unpin_watch_seq, 1);

        // Unpinning >32 times caps unpinned_watch_ids at 32 while keeping unpin_watch_seq monotonic.
        for i in 0..35 {
            let id = format!("watch-cap-{i}");
            recorder.watches.push(test_watch_rule(&id, &id, 0, "TCP"));
            let idx = recorder.watches.len() - 1;
            recorder.unpin_watch_at(idx);
        }
        assert_eq!(recorder.state.unpinned_watch_ids.len(), MAX_UNPINNED_WATCH_IDS);
        assert_eq!(recorder.state.unpin_watch_seq, 36);
        assert_eq!(
            recorder.state.unpinned_watch_ids.last().map(String::as_str),
            Some("watch-cap-34")
        );

        // Cancelled restart preserves focus_watch_seq & unpin_watch_seq monotonically.
        recorder.command(Command::Start {
            interface: "nonexistent-pa-iface-999".into(),
            filter: String::new(),
            request: 777,
            folder: None,
        });
        assert_eq!(recorder.state.focus_watch_seq, 5);
        assert_eq!(recorder.state.unpin_watch_seq, 36);

        // reset_telemetry resets watch counters/sparklines WITHOUT dropping watch rules.
        recorder.reset_telemetry(None);
        assert_eq!(recorder.watches.len(), 1);
        let reset = recorder.watch_samples();
        assert_eq!(reset[0].total_bytes, 0);
        assert!(reset[0].sparkline.is_empty());

        // Forget keeps watch rules and preserves monotonic focus_watch_seq & unpin_watch_seq.
        recorder.command(Command::Forget {
            session: "watch-session".into(),
            ticket: 99,
        });
        assert_eq!(recorder.watches.len(), 1);
        assert_eq!(recorder.state.focus_watch_seq, 5);
        assert_eq!(recorder.state.unpin_watch_seq, 36);
    }

    #[test]
    fn watch_persistence_writes_atomic_0600_caps_count_and_rejects_symlinks() {
        let tmp = crate::source::background_save_tests::TestDirectory::new();
        let path = tmp.0.join("nested").join("status-watches-v1.json");
        let rules: Vec<WatchRule> = (0..8)
            .map(|i| test_watch_rule(&format!("w-{i}"), &format!("Watch {i}"), i as u8, "TCP"))
            .collect();
        save_watches_to_path(&path, &rules).unwrap();

        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.mode() & 0o777, 0o600);

        let loaded = load_watches_from_path(&path);
        assert_eq!(loaded.len(), MAX_STATUS_WATCHES);
        assert_eq!(loaded[0].id, "w-0");
        assert_eq!(loaded[5].id, "w-5");

        // Symlink target is rejected for both save and load.
        let alias = tmp.0.join("alias.json");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert!(save_watches_to_path(&alias, &rules).is_err());
        assert!(load_watches_from_path(&alias).is_empty());

        // Corrupt JSON gracefully returns empty Vec.
        let corrupt = tmp.0.join("corrupt.json");
        fs::write(&corrupt, b"{not valid json").unwrap();
        assert!(load_watches_from_path(&corrupt).is_empty());
    }

    #[test]
    fn stale_sync_watches_with_old_ack_does_not_resurrect_unpinned_watch() {
        use super::super::{Resume, SavedLane, SavedScope};
        use crate::source::packet_filter::{
            codec, FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet,
        };
        use protocol_analyzer_paged_history::comparison::Dimension;

        let mut recorder = Recorder::default();
        let tcp_filter = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("TCP".into()),
            }],
        )
        .unwrap();
        let udp_filter = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("UDP".into()),
            }],
        )
        .unwrap();
        let w_tcp = compile_watch_rule("TCP".into(), 0, &tcp_filter).unwrap();
        let w_udp = compile_watch_rule("UDP".into(), 1, &udp_filter).unwrap();

        recorder.command(Command::SyncWatches {
            watches: vec![w_tcp.clone(), w_udp.clone()],
            ack_unpin_seq: 0,
            ack_pin_seq: 0,
        });
        assert_eq!(recorder.watches.len(), 2);

        // Attach a saved Resume containing both lanes pinned so we verify unpin_watch_at updates it.
        recorder.state.resume = Some(Resume {
            view: (0.0, 10.0),
            selection: None,
            follow: true,
            section: 0,
            page: "packets".into(),
            filter: serde_json::Value::Null,
            search: String::new(),
            lanes: vec![
                SavedLane {
                    name: Some("TCP".into()),
                    rule: codec::encode(&tcp_filter),
                    visible: true,
                    connection: false,
                    pin_to_status_bar: true,
                },
                SavedLane {
                    name: Some("UDP".into()),
                    rule: codec::encode(&udp_filter),
                    visible: true,
                    connection: false,
                    pin_to_status_bar: true,
                },
            ],
            scope: SavedScope::All,
            expanded: false,
            previous_view: None,
            comparison: false,
            baseline: None,
            dimension: Dimension::default(),
            replay: false,
            playhead: 0.0,
            step: None,
            field: None,
            inspector: false,
            filter_panel_open: false,
            inspector_embedded: false,
            timeline_bytes_mode: false,
            show_all: false,
            focus: None,
            origin: 0,
        });

        // Unpin TCP from popover -> bumps unpin_watch_seq to 1 and disables pin_to_status_bar in resume.
        recorder.unpin_watch_at(0);
        assert_eq!(recorder.watches.len(), 1);
        assert_eq!(recorder.watches[0].id, w_udp.id);
        assert_eq!(recorder.state.unpin_watch_seq, 1);
        assert_eq!(recorder.state.unpinned_watch_ids, vec![w_tcp.id.clone()]);
        let resume_lanes = &recorder.state.resume.as_ref().unwrap().lanes;
        assert!(!resume_lanes[0].pin_to_status_bar);
        assert!(resume_lanes[1].pin_to_status_bar);

        // Stale SyncWatches carrying ack_unpin_seq=0 MUST be ignored and never resurrect TCP.
        recorder.command(Command::SyncWatches {
            watches: vec![w_tcp.clone(), w_udp.clone()],
            ack_unpin_seq: 0,
            ack_pin_seq: 0,
        });
        assert_eq!(recorder.watches.len(), 1);
        assert_eq!(recorder.watches[0].id, w_udp.id);
        assert_eq!(recorder.state.unpinned_watch_ids, vec![w_tcp.id.clone()]);

        // Popover also pins an app -> bumps pin_watch_seq to 1.
        assert!(recorder.pin_topo_app("Safari"));
        assert_eq!(recorder.watches.len(), 2);
        assert_eq!(recorder.state.pin_watch_seq, 1);
        assert_eq!(recorder.state.menu_pinned_rules.len(), 1);

        // SyncWatches with current unpin ack (1) but stale pin ack (0) MUST still be ignored.
        recorder.command(Command::SyncWatches {
            watches: vec![w_udp.clone()],
            ack_unpin_seq: 1,
            ack_pin_seq: 0,
        });
        assert_eq!(recorder.watches.len(), 2);
        assert_eq!(recorder.state.menu_pinned_rules.len(), 1);

        // Once viewer acknowledges both unpin_watch_seq=1 and pin_watch_seq=1, SyncWatches applies & clears queues.
        let safari_rule = recorder.watches[1].clone();
        recorder.command(Command::SyncWatches {
            watches: vec![w_udp.clone(), safari_rule],
            ack_unpin_seq: 1,
            ack_pin_seq: 1,
        });
        assert_eq!(recorder.watches.len(), 2);
        assert!(recorder.state.unpinned_watch_ids.is_empty());
        assert!(recorder.state.menu_pinned_rules.is_empty());
    }

    #[test]
    fn clear_alerts_zeroes_telemetry_timeline_and_kernel_drop_baseline() {
        use protocol_analyzer_core::{
            pktap::{ProcessAttribution, ProcessIdentity},
            Observation, ObservedFrame, PacketDirection,
        };

        let mut recorder = Recorder::default();
        let w_tls = test_watch_rule("watch-tls", "TLS", 0, "TLS");
        recorder.command(Command::SyncWatches {
            watches: vec![w_tls],
            ack_unpin_seq: 0,
            ack_pin_seq: 0,
        });

        let (owner, window, _loc) = make_published_recording("clear-alerts-session");
        recorder.state.session = "clear-alerts-session".into();
        recorder.state.interface = "lo0".into();
        recorder.state.phase = Phase::Live;
        recorder.publish(owner.clone(), window).unwrap();

        // Feed a TLS fatal alert (severity 2) + single TCP RST (severity 1).
        let make_eth_tcp = |flags: u8, payload: &[u8]| {
            let mut pkt = vec![0u8; 54 + payload.len()];
            pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            pkt[14] = 0x45;
            pkt[16..18].copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
            pkt[22] = 64;
            pkt[23] = 6;
            pkt[26..30].copy_from_slice(&[104, 16, 1, 1]);
            pkt[30..34].copy_from_slice(&[192, 168, 1, 10]);
            pkt[34..36].copy_from_slice(&443u16.to_be_bytes());
            pkt[36..38].copy_from_slice(&51000u16.to_be_bytes());
            pkt[46] = 0x50;
            pkt[47] = flags;
            pkt[54..].copy_from_slice(payload);
            pkt
        };
        let tls_fatal = make_eth_tcp(0x18, &[21, 0x03, 0x03, 0x00, 0x02, 2, 40]);
        let tcp_rst = make_eth_tcp(0x14, &[]);
        let make_frame = |data: Vec<u8>, ts: u64| ObservedFrame {
            observation: Observation {
                timestamp_ticks: Some(ts),
                ticks_per_second: Some(1_000_000_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32,
                data,
            },
            attribution: Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: Some(77),
                    name: Some("Safari".into()),
                }),
                effective_process: None,
            }),
            direction: Some(PacketDirection::Inbound),
        };
        owner.observe_batch(&[
            make_frame(tls_fatal.clone(), 1_000_000_000),
            make_frame(tcp_rst, 2_000_000_000),
        ]);
        recorder.sample_watches(1.0);
        recorder.last_telemetry = owner.telemetry.snapshot();
        recorder.last_err_frames = 1;
        recorder.last_warn_frames = 1;
        recorder.state.kernel_dropped = Some(15);
        recorder.state.warn = Some("transient warn".into());
        recorder.state.failed = Some("transient fail".into());
        recorder.state.save_error = Some("transient save err".into());
        recorder.timeline.push_back(TimelineBin {
            down_bps: 1200,
            up_bps: 400,
            other_bps: 0,
            pps: 2,
            errors: 3,
            warnings: 4,
            marked: true,
        });

        assert_eq!(recorder.effective_kernel_dropped(), 15);
        assert_eq!(recorder.watch_samples()[0].errors, 1);

        // clear_alerts zeroes live telemetry, last_telemetry, timeline errors/warnings, watch errors,
        // transient messages, and baselines kernel_dropped so effective_kernel_dropped() becomes 0.
        recorder.clear_alerts();
        let snap = recorder.telemetry_snapshot();
        assert_eq!(snap.errors, ErrorCounts::default());
        assert_eq!(snap.severe_errors, ErrorCounts::default());
        assert!(snap.recent_alerts.is_empty());
        assert_eq!(snap.total_error_frames, 0);
        assert_eq!(snap.total_warn_frames, 0);
        assert_eq!(recorder.last_telemetry.errors, ErrorCounts::default());
        assert_eq!(recorder.last_telemetry.severe_errors, ErrorCounts::default());
        assert!(recorder.last_telemetry.recent_alerts.is_empty());
        assert_eq!(recorder.last_err_frames, 0);
        assert_eq!(recorder.last_warn_frames, 0);
        assert_eq!(recorder.dropped_baseline, 15);
        assert_eq!(recorder.effective_kernel_dropped(), 0);
        assert_eq!(recorder.timeline[0].errors, 0);
        assert_eq!(recorder.timeline[0].warnings, 0);
        assert!(recorder.timeline[0].marked); // user bookmark is preserved
        assert_eq!(recorder.watch_samples()[0].errors, 0);
        assert_eq!(recorder.watch_history[0].errors, 0);
        assert!(recorder.state.warn.is_none());
        assert!(recorder.state.failed.is_none());
        assert!(recorder.state.save_error.is_none());

        // Subsequent kernel drops count only the delta above baseline.
        recorder.state.kernel_dropped = Some(19);
        assert_eq!(recorder.effective_kernel_dropped(), 4);

        // reset_telemetry resets dropped_baseline to 0.
        recorder.reset_telemetry(None);
        assert_eq!(recorder.dropped_baseline, 0);
        assert_eq!(recorder.effective_kernel_dropped(), 19);
    }

    #[test]
    fn pin_topo_app_and_peer_add_persistent_watch_and_emit_pin_watch_seq() {
        use crate::live_telemetry::{WatchPred, WatchTerm};

        let mut recorder = Recorder::default();
        let (owner, window, _loc) = make_published_recording("pin-topo-session");
        recorder.state.session = "pin-topo-session".into();
        recorder.state.interface = "lo0".into();
        recorder.local_ip = Some("127.0.0.1".into());
        recorder.state.phase = Phase::Live;
        recorder.publish(owner.clone(), window).unwrap();

        // 1. Pin an app node from topology.
        assert!(recorder.pin_topo_app("Safari"));
        assert_eq!(recorder.watches.len(), 1);
        assert_eq!(recorder.watches[0].name, "Safari");
        assert_eq!(recorder.state.pin_watch_seq, 1);
        assert_eq!(recorder.state.menu_pinned_rules.len(), 1);
        assert_eq!(owner.telemetry.watch_totals().len(), 1);
        assert_eq!(
            recorder.watches[0].matcher.groups[0][0],
            vec![WatchTerm {
                negated: false,
                pred: WatchPred::ProcessName("Safari".into()),
            }]
        );

        // Duplicate pin returns false and does not bump pin_watch_seq.
        assert!(!recorder.pin_topo_app("Safari"));
        assert_eq!(recorder.state.pin_watch_seq, 1);

        // 2. Pin IPv4:port, [IPv6]:port, bare IPv4, and bare IPv6 peers.
        assert!(recorder.pin_topo_peer("1.1.1.1:443", "one.one.one.one:443"));
        assert!(recorder.pin_topo_peer("[2606:4700:4700::1111]:443", "cloudflare-dns.com:443"));
        assert!(recorder.pin_topo_peer("8.8.8.8", "dns.google"));
        assert!(recorder.pin_topo_peer("2001:4860:4860::8888", ""));
        assert_eq!(recorder.watches.len(), 5);
        assert_eq!(recorder.state.pin_watch_seq, 5);
        assert_eq!(recorder.state.menu_pinned_rules.len(), 5);
        assert_eq!(recorder.watches[1].name, "one.one.one.one:443");
        assert!(recorder.watches[1].matcher.groups[0][0].contains(&WatchTerm {
            negated: false,
            pred: WatchPred::Host("1.1.1.1".into()),
        }));
        assert!(recorder.watches[1].matcher.groups[0][0].contains(&WatchTerm {
            negated: false,
            pred: WatchPred::Port(443),
        }));
        assert!(recorder.watches[2].matcher.groups[0][0].contains(&WatchTerm {
            negated: false,
            pred: WatchPred::Host("2606:4700:4700::1111".into()),
        }));
        assert!(recorder.watches[2].matcher.groups[0][0].contains(&WatchTerm {
            negated: false,
            pred: WatchPred::Port(443),
        }));
        assert_eq!(
            recorder.watches[3].matcher.groups[0][0],
            vec![WatchTerm {
                negated: false,
                pred: WatchPred::Host("8.8.8.8".into()),
            }]
        );
        assert_eq!(recorder.watches[4].name, "2001:4860:4860::8888");
        assert_eq!(
            recorder.watches[4].matcher.groups[0][0],
            vec![WatchTerm {
                negated: false,
                pred: WatchPred::Host("2001:4860:4860::8888".into()),
            }]
        );

        // Invalid peer label is rejected cleanly.
        assert!(!recorder.pin_topo_peer("not-an-ip", "bad"));
        assert!(!recorder.pin_topo_app("   "));

        // 6th watch succeeds; 7th hits MAX_STATUS_WATCHES cap and sets transient warn.
        assert!(recorder.pin_topo_app("curl"));
        assert_eq!(recorder.watches.len(), MAX_STATUS_WATCHES);
        assert_eq!(recorder.state.pin_watch_seq, 6);
        assert!(!recorder.pin_topo_app("mDNSResponder"));
        assert_eq!(recorder.watches.len(), MAX_STATUS_WATCHES);
        assert_eq!(recorder.state.pin_watch_seq, 6);
        assert!(recorder.state.warn.is_some());

        // Unpinning a menu-pinned watch removes it from menu_pinned_rules too; re-pinning clears unpinned_watch_ids.
        let safari_id = recorder.watches[0].id.clone();
        recorder.unpin_watch_at(0);
        assert!(!recorder.state.menu_pinned_rules.iter().any(|r| r.id == safari_id));
        assert!(recorder.state.unpinned_watch_ids.contains(&safari_id));
        assert!(recorder.pin_topo_app("Safari"));
        assert!(!recorder.state.unpinned_watch_ids.contains(&safari_id));
        assert_eq!(recorder.state.pin_watch_seq, 7);

        // format_copy_summary produces a complete copy-ready report including interface, IP, rates, drops, and watches.
        recorder.peak_bps = 12_500;
        recorder.peak_pps = 42;
        recorder.timeline.push_back(TimelineBin {
            down_bps: 8_000,
            up_bps: 2_000,
            other_bps: 0,
            pps: 20,
            errors: 0,
            warnings: 0,
            marked: false,
        });
        let summary = recorder.format_copy_summary();
        assert!(summary.contains("lo0 (127.0.0.1)"));
        assert!(summary.contains("峰值"));
        assert!(summary.contains("20 pkt/s"));
        assert!(summary.contains("丢包 0"));
        assert!(summary.contains("Safari"));
        assert!(summary.contains("one.one.one.one:443"));

        // Cancelled restart and Forget preserve pin_watch_seq & menu_pinned_rules monotonically.
        recorder.state.phase = Phase::Idle;
        recorder.command(Command::Start {
            interface: "nonexistent-pa-iface-999".into(),
            filter: String::new(),
            request: 888,
            folder: None,
        });
        assert_eq!(recorder.state.pin_watch_seq, 7);
        assert!(!recorder.state.menu_pinned_rules.is_empty());

        recorder.command(Command::Forget {
            session: "pin-topo-session".into(),
            ticket: 123,
        });
        assert_eq!(recorder.state.pin_watch_seq, 7);
        assert!(!recorder.state.menu_pinned_rules.is_empty());
    }

    #[test]
    fn reset_peak_recomputes_from_live_window() {
        let mut recorder = Recorder::default();
        recorder.state.phase = Phase::Live;
        recorder.peak_bps = 50_000_000;
        recorder.peak_pps = 9_999;
        recorder.timeline.push_back(TimelineBin {
            down_bps: 1_000,
            up_bps: 500,
            other_bps: 100,
            pps: 12,
            errors: 0,
            warnings: 0,
            marked: false,
        });
        recorder.timeline.push_back(TimelineBin {
            down_bps: 4_000,
            up_bps: 2_500,
            other_bps: 500,
            pps: 35,
            errors: 0,
            warnings: 0,
            marked: false,
        });
        recorder.timeline.push_back(TimelineBin {
            down_bps: 2_000,
            up_bps: 1_000,
            other_bps: 0,
            pps: 48,
            errors: 0,
            warnings: 0,
            marked: false,
        });

        // Live reset recomputes peaks strictly from current timeline window.
        recorder.reset_peak();
        assert_eq!(recorder.peak_bps, 7_000);
        assert_eq!(recorder.peak_pps, 48);

        // Empty live timeline resets peaks to 0.
        recorder.timeline.clear();
        recorder.reset_peak();
        assert_eq!(recorder.peak_bps, 0);
        assert_eq!(recorder.peak_pps, 0);

        // Idle reset zeroes peaks even if timeline retains frozen historical bins.
        recorder.state.phase = Phase::Idle;
        recorder.peak_bps = 9_000;
        recorder.peak_pps = 80;
        recorder.timeline.push_back(TimelineBin {
            down_bps: 3_000,
            up_bps: 1_000,
            other_bps: 0,
            pps: 25,
            errors: 0,
            warnings: 0,
            marked: false,
        });
        recorder.reset_peak();
        assert_eq!(recorder.peak_bps, 0);
        assert_eq!(recorder.peak_pps, 0);
    }

    #[test]
    fn start_and_forget_preserve_control_signals_stop_ack_and_menu_style() {
        use super::super::menu::send_changed;

        let mut recorder = Recorder::default();
        recorder.state.session = "sess-1".into();
        recorder.state.front = 3;
        recorder.state.minute = 2;
        recorder.state.quit = 1;
        recorder.state.suspended = 77;
        recorder.set_style_from_menu(MenuBarStyle::DualRate);
        assert_eq!(recorder.state.style, Some(MenuBarStyle::DualRate));
        assert_eq!(recorder.state.style_seq, 1);

        // Stop while already Idle still advances stop_ack so send_changed emits a snapshot.
        let mut last = Some(recorder.state.clone());
        recorder.command(Command::Stop { save: false, op: 5 });
        assert_eq!(recorder.state.stop_ack, 5);
        let mut sent = 0usize;
        send_changed(&mut last, &mut recorder.state, |_| {
            sent += 1;
            Ok(())
        });
        assert_eq!(sent, 1, "idle Stop must still trigger a snapshot ack");

        // Stale Preferences with older ack_style_seq must not overwrite menu-cycled style.
        recorder.command(Command::Preferences {
            speed: true,
            style: Some(MenuBarStyle::TotalRate),
            show_menu_bar: true,
            reserve_gib: 2,
            ack_style_seq: 0,
        });
        assert_eq!(recorder.style, MenuBarStyle::DualRate);
        assert_eq!(recorder.state.style, Some(MenuBarStyle::DualRate));

        // Preferences acknowledging style_seq >= 1 are accepted.
        recorder.command(Command::Preferences {
            speed: false,
            style: Some(MenuBarStyle::IconOnly),
            show_menu_bar: true,
            reserve_gib: 2,
            ack_style_seq: 1,
        });
        assert_eq!(recorder.style, MenuBarStyle::IconOnly);

        // Start (even if it fails immediately because interface is invalid) preserves
        // front/minute/quit/suspended/stop_ack/style/style_seq.
        recorder.start("nonexistent-iface-xyz".into(), String::new(), 99, None);
        assert_eq!(recorder.state.front, 3);
        assert_eq!(recorder.state.minute, 2);
        assert_eq!(recorder.state.quit, 1);
        assert_eq!(recorder.state.suspended, 77);
        assert_eq!(recorder.state.stop_ack, 5);
        assert_eq!(recorder.state.style, Some(MenuBarStyle::IconOnly));
        assert_eq!(recorder.state.style_seq, 1);

        // Forget must also preserve front/minute/quit/suspended/stop_ack/style/style_seq.
        let session = recorder.state.session.clone();
        recorder.command(Command::Forget {
            session,
            ticket: 123,
        });
        assert_eq!(recorder.state.forgotten, 123);
        assert_eq!(recorder.state.front, 3);
        assert_eq!(recorder.state.minute, 2);
        assert_eq!(recorder.state.quit, 1);
        assert_eq!(recorder.state.suspended, 77);
        assert_eq!(recorder.state.stop_ack, 5);
        assert_eq!(recorder.state.style, Some(MenuBarStyle::IconOnly));
        assert_eq!(recorder.state.style_seq, 1);
    }
}

#[cfg(test)]
#[path = "loopback_test.rs"]
mod loopback_test;
