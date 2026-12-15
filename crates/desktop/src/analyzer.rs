use eframe::egui::{self, Color32, Pos2, Rect, Sense, Stroke, Vec2};
use protocol_analyzer_core::relations::{
    format_rtt, CausalKind, RelationsBuilder, RelationsLimits, SessionRelations,
};
use protocol_analyzer_core::IcmpSeverity;
use std::{
    borrow::Cow,
    hash::{DefaultHasher, Hash, Hasher},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{drawer_presentation, journey, navigation, packet_list, platform, source, theme};
use crate::remote::range_view::{Filter as PagedFilter, Row as PagedRow};
use source::packet_filter::{
    FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet,
};
use source::session_worker::{FrameQuery, PageScope, ProtocolQuery, INLINE_PACKET_LIST_ROWS};
use source::Session;
#[path = "ui/source_bar.rs"]
mod source_bar;
#[path = "ui/command_palette.rs"]
mod command_palette;
#[path = "ui/indexed_archive.rs"]
mod indexed_archive;
#[path = "ui/inspector.rs"]
#[expect(
    dead_code,
    reason = "Wave 1 still defines the legacy analysis row activation wrappers"
)]
mod inspector_ui;
use indexed_archive::{ArchiveAction, IndexedArchive};
#[path="ui/welcome.rs"]
mod welcome;
#[path = "ui/open_activity.rs"]
mod open_activity;
#[path="ui/investigate.rs"]
mod investigate;
#[path="ui/paged_tracks.rs"]
mod paged_tracks;
#[path="interaction_probe.rs"]
mod interaction_probe;
#[cfg(feature="qa-resident")]
#[path = "ui/remote_check.rs"]
mod remote_check;
#[path = "memory_probe.rs"]
mod memory_probe;
#[path="ui/bookmarks.rs"]
mod bookmarks;
#[cfg(target_os="macos")]
#[path="ui/resident.rs"]
mod resident_ui;
#[path="paged_topology.rs"]
mod paged_topology;
#[path="paged_review.rs"]
mod paged_review;
#[path="remote_indexed.rs"]
mod remote_indexed;
#[path = "ui/plot.rs"]
mod plot_ui;
#[path = "ui/settings.rs"]
mod settings;
#[path = "ui/timeline_toolbar.rs"]
mod timeline_toolbar;
#[path = "ui/timeline_zoom.rs"]
mod timeline_zoom;
#[path = "ui/timeline.rs"]
mod timeline_ui;
#[path = "ui/topology.rs"]
#[expect(
    dead_code,
    reason = "Wave 1 keeps the unsynchronized renderer for compatibility"
)]
mod topology_ui;
#[path = "viewport_provider.rs"]
mod viewport_provider;
#[path = "live_list_motion.rs"]
mod live_list_motion;
use live_list_motion::{
    pointer_in_rect, scroll_anchor_from_offset, LiveListMode, LiveListMotionState,
    LiveListScrollAction,
};
#[cfg(test)]
use live_list_motion::FUTURE_BUFFER_LIMIT;
use crate::live_tail::live_tail_hint;
#[cfg(feature = "qa-resident")]
#[path = "ui/control_preview.rs"]
mod control_preview;
#[path = "ui/workbench_bar.rs"]
mod workbench_bar;
#[path = "ui/track_conditions.rs"]
mod track_conditions;
#[cfg(feature = "qa-resident")]
#[path = "ui/workbench_probe.rs"]
mod workbench_probe;
#[path = "ui/workspace_controls.rs"]
mod workspace_controls;
#[path = "ui/workspace_layout.rs"]
mod workspace_layout;
#[path = "ui/visual_filter.rs"]
mod visual_filter;
#[path = "ui/workbench_integration.rs"]
mod workbench_integration;
#[path = "ui/workbench_preferences.rs"]
mod workbench_preferences;
#[path="ui/presentation.rs"]
mod presentation;
#[cfg(test)]
#[path = "ui/workbench_smoke_tests.rs"]
mod workbench_smoke_tests;
use crate::{capture_clock, packet_filter_ui};
use theme::request_paced_repaint;
#[cfg(test)]
use timeline_ui::draw_traffic_row;
use timeline_ui::{draw_indexed_traffic_row, IndexedTrackGeometry, LaneOverlays, TRACK_ROW_HEIGHT};

const BLUE: Color32 = Color32::from_rgb(0, 87, 184);
const PURPLE: Color32 = Color32::from_rgb(162, 59, 114);
const TEAL: Color32 = Color32::from_rgb(44, 137, 130);
const OCHRE: Color32 = Color32::from_rgb(140, 109, 14);
const GRAPHITE: Color32 = Color32::from_rgb(117, 117, 117);
const TIME_SELECTION: Color32 = Color32::from_rgb(94, 75, 159);
const TIMELINE_BG: Color32 = Color32::from_rgb(246, 247, 249);
const LIVE_TAIL_FRACTION: f64 = 0.20;
const REMOTE_FULL_PACKET_CACHE_CAPACITY: usize = 64;
const LIVE_RELATIONS_PASS_BUDGET: Duration = Duration::from_millis(8);
const LIVE_RELATIONS_PASS_FRAMES: usize = 1_024;
const LIVE_RELATIONS_INTERVAL: Duration = Duration::from_millis(400);
const LIVE_TOPOLOGY_INTERVAL: Duration = Duration::from_millis(250);

fn write_file_atomically(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("report");
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut tmp_path = None;
    let mut file = None;
    for attempt in 0..16u32 {
        let candidate = parent.join(format!(".{stem}.tmp.{pid}.{nanos}.{attempt}"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                tmp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("无法创建临时文件：{err}")),
        }
    }
    let (tmp_path, mut file) = match (tmp_path, file) {
        (Some(p), Some(f)) => (p, f),
        _ => return Err("无法分配唯一的临时文件名称".into()),
    };
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("写入临时文件失败：{err}"));
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("原子替换目标文件失败：{err}"));
    }
    Ok(())
}

fn coast_live_horizon(anchor: Option<(Instant, f64)>, data_end: f64, now: Instant) -> f64 {
    const SOFT_LEAD_SECS: f64 = 0.35;
    let Some((last_update, last_horizon)) = anchor else {
        return data_end;
    };
    let elapsed = now.saturating_duration_since(last_update).as_secs_f64();
    // Resync after sleep/minimize gaps or large packet bursts so the horizon
    // never drifts minutes into empty future or trails behind incoming traffic.
    if elapsed > 2.0 {
        return data_end.max(last_horizon);
    }
    let projected = last_horizon + elapsed;
    if data_end > projected + 1.0 {
        return data_end;
    }
    if data_end >= last_horizon {
        // Correct a lagging clock gradually. A published packet batch can change
        // the correction rate, but cannot move the horizon in a single jump.
        let next = projected + (data_end - projected).clamp(0.0, elapsed * 0.25);
        let soft_limit = data_end + SOFT_LEAD_SECS;
        if next > soft_limit {
            let over = next - soft_limit;
            return soft_limit + over / (1.0 + over / SOFT_LEAD_SECS);
        }
        return next;
    }
    // Quiet gap: horizon already leads `data_end`. Keep smooth 1:1 coasting up to
    // 0.35s, then damp the advance rate so silence never opens a wide blank gap.
    let lead = last_horizon - data_end;
    let soft_limit = data_end + SOFT_LEAD_SECS;
    if lead < SOFT_LEAD_SECS {
        let next = last_horizon + elapsed;
        if next > soft_limit {
            let within = soft_limit - last_horizon;
            let rem = (elapsed - within).max(0.0);
            soft_limit + rem * 0.35
        } else {
            next
        }
    } else {
        let excess = lead - SOFT_LEAD_SECS;
        let rate = (1.0 / (1.0 + (excess / 0.25) * (excess / 0.25))).max(0.05);
        last_horizon + elapsed * rate
    }
}

fn reduce_workbench_motion(ctx: &egui::Context) -> bool {
    if presentation::current(ctx).motion_off {
        return true;
    }
    #[cfg(test)]
    if ctx.input(|input| input.raw.time.is_none()) {
        return true;
    }
    if ctx.style().animation_time <= 0.0 {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        if objc2::MainThreadMarker::new().is_some() {
            return objc2_app_kit::NSWorkspace::sharedWorkspace()
                .accessibilityDisplayShouldReduceMotion();
        }
    }
    false
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn automatic_report_label(
    result: Result<crate::recording_library::auto::AutoReport, String>,
) -> String {
    use crate::recording_library::release::ReleaseOutcome;
    match result {
        Err(error) => format!("自动清理未执行：{error}"),
        Ok(report) => {
            let mut details = Vec::new();
            if !report.released.is_empty() {
                details.push(format!("释放 {} 条旧记录", report.released.len()));
            }
            if !report.busy_or_changed.is_empty() {
                details.push(format!(
                    "跳过 {} 条占用或已变化记录",
                    report.busy_or_changed.len()
                ));
            }
            if report.unknown_entries > 0 {
                details.push(format!("另有 {} 项内容无法识别", report.unknown_entries));
            }
            if let Some(ReleaseOutcome::Incomplete {
                record_moved,
                quarantine_present,
                record_present,
                error,
                ..
            }) = report.incomplete
            {
                details.push(format!(
                    "释放未完成（记录已移入隔离区：{record_moved}，隔离区仍在：{quarantine_present}，原记录仍在：{record_present}）：{error}"
                ));
            }
            if let Some(error) = report.stopped_error {
                details.push(format!("后续清理已停止：{error}"));
            }
            if report.hit_work_limit {
                details.push("达到本次处理数量上限，后续录制时再检查".into());
            }
            if details.is_empty() {
                "自动清理完成，没有记录符合规则".into()
            } else {
                format!("自动清理：{}", details.join("；"))
            }
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn after_successful_managed_seal<T>(
    snapshot: Option<ManagedAutoPolicySnapshot>,
    sealed: Result<source::ManagedSealReceipt, String>,
    schedule: impl FnOnce(ManagedAutoPolicySnapshot, &source::ManagedSealReceipt) -> T,
) -> Result<(source::ManagedSealReceipt, Option<T>), String> {
    let receipt = sealed?;
    let work = snapshot
        .filter(|snapshot| {
            snapshot.policy.automatic
                == crate::recording_library::auto::AutomaticRetention::AfterSuccessfulSeal
        })
        .map(|snapshot| schedule(snapshot, &receipt));
    Ok((receipt, work))
}

// Close the channel before waking so even an unwinding worker is observed as
// disconnected on the first repaint, without a periodic polling timer.
struct WakeOnWorkerExit<T> {
    sender: Option<std::sync::mpsc::SyncSender<T>>,
    wake: egui::Context,
}

impl<T> Drop for WakeOnWorkerExit<T> {
    fn drop(&mut self) {
        drop(self.sender.take());
        self.wake.request_repaint();
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Clone)]
struct ManagedAutoPolicySnapshot {
    parent: PathBuf,
    policy: crate::recording_library::auto::AutoPolicy,
}

struct Analyzer {
    remote: crate::remote::Remote,
    remote_complete: bool,
    remote_header_only: bool,
    remote_appending: bool,
    /// Number of remote frames preceding the first locally loaded frame.
    remote_base_offset: u64,
    remote_catching_up: bool,
    remote_feed_error: Option<RemoteFeedError>,
    workspace_remote: bool,
    viewport_provider: Option<viewport_provider::ViewportProvider>,
    session: Session,
    viewed_source: ViewedSource,
    markers_ns:Vec<u64>,
    view: (f64, f64),
    view_span_draft: Option<String>,
    view_span_focus: bool,
    view_span_error: bool,
    previous_view: Option<(f64, f64)>,
    focused_selection: Option<(f64, f64)>,
    selection: Option<(f64, f64)>,
    drag_start: Option<f64>,
    drag_handle: Option<bool>,
    timeline_press: Option<TimelinePress>,
    chart_style: ChartStyle,
    inspector_tab: InspectorTab,
    selected_journey_event: Option<usize>,
    link_cache: Option<(usize, [journey::PacketLink; 2])>,
    journey_finder: journey::JourneyFinder,
    detail_snapshot: Option<DetailSnapshot>,
    session_generation: u64,
    retis: Option<journey::RetisReport>,
    follow_live: bool,
    live_wall_anchor: Option<(Instant, f64)>,
    last_live_filter_refresh: Instant,
    plot_detail: plot_ui::PlotCache,
    plot_overview: plot_ui::PlotCache,
    plot_context: plot_ui::PlotCache,
    timeline_hover_frac: Option<f32>,
    topology_hover_frac: Option<f32>,
    show_settings: bool,
    show_comparison_guides: bool,
    show_idle_tracks: bool,
    index_next_capture: bool,
    capture_index_requested: bool,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    managed_config: Option<crate::recording_staging::RecordingStorageConfig>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pending_managed_open: Option<(String, PathBuf, PathBuf)>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    managed_open_scope: Option<PathBuf>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    storage_preferences_path: Option<PathBuf>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    storage_preferences_error: Option<String>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    storage_draft: crate::recording_storage_view::RecordingStorageDraft,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    storage_auto_pending_config: Option<crate::recording_staging::RecordingStorageConfig>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    storage_status: Option<crate::recording_storage_view::RecordingStorageStatus>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    storage_preview: Option<crate::recording_storage_view::ReclaimPreviewSummary>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    storage_inspection: Option<crate::recording_storage_view::InspectionReceiver>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    storage_release_review_rx: Option<crate::recording_storage_view::ReleaseReviewReceiver>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    storage_release_exec_rx: Option<crate::recording_storage_view::ReleaseExecutionReceiver>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    storage_reviewed_release: Option<crate::recording_library::release::ReviewedRecord>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    storage_release_notice: Option<String>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    storage_keep_rx: Option<crate::recording_storage_view::KeepUpdateReceiver>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    storage_keep_target: Option<(PathBuf, String, bool)>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    managed_reserved: Option<crate::recording_staging::ReservedCapture>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    managed_auto_policy: Option<ManagedAutoPolicySnapshot>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    managed_finishing: bool,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    managed_seal_rx: Option<
        std::sync::mpsc::Receiver<
            Result<
                (
                    source::ManagedSealReceipt,
                    Option<Result<crate::recording_library::auto::AutoReport, String>>,
                ),
                String,
            >,
        >,
    >,
    live_window_seconds: f64,
    last_live_packet_at: Option<Instant>,
    magnetic_live_ready: bool,
    magnetic_pan_overscroll: f64,
    pending_toast: Option<(theme::ToastKind, String)>,
    command_palette: command_palette::State,
    pending_scroll_to_selected: Option<usize>,
    jump_flash_target: Option<(usize, Instant)>,
    row_summary_cache: RowSummaryCache,
    relations_cache: Option<RelationsCache>,
    topology_cache: Option<TopologyCache>,
    paged_map: paged_topology::State,
    review: paged_review::State,
    investigation: investigate::State,
    remote_hydration: RemoteHydrationCache,
    timeline_tracks_memo: TimelineTracksMemo,
    pan_origin: Option<DetailPan>,
    overview_context: Option<(f64, f64)>,
    live_frame: Option<LiveFrame>,
    overview_drag: Option<OverviewDrag>,
    track_drag_start: Option<f64>,
    track_drag_projection: Option<(f64, f64)>,
    journey: Option<journey::Journey>,
    journey_rx: Option<std::sync::mpsc::Receiver<Result<journey::Journey, String>>>,
    packet_filters: PacketFilterSet,
    main_view: MainView,
    diagnostics_mode: inspector_ui::AnalysisMode,
    diagnostics_summary: bool,
    summary_hover_lock: SummaryHoverLock,
    filter_panel_open: bool,
    timeline_tracks_expanded: bool,
    packet_quick_search: String,
    packet_quick_search_focus: bool,
    live_list_motion: LiveListMotionState,
    pending_open_stream_disclosure: bool,
    pending_pinned_filter: Option<(u64, PacketFilterSet)>,
    filtered: Vec<usize>,
    packet_list_total: usize,
    indexed_filter: Option<IndexedFilter>,
    pending_frame_query: Option<FrameQuery>,
    selected: Option<usize>,
    packet_from_analysis: bool,
    selected_field: Option<(usize, usize)>,
    drawer_open: bool,
    drawer_dismissal: DrawerDismissal,
    drawer_presenter: drawer_presentation::Presenter,
    drawer_alive: bool,
    drawer_ready: bool,
    drawer_fallback: bool,
    inspector_embedded: bool,
    inspector_auto_embedded: bool,
    inspector_prefer_independent: bool,
    viewport_embedded_unsupported: bool,
    drawer_initial_size: Option<Vec2>,
    initial_placement_pending: bool,
    native_probe: Option<NativeProbe>,
    custom_tracks: Vec<CustomTrack>,
    next_custom_track: u64,
    show_custom_tracks: bool,
    renaming_custom_track: Option<u64>,
    reveal_custom_track: Option<u64>,
    track_scope: TrackScope,
    packet_list_request: Option<PacketListRequest>,
    #[cfg(test)]
    track_cache: Option<TrackCache>,
    indexed_catalog: Option<IndexedCatalog>,
    indexed_lanes: Vec<IndexedLane>,
    playing: bool,
    playback_list_follow: bool,
    replay_active: bool,
    playhead: f64,
    replay_cursor: Option<(f64, usize)>,
    last_frame: Instant,
    status: String,
    demo_banner_dismissed: bool,
    probe: Option<Probe>,
    unsaved: bool,
    capture_save: Option<CaptureSave>,
    #[cfg(test)]
    capture_save_gate: Option<std::sync::mpsc::Receiver<()>>,
    #[cfg(test)]
    capture_save_test_destination: Option<PathBuf>,
    pending: Option<Action>,
    pending_dropped_open: Option<PathBuf>,
    #[cfg(test)]
    save_dialog_intercept: Option<usize>,
    #[cfg(test)]
    report_export_intercept: Option<PathBuf>,
    #[cfg(test)]
    report_worker_gate: Option<std::sync::mpsc::Receiver<()>>,
    analysis_report_jobs: Vec<ReportJob>,
    analysis_report_copy_seq: u64,
    open_rx: Option<std::sync::mpsc::Receiver<OpenReply>>,
    opening: open_activity::Opening,
    #[cfg(test)]
    open_test_gate: Option<(
        std::sync::mpsc::SyncSender<()>,
        std::sync::mpsc::Receiver<()>,
    )>,
    open_issue: Option<OpenIssue>,
    file_issue: Option<theme::UiIssue>,
    opened_index: Option<IndexedArchive>,
    indexed_save_rx: Option<std::sync::mpsc::Receiver<IndexedSaveResult>>,
    pending_selection_export: Option<SelectionExport>,
    selection_export_rx: Option<std::sync::mpsc::Receiver<Result<String, String>>>,
    capture: platform::CaptureController,
    capture_session_started: bool,
    capture_ingest_failed: bool,
    capture_filter_dirty: bool,
    capture_filter_updated: Instant,
    preparation: Option<source::session_worker::PreparationWorker>,
    prepare_pending: std::collections::VecDeque<source::session_worker::PrepareCommand>,
    prepare_outstanding: usize,
    prepare_next: u64,
    prepare_expected: u64,
    capture_finish_pending: Option<platform::CaptureEvent>,
    prepare_barrier_required: bool,
    #[cfg(target_os = "macos")]
    active_paged_source: Option<crate::remote::feed::SourceId>,
    window_hidden_to_tray: bool,
    #[cfg(windows)]
    close_cancelled: bool,
    local_paged_override: Option<bool>,
    #[cfg(test)]
    local_cache_root_override: Option<Option<PathBuf>>,
    #[cfg(all(target_os = "macos", test))]
    test_menu_bar_companion: bool,
}

#[derive(Default)]
struct DrawerDismissal {
    press_outside: bool,
    frame_activated: bool,
}

#[derive(Clone)]
struct WorkbenchPreferenceState {
    value: workbench_preferences::WorkbenchPreferences,
    writable: bool,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
enum TrackScope {
    Overall,
    Custom(u64),
    App(Option<source::AppKey>),
    RecordedName(u64, String),
}

enum TimelineTrackRow<'a> {
    Custom(&'a CustomTrack),
    Application(&'a Option<source::AppKey>),
    NameSummary(u64, &'a str, &'a [Option<source::AppKey>]),
}

fn show_track_for_view(
    show_idle: bool,
    selected: bool,
    explicitly_pinned: bool,
    activity_count: Option<usize>,
) -> bool {
    show_idle || selected || explicitly_pinned || activity_count.is_none_or(|count| count > 0)
}

fn recording_bound_filter(filter: &PacketFilterSet) -> bool {
    filter.groups().flatten().flatten().any(|condition| {
        matches!(
            condition.predicate,
            FilterPredicate::TransportFlow(_)
                | FilterPredicate::Application(_)
                | FilterPredicate::ProcessId(_)
                | FilterPredicate::Interface { .. }
        )
    })
}

fn recorded_process_names(keys: &[Option<source::AppKey>]) -> std::collections::BTreeSet<String> {
    keys.iter()
        .filter_map(Option::as_ref)
        .filter(|key| !key.effective)
        .filter_map(|key| key.name.as_ref())
        .filter(|name| !name.trim().is_empty())
        .cloned()
        .collect()
}

fn track_activity_range(view: (f64, f64), coverage: Option<(f64, f64)>) -> Option<(f64, f64)> {
    let (covered_start, covered_end) = coverage?;
    if view.1 < covered_start || view.0 > covered_end {
        return None;
    }
    let start = view.0.max(covered_start);
    let display_end = view.1.min(covered_end);
    // Activity visibility follows rendered pixels: include the exact right
    // edge while leaving selection and filter ranges half-open.
    (start <= display_end).then(|| (start, display_end.next_up()))
}

fn auto_track_name(filter: &PacketFilterSet) -> String {
    let fallback = crate::i18n::t(
        crate::theme::thread_language(),
        "Unfiltered Track",
        "未筛选轨道",
    );
    if filter.is_empty() {
        return fallback.to_owned();
    }
    let compact = packet_filter_ui::compact_filter_label(filter);
    if compact.trim().is_empty() {
        fallback.to_owned()
    } else {
        compact
    }
}

fn is_legacy_auto_name(name: &str, filter: &PacketFilterSet) -> bool {
    let trimmed = name.trim();
    workbench_preferences::looks_like_filter_name(trimmed, filter)
        || trimmed == "未筛选轨道"
        || trimmed == "Unfiltered Track"
        || trimmed == "无筛选条件"
        || trimmed == "No filter"
        || trimmed.starts_with("源地址 等于")
        || trimmed.starts_with("目的地址 等于")
        || trimmed.starts_with("协议 等于")
        || trimmed.starts_with("任一")
        || trimmed.starts_with("（")
        || trimmed.starts_with("Source Addr is")
        || trimmed.starts_with("Dest Addr is")
        || trimmed.starts_with("Protocol is")
        || trimmed.starts_with("Any ")
        || trimmed.starts_with('(')
}

fn normalize_custom_name(name: &str) -> Option<String> {
    let trimmed = name.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[derive(Clone)]
struct CustomTrack {
    id: u64,
    custom_name: Option<String>,
    filter: PacketFilterSet,
    visible: bool,
    pin_to_status_bar: bool,
    flow_key: Option<protocol_analyzer_core::TransportFlowKey>,
}
impl CustomTrack {
    fn connection_name(key: protocol_analyzer_core::TransportFlowKey) -> String {
        format!(
            "{} · {} ↔ {} · 接口 {}",
            key.protocol.label(),
            key.a,
            key.b,
            key.interface
        )
    }

    fn display_name(&self) -> String {
        if let Some(custom) = &self.custom_name {
            return custom.clone();
        }
        if let Some(key) = self.flow_key {
            return Self::connection_name(key);
        }
        auto_track_name(&self.filter)
    }

    fn lane_label(&self) -> String {
        if let Some(custom) = &self.custom_name {
            return custom.clone();
        }
        match self.flow_key {
            Some(key) => timeline_ui::connection_lane_label(
                &format!("{} · {}", key.protocol.label(), key.a),
                &format!("{} · 接口 {}", key.b, key.interface),
            ),
            None => auto_track_name(&self.filter),
        }
    }

    fn scope(&self) -> PageScope {
        PageScope::Custom(self.id)
    }

    #[cfg(test)]
    fn query(&self, section: u32) -> FrameQuery {
        FrameQuery {
            section,
            scope: self.scope(),
            protocol: ProtocolQuery::All,
            text: String::new(),
            filter: PacketFilterSet::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum ZoomAnchor {
    CenterOrLive,
    #[allow(dead_code)]
    CursorFraction(f64),
}

#[derive(Default)]
struct SummaryHoverLock {
    generation: u64,
    mode: Option<inspector_ui::AnalysisMode>,
    list_rect: Option<Rect>,
    pinned_order: Vec<String>,
}

impl SummaryHoverLock {
    fn clear(&mut self) {
        self.mode = None;
        self.list_rect = None;
        self.pinned_order.clear();
    }

    fn sync_scope(&mut self, generation: u64, mode: inspector_ui::AnalysisMode) {
        if self.generation != generation || self.mode != Some(mode) {
            self.generation = generation;
            self.mode = Some(mode);
            self.list_rect = None;
            self.pinned_order.clear();
        }
    }

    fn update_for_rows<T>(
        &mut self,
        generation: u64,
        mode: inspector_ui::AnalysisMode,
        live_appending: bool,
        pointer_pos: Option<Pos2>,
        rows: &[T],
        key_of: impl Fn(&T) -> &str,
    ) -> (bool, Vec<usize>) {
        self.sync_scope(generation, mode);
        let hovering = live_appending
            && pointer_pos.is_some_and(|pos| {
                self.list_rect.is_some_and(|rect| rect.contains(pos))
            });
        if !hovering {
            self.pinned_order.clear();
            return (false, (0..rows.len()).collect());
        }
        if self.pinned_order.is_empty() {
            self.pinned_order = rows.iter().map(|row| key_of(row).to_owned()).collect();
        }
        let index_by_key: std::collections::HashMap<&str, usize> = rows
            .iter()
            .enumerate()
            .map(|(i, row)| (key_of(row), i))
            .collect();
        let mut ordered = Vec::with_capacity(rows.len());
        let mut seen = vec![false; rows.len()];
        for key in &self.pinned_order {
            if let Some(&idx) = index_by_key.get(key.as_str()) {
                if !seen[idx] {
                    seen[idx] = true;
                    ordered.push(idx);
                }
            }
        }
        for (idx, row) in rows.iter().enumerate() {
            if !seen[idx] {
                self.pinned_order.push(key_of(row).to_owned());
                ordered.push(idx);
            }
        }
        (true, ordered)
    }

    fn record_rect(&mut self, rect: Rect) {
        self.list_rect = Some(rect);
    }
}

#[cfg(test)]
struct TrackCache {
    section: u32,
    range: (f64, f64),
    count: usize,
    data_end: f64,
    updated: Instant,
    groups: Vec<TrackGroup>,
    derived: Vec<TrackGroup>,
}
#[derive(Clone, PartialEq)]
struct PacketListRequest {
    query: FrameQuery,
    range: (f64, f64),
    selection: bool,
    revision: source::DataRevision,
    replay: Option<IndexedReplay>,
}

struct RelationsCache {
    revision: source::DataRevision,
    processed_len: usize,
    built_at: Instant,
    bounded: bool,
    catching_up: bool,
    last_pass: Option<(egui::ViewportId, u64)>,
    builder: RelationsBuilder,
    relations: Arc<SessionRelations>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum MainView {
    #[default]
    Topology,
    Packets,
    Diagnostics,
}

#[derive(PartialEq)]
struct TopologyKey {
    layout:topology_ui::indexed::Layout,
    related_only:bool,
    section: u32,
    scope: Option<PageScope>,
    range_bits: (u64, u64),
    selection_bits: Option<(u64, u64)>,
    spark_grid: plot_ui::StableGrid,
    replay: Option<IndexedReplay>,
    data_revision: source::DataRevision,
    filter: PacketFilterSet,
    selection_hash: u64,
    unattributed_selected: bool,
    frame_counts: (Option<usize>, Option<usize>),
}

struct TopologyCache {
    relations_pending: bool,
    relations_revision: source::DataRevision,
    key: TopologyKey,
    graph: topology_ui::TopologyGraph,
    built_at: Instant,
    #[cfg(test)]
    row_count: usize,
    view_span: f64,
    follow_live: bool,
}
#[derive(Clone, Copy)]
enum PacketSelectionMove {
    Step(isize),
    First,
    Last,
}

impl PacketSelectionMove {
    fn resolve(self, current: Option<usize>, len: usize) -> usize {
        let last = len - 1;
        match self {
            Self::First => 0,
            Self::Last => last,
            Self::Step(delta) => match current {
                Some(pos) => pos.saturating_add_signed(delta).min(last),
                None => {
                    if delta < 0 {
                        last
                    } else {
                        0
                    }
                }
            },
        }
    }
}

struct SectionArrivalIndex {
    generation: u64,
    section: u32,
    revision: source::DataRevision,
    scanned: usize,
    ids: Vec<usize>,
}

struct ArrivalRows<'a> {
    len: usize,
    section_ids: Option<&'a [usize]>,
}

impl ArrivalRows<'_> {
    fn frame_at(&self, ordinal: usize) -> Option<usize> {
        let arrival = self.len.checked_sub(ordinal.checked_add(1)?)?;
        Some(self.section_ids.map_or(arrival, |ids| ids[arrival]))
    }

    fn ordinal_of(&self, frame: usize) -> Option<usize> {
        let arrival = match self.section_ids {
            Some(ids) => ids.binary_search(&frame).ok()?,
            None => frame,
        };
        self.len.checked_sub(arrival.checked_add(1)?)
    }
}

#[derive(Clone)]
struct IndexedFilter {
    query: FrameQuery,
    start: f64,
    end: f64,
    count: usize,
    revision: source::DataRevision,
    replay: Option<IndexedReplay>,
}
#[derive(Clone, Copy, PartialEq)]
struct IndexedReplay {
    playhead: f64,
    cursor: Option<(f64, usize)>,
}
struct SelectionSnapshot {
    count: usize,
    section: u32,
    range: (f64, f64),
    clock_origin: Option<i128>,
    track: String,
    track_filter: Option<PacketFilterSet>,
    filters: PacketFilterSet,
    replay: Option<IndexedReplay>,
}
type PinnedSelection = crate::local_viewport::LocalPagedReportHandle;
type CountReply = std::sync::mpsc::Receiver<Result<(PinnedSelection,u64),String>>;
enum SelectionExportSource {
    InMemory(source::SelectionSource),
    Paged(PinnedSelection,u64),
    Counting(CountReply),
}
impl SelectionExportSource {
    fn format_label(&self) -> &'static str {
        match self {
            Self::InMemory(source) => source.format_label(),
            Self::Paged(..) | Self::Counting(_) => "PCAPNG",
        }
    }

    fn extension(&self) -> &'static str {
        match self {
            Self::InMemory(source) => source.extension(),
            Self::Paged(..) | Self::Counting(_) => "pcapng",
        }
    }

    #[cfg(test)]
    fn write_new(self, destination: &std::path::Path) -> Result<(), String> {
        match self {
            Self::InMemory(source) => source.write_new(destination),
            Self::Paged(job,count) => job.export(destination,count).map(|_| ()),
            Self::Counting(_) => Err("选区统计尚未完成".into()),
        }
    }
}
struct SelectionExport {
    selection: SelectionSnapshot,
    source: SelectionExportSource,
}
impl SelectionSnapshot {
    fn range_label(&self) -> String {
        let range = capture_clock::range_labels(self.clock_origin, self.range, 9, true)
            .map_or_else(|| "采集时间未知".to_owned(), |(a, b)| format!("[{a}, {b})"));
        format!("段 {} · {range}", self.section)
    }

    fn replay_label(&self, display_id_offset: u64) -> Option<String> {
        self.replay.map(|replay| {
            let time = capture_clock::format_local(
                capture_clock::relative_ns(self.clock_origin, replay.playhead),
                9,
                true,
            )
            .unwrap_or_else(|| "采集时间未知".to_owned());
            match replay.cursor {
                Some((_, id)) => format!(
                    "回放截止 · {time}，含原记录 #{}",
                    packet_list::display_frame_number(id, display_id_offset)
                ),
                None => format!("回放截止 · {time}，含同刻帧"),
            }
        })
    }
}
struct IndexedCatalog {
    section: u32,
    revision: (u64, usize),
    keys: Vec<Option<source::AppKey>>,
    process_names: std::collections::BTreeSet<String>,
    process_count: usize,
}
impl IndexedCatalog {
    fn refresh(cache: &mut Option<Self>, session: &Session) {
        let section = session.active_section;
        let revision = session.application_catalog_revision(section);
        if cache
            .as_ref()
            .is_none_or(|catalog| catalog.section != section || catalog.revision != revision)
        {
            let keys: Vec<_> = session
                .application_catalog_keys(section)
                .filter(|key| key.is_some())
                .cloned()
                .collect();
            let process_names = recorded_process_names(&keys);
            let process_count = keys
                .iter()
                .flatten()
                .filter(|key| !key.effective && key.pid.is_some())
                .count();
            *cache = Some(Self {
                section,
                revision,
                keys,
                process_names,
                process_count,
            });
        }
    }
}
#[derive(PartialEq, Eq)]
struct RecordedNameCacheKey {
    name: String,
    section: u32,
    range_bits: (u64, u64),
    bins: usize,
    session_revision: source::DataRevision,
    members: Vec<Option<source::AppKey>>,
}

const REMOTE_HEADER_ONLY_HINT: &str =
    "仅载入了包头。点左上角的会话名称保存整次录制，或查看已封存片段。";

fn remote_header_only_hint(ctx: &egui::Context) -> &'static str {
    crate::i18n::tr(
        ctx,
        "Only packet headers were loaded. Click the session title at top-left to save the full recording or view sealed segments.",
        REMOTE_HEADER_ONLY_HINT,
    )
}
const ROW_SUMMARY_CACHE_CAPACITY: usize = 2048;

#[derive(Clone, Debug)]
struct RowSummaryEntry {
    smart_tag: String,
    l7_badge: Option<protocol_analyzer_core::l7::L7Protocol>,
    severity: packet_list::RowSeverity,
    /// When true, an empty `smart_tag` intentionally suppresses falling back to raw `info`.
    suppress_raw_fallback: bool,
}

impl RowSummaryEntry {
    fn tag<'a>(&'a self, relations: &'a SessionRelations, index: usize) -> Option<Cow<'a, str>> {
        let summary = self.smart_tag.as_str();
        if let Some(link) = relations.causal_link(index) {
            if !summary.is_empty()
                && (self.l7_badge.is_some() || self.severity == packet_list::RowSeverity::Error)
            {
                return Some(match link.rtt_us {
                    Some(rtt) => Cow::Owned(format!("{summary} · {}", format_rtt(rtt))),
                    None => Cow::Borrowed(summary),
                });
            }
            return Some(Cow::Borrowed(&link.label));
        }
        if !summary.is_empty() {
            Some(Cow::Borrowed(summary))
        } else if self.suppress_raw_fallback {
            Some(Cow::Borrowed(""))
        } else {
            None
        }
    }
}

#[derive(Default)]
struct RemoteHydrationCache {
    body_omitted: Vec<bool>,
    omitted_truncations: u64,
    full_packets: std::collections::HashMap<usize, Vec<u8>>,
    order: std::collections::VecDeque<usize>,
    inflight: Option<usize>,
    error: Option<(usize, String)>,
}

impl RemoteHydrationCache {
    fn captured_len_for_truncation(&self, index: usize, len: Option<usize>) -> Option<usize> {
        len.filter(|_| self.body_omitted.get(index) != Some(&true))
    }

    fn capture_truncated_count(&self, session: &Session) -> u64 {
        session.capture_quality().truncated - self.omitted_truncations
    }

    fn insert(&mut self, index: usize, bytes: Vec<u8>) {
        if self.full_packets.insert(index, bytes).is_some() {
            return;
        }
        self.order.push_back(index);
        if self.order.len() > REMOTE_FULL_PACKET_CACHE_CAPACITY {
            let oldest = self.order.pop_front().unwrap();
            self.full_packets.remove(&oldest);
        }
    }
}

#[derive(Default)]
struct RowSummaryCache {
    generation: u64,
    entries: std::collections::HashMap<usize, RowSummaryEntry>,
    order: std::collections::VecDeque<usize>,
}

impl RowSummaryCache {
    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    fn get_or_insert(
        &mut self,
        generation: u64,
        index: usize,
        compute: impl FnOnce() -> RowSummaryEntry,
    ) -> &RowSummaryEntry {
        if self.generation != generation {
            self.generation = generation;
            self.clear();
        }
        if !self.entries.contains_key(&index) {
            if self.entries.len() >= ROW_SUMMARY_CACHE_CAPACITY {
                while let Some(oldest) = self.order.pop_front() {
                    if self.entries.remove(&oldest).is_some() {
                        break;
                    }
                }
            }
            let entry = compute();
            self.entries.insert(index, entry);
            self.order.push_back(index);
        }
        self.entries.get(&index).expect("row summary inserted")
    }
}

fn compute_row_summary_entry(
    protocol: &str,
    info: &str,
    captured_len: Option<usize>,
    original_len: u32,
    linktype: Option<u32>,
    raw: Option<&[u8]>,
) -> RowSummaryEntry {
    let mut severity = if protocol.starts_with("Malformed") {
        packet_list::RowSeverity::Error
    } else if captured_len.is_some_and(|cap| cap < original_len as usize) {
        packet_list::RowSeverity::Warn
    } else {
        packet_list::RowSeverity::Normal
    };
    let mut l7_badge = None;
    let mut parts: Vec<String> = Vec::new();
    let mut suppress_raw_fallback = false;

    if matches!(protocol, "TCP" | "UDP") {
        suppress_raw_fallback = true;
        if let (Some(lt), Some(bytes)) = (linktype, raw) {
            if let Some(tp) = protocol_analyzer_core::locate_transport_payload(lt, bytes) {
                let l7 = if !tp.payload.is_empty() {
                    protocol_analyzer_core::l7::inspect_l7_summary(
                        tp.is_tcp,
                        tp.src_port,
                        tp.dst_port,
                        tp.payload,
                    )
                } else {
                    None
                };
                if let Some(ref s) = l7 {
                    l7_badge = Some(s.protocol);
                    if s.is_error {
                        severity = packet_list::RowSeverity::Error;
                    }
                }
                if tp.is_tcp {
                    let flags = tp.tcp_flags.unwrap_or(0);
                    let is_rst = (flags & 0x04) != 0;
                    let is_fin = (flags & 0x01) != 0;
                    if is_rst {
                        severity = packet_list::RowSeverity::Error;
                    } else if tp.tcp_window == Some(0) && !is_fin
                        && severity == packet_list::RowSeverity::Normal
                    {
                        severity = packet_list::RowSeverity::Warn;
                    }
                }
                let tag = crate::live_tail::build_transport_smart_tag(&tp, l7.as_ref());
                if !tag.is_empty() {
                    parts.push(tag);
                }
            } else {
                let cleaned = crate::live_tail::strip_transport_ports_prefix(info);
                if !cleaned.is_empty() {
                    parts.push(cleaned.to_owned());
                }
            }
        } else {
            // Historical paged rows without raw bytes still carry TCP flags and
            // L7 hints in `info`; strip endpoint/port boilerplate and extract badge/severity.
            let stripped = crate::live_tail::strip_transport_ports_prefix(info);
            if stripped.contains("RST") {
                severity = packet_list::RowSeverity::Error;
            } else if (stripped.contains("ZERO-WIN") || stripped.contains("零窗口"))
                && severity == packet_list::RowSeverity::Normal
            {
                severity = packet_list::RowSeverity::Warn;
            }
            let l7_candidate = [
                ("TLS ", protocol_analyzer_core::l7::L7Protocol::Tls),
                ("DNS ", protocol_analyzer_core::l7::L7Protocol::Dns),
                ("mDNS ", protocol_analyzer_core::l7::L7Protocol::Mdns),
                ("HTTP ", protocol_analyzer_core::l7::L7Protocol::Http),
                ("QUIC ", protocol_analyzer_core::l7::L7Protocol::Quic),
                ("DHCPv6 ", protocol_analyzer_core::l7::L7Protocol::Dhcpv6),
                ("DHCP ", protocol_analyzer_core::l7::L7Protocol::Dhcp),
                ("NTPv4 ", protocol_analyzer_core::l7::L7Protocol::Ntp),
                ("NTPv3 ", protocol_analyzer_core::l7::L7Protocol::Ntp),
                ("NTP ", protocol_analyzer_core::l7::L7Protocol::Ntp),
            ]
            .into_iter()
            .find_map(|(prefix, proto)| stripped.contains(prefix).then_some((prefix, proto)));
            if let Some((prefix, proto)) = l7_candidate {
                l7_badge = Some(proto);
                let cleaned = stripped.strip_prefix(prefix).unwrap_or(stripped).trim();
                if !cleaned.is_empty() {
                    parts.push(cleaned.to_owned());
                }
            } else if let Some(bracket) = stripped.find('[') {
                parts.push(stripped[bracket..].trim().to_owned());
            } else if !stripped.is_empty() {
                parts.push(stripped.to_owned());
            } else if protocol == "UDP" {
                let udp_hint = crate::live_tail::udp_port_hint_from_info(info, original_len);
                if !udp_hint.is_empty() {
                    parts.push(udp_hint);
                }
            } else if protocol == "TCP" {
                parts.push(format!("TCP 报文 · {original_len} B"));
            }
        }
    } else if matches!(protocol, "ICMP" | "ICMPv6") {
        suppress_raw_fallback = true;
        let cleaned = crate::live_tail::strip_endpoints_prefix(info);
        if !cleaned.is_empty() {
            parts.push(cleaned.to_owned());
        } else {
            parts.push(format!("{protocol} · {original_len} B"));
        }
        match crate::live_tail::icmp_summary_severity(protocol, info) {
            IcmpSeverity::Error => severity = packet_list::RowSeverity::Error,
            IcmpSeverity::Warn if severity == packet_list::RowSeverity::Normal => {
                severity = packet_list::RowSeverity::Warn;
            }
            _ => {}
        }
    } else if protocol == "ARP" {
        suppress_raw_fallback = true;
        let cleaned = crate::live_tail::clean_arp_summary(info);
        if !cleaned.is_empty() {
            parts.push(cleaned);
        }
    }

    RowSummaryEntry {
        smart_tag: parts.join(" · "),
        l7_badge,
        severity,
        suppress_raw_fallback,
    }
}

fn jump_flash_intensity(
    jump_flash_target: &mut Option<(usize, Instant)>,
    index: usize,
    ctx: &egui::Context,
) -> f32 {
    let Some((target, started)) = *jump_flash_target else {
        return 0.0;
    };
    let elapsed = started.elapsed().as_secs_f32();
    if elapsed >= theme::MOTION_HIGHLIGHT_SECS {
        *jump_flash_target = None;
        return 0.0;
    }
    if target != index {
        return 0.0;
    }
    if reduce_workbench_motion(ctx) {
        return 0.0;
    }
    request_paced_repaint(ctx, 16);
    1.0 - theme::ease_out_cubic(elapsed / theme::MOTION_HIGHLIGHT_SECS)
}

#[derive(PartialEq, Eq)]
struct TimelineTracksFilterKey {
    activity_range_bits: Option<(u64, u64)>,
    apps_enabled: bool,
    processes_enabled: bool,
    show_idle_tracks: bool,
    track_scope: TrackScope,
}

#[derive(Default)]
struct TimelineTracksMemo {
    paged_geometry: std::collections::HashMap<TrackScope, timeline_ui::TimelineProtocolGeometry>,
    paged_bins: std::collections::HashMap<TrackScope, timeline_ui::TimelineProtocolBins>,
    animating: bool,
    visible: bool,
    visibility_pass: Option<u64>,
    settled_height: Option<(u64, f32)>,
    generation: u64,
    section: u32,
    catalog_revision: (u64, usize),
    apps_registered: bool,
    names_here: std::collections::BTreeSet<String>,
    registry: std::collections::BTreeMap<String, u64>,
    memberships: std::collections::BTreeMap<String, Vec<Option<source::AppKey>>>,
    filtered_key: Option<TimelineTracksFilterKey>,
    last_activity_refresh: Option<Instant>,
    application_keys: Vec<Option<source::AppKey>>,
    name_groups: Vec<(String, u64, Vec<Option<source::AppKey>>)>,
    displayed_processes: std::collections::BTreeSet<Option<source::AppKey>>,
}

impl TimelineTracksMemo {
    fn clear(&mut self) {
        let animating = self.animating;
        let visible = self.visible;
        let visibility_pass = self.visibility_pass;
        *self = Self::default();
        self.animating = animating;
        self.visible = visible;
        self.visibility_pass = visibility_pass;
    }
}

struct IndexedLane {
    scope: source::session_worker::PageScope,
    section: u32,
    view: source::session_worker::TrackView,
    geometry: IndexedTrackGeometry,
    recorded_name_cache: Option<RecordedNameCacheKey>,
}
#[cfg(test)]
struct TrackGroup {
    label: String,
    entries: Vec<(usize, f64, String)>,
    density_cache: std::cell::RefCell<Option<((u64, u64, usize), Vec<[u32; 7]>)>>,
    geometry_cache: std::cell::RefCell<Option<(plot_ui::GroupKey, egui::Shape)>>,
}
#[derive(Clone, Copy)]
struct LiveFrame {
    end: Option<f64>,
    horizon: Option<f64>,
    detail_span: f64,
    overview_span: f64,
    overview: navigation::Range,
}

struct DetailPan {
    owner: egui::Id,
    start_x: f32,
    view: navigation::Range,
    moved: bool,
}

#[derive(Clone, Copy)]
enum DetailGesture {
    Zoom {
        fraction: f64,
        factor: f64,
    },
    Pan {
        fraction: f64,
    },
    Drag {
        owner: egui::Id,
        start_x: Option<f32>,
        x: Option<f32>,
        width: f32,
        released: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CustomTrackMenuAction {
    EditConditions(u64),
    Rename(u64),
    Hide(u64),
    Delete(u64),
}

struct TrackAction {
    gesture: Option<DetailGesture>,
    scope: TrackScope,
    clicked: bool,
    frame: Option<usize>,
    paged_hit: Option<crate::local_viewport::LocalNearest>,
    drag_start: Option<f64>,
    drag_time: Option<f64>,
    drag_finished: bool,
    menu_action: Option<CustomTrackMenuAction>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OverviewPart {
    Background,
    Frame,
    Left,
    Right,
}
#[derive(Clone, Copy)]
struct OverviewDrag {
    part: OverviewPart,
    x: f32,
    context: (f64, f64),
    view: (f64, f64),
}

#[derive(Clone, Copy)]
enum TimelinePress {
    Ruler,
    Content(Pos2, (f64, f64)),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InspectorTab {
    Packet,
    Journey,
    Retis,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChartStyle {
    Bars = 0,
    Line = 1,
    Smooth = 2,
}

#[derive(Clone, Copy)]
enum Action {
    Open,
    OpenDropped,
    RetryOpen,
    OpenIndex,
    RecoverIndex,
    OpenIndexWorkbench,
    OpenArchiveCapture,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    OpenManaged,
    Demo,
    Coursework,
    Close,
    Start,
}

/// Identity of the data on the canvas. The next capture interface is independent.
enum ViewedSource {
    Ready,
    File(PathBuf),
    Example(&'static str),
    Capture(String),
    Remote(String),
    Index,
    Evidence(PathBuf),
}

impl ViewedSource {
    fn heading(&self) -> (&'static str, std::borrow::Cow<'_, str>) {
        self.heading_localized(crate::i18n::Language::ZhCn)
    }

    fn heading_localized(
        &self,
        lang: crate::i18n::Language,
    ) -> (&'static str, std::borrow::Cow<'_, str>) {
        match self {
            Self::File(path) | Self::Evidence(path) => {
                let kind = if matches!(self, Self::File(_)) {
                    crate::i18n::t(lang, "Capture File", "抓包文件")
                } else {
                    crate::i18n::t(lang, "Evidence Bundle", "证据包")
                };
                (
                    kind,
                    path.file_name()
                        .unwrap_or(path.as_os_str())
                        .to_string_lossy(),
                )
            }
            Self::Ready => (
                crate::i18n::t(lang, "Local", "本机"),
                crate::i18n::t(lang, "Ready", "等待采集").into(),
            ),
            Self::Example(name) => (
                crate::i18n::t(lang, "Sample", "内置样例"),
                if lang.is_en() {
                    match *name {
                        "演示流量" => "Sample Traffic",
                        "合成流量" => "Synthetic Traffic",
                        "测试数据" => "Test Data",
                        other => other,
                    }
                } else {
                    *name
                }
                .into(),
            ),
            Self::Capture(interface) => (
                crate::i18n::t(lang, "Local Capture", "本机记录"),
                interface.as_str().into(),
            ),
            Self::Remote(interface) => (
                crate::i18n::t(lang, "Remote Capture", "远端记录"),
                interface.as_str().into(),
            ),
            Self::Index => (
                crate::i18n::t(lang, "Indexed Session", "索引会话"),
                crate::i18n::t(lang, "Captured Packets", "实收报文").into(),
            ),
        }
    }
}

enum PagedReportAnalytics {
    Cached(crate::remote::range_view::PagedAnalytics),
    Query(crate::local_viewport::LocalPagedReportHandle),
}

enum AnalysisReport {
    Displayed(String),
    Resident(inspector_ui::MarkdownReport),
    Paged {
        analytics: PagedReportAnalytics,
        source_title: String,
        section_label: String,
        time_range_label: String,
        committed_prefix: u64,
        filter_summary: String,
    },
}

impl AnalysisReport {
    fn render(self) -> Result<String, String> {
        match self {
            Self::Displayed(text)=>Ok(text),
            Self::Resident(report) => Ok(report.render()),
            Self::Paged {
                analytics,
                source_title,
                section_label,
                time_range_label,
                committed_prefix,
                filter_summary,
            } => {
                let analytics = match analytics {
                    PagedReportAnalytics::Cached(analytics) => analytics,
                    PagedReportAnalytics::Query(handle) => handle.query_analytics()?,
                };
                Ok(inspector_ui::build_paged_range_summary_markdown(
                    inspector_ui::PagedRangeSummaryInput {
                        source_title: &source_title,
                        section_label: &section_label,
                        time_range_label: &time_range_label,
                        committed_prefix,
                        filter_summary: &filter_summary,
                        analytics: &analytics,
                    },
                ))
            }
        }
    }
}

#[derive(Clone, Copy)]
struct ReportOrigin {
    workspace_remote: bool,
    session_generation: u64,
    copy_seq: u64,
}

struct ReportJob {
    origin: ReportOrigin,
    destination: Option<PathBuf>,
    receive: std::sync::mpsc::Receiver<Result<String, String>>,
}

#[derive(PartialEq, Eq)]
enum CaptureSaveRevision {
    Resident(u64),
    Paged {
        frames: u64,
        prefix_bytes: Option<u64>,
    },
}

struct CaptureSave {
    generation: u64,
    revision: CaptureSaveRevision,
    destination: PathBuf,
    deferred_action: Option<Action>,
    receive: std::sync::mpsc::Receiver<Result<source::SavedCaptureReceipt, String>>,
}

struct IndexedSaveResult {
    generation: u64,
    destination: PathBuf,
    result: Result<(), String>,
}

#[derive(Clone, Copy)]
enum OpenKind {
    Capture,
    SavedIndex,
    RecoveredIndex,
}

type OpenReply = (u64, PathBuf, OpenKind, Result<OpenedData, String>);

struct OpenIssue {
    path: PathBuf,
    kind: OpenKind,
    message: String,
}

enum OpenedData {
    Capture(Box<Session>),
    Paged(Box<crate::local_viewport::Recording>),
    PagedFallback(Box<Session>, String),
    Index(source::IndexedRecording),
}

enum CaptureBatch {
    #[cfg(any(target_os = "macos", test))]
    Plain(Vec<protocol_analyzer_core::Observation>),
    Evidenced(Vec<protocol_analyzer_core::ObservedFrame>),
}

struct DetailSnapshot {
    generation: u64,
    index: usize,
    protocol: String,
    original_len: u32,
    section: u32,
    relative_time: f64,
    timestamp_ns: Result<Option<i128>, String>,
    linktype: Option<u32>,
    source: String,
    destination: String,
    fields: Result<Vec<source::Field>, String>,
    layers: Vec<protocol_analyzer_core::ProtocolLayer>,
    l7: Option<protocol_analyzer_core::l7::L7Layer>,
    attribution: Option<protocol_analyzer_core::pktap::ProcessAttribution>,
    direction: Option<protocol_analyzer_core::PacketDirection>,
    raw: Result<Vec<u8>, String>,
}
struct NativeProbe {
    started: Instant,
    step: u8,
    busy: bool,
    long: bool,
    cycle: u64,
    appended: usize,
    last_batch: Instant,
    initial_outer: Option<Rect>,
    initial_view: Option<(f64, f64)>,
    initial_selection: Option<(f64, f64)>,
    first_index: usize,
    last_status: String,
}
fn write_probe_ppm(path: &std::path::Path, image: &egui::ColorImage) -> std::io::Result<()> {
    let mut ppm =
        format!("P6\n{} {}\n255\n", image.size[0], image.size[1]).into_bytes();
    for pixel in &image.pixels {
        ppm.extend_from_slice(&pixel.to_array()[..3]);
    }
    std::fs::write(path, ppm)
}

struct Probe {
    path: std::path::PathBuf,
    started: Instant,
    requested: bool,
    detail: bool,
}
impl Analyzer {
    fn paged_track_filter(&self) -> Result<PacketFilterSet,String>{
        let only = |predicate| PacketFilterSet::new(FilterMode::All,vec![FilterCondition{relation:FilterRelation::Is,predicate}]).map_err(|e|e.to_string());
        match &self.track_scope {
            TrackScope::Overall => Ok(PacketFilterSet::default()),
            TrackScope::Custom(id) => self.custom_track(*id).filter(|track|track.visible).map(|t|t.filter.clone()).ok_or_else(||"这条轨道已隐藏".to_owned()),
            TrackScope::App(key) => only(FilterPredicate::Application(key.clone())),
            TrackScope::RecordedName(_,name) => only(FilterPredicate::ProcessName(name.clone())),
        }
    }

    fn local_scope_filters(&self) -> Result<PacketFilterSet, String> {
        Ok(self.paged_track_filter()?.intersect(&self.effective_packet_filters()))
    }

    fn local_facet_base_filters(&self, ctx: &egui::Context) -> Result<PacketFilterSet, String> {
        let base=workbench_integration::protocol_facet_base_filter(ctx,self.session_generation,&self.packet_filters);
        Ok(self.paged_track_filter()?.intersect(&base))
    }

    fn paged_live_follow(&self) -> bool {
        self.follow_live
            && !self.replay_active
            && self.selection.is_none()
            && self
                .viewport_provider
                .as_ref()
                .is_some_and(|p| p.is_appending())
    }

    fn paged_live_preview(&self) -> bool {
        self.paged_live_follow()
            && self.track_scope == TrackScope::Overall
            && !self.has_active_packet_filters()
    }

    fn sync_local_viewport(&mut self, ctx: &egui::Context) {
        let origin = self.clock_origin();
        let replay = self
            .replay_active
            .then(|| capture_clock::relative_ns(origin, self.playhead))
            .flatten();
        let show_all = self.show_all_packets(ctx);
        let filters = self.local_scope_filters();
        let overlay_filter = filters.as_ref().ok().cloned();
        let live_follow = self.paged_live_follow();
        let horizon_ns = live_follow
            .then(|| {
                self.live_horizon_endpoint()
                    .and_then(|horizon| capture_clock::relative_ns(origin, horizon))
            })
            .flatten();
        let overview = self.overview_range();
        let facet_base = self.local_facet_base_filters(ctx);
        let obscured = self.is_window_obscured(ctx);
        let Some(provider) = self
            .viewport_provider
            .as_mut()
            .filter(|provider| provider.is_local())
        else {
            timeline_ui::set_remote_timeline_frame(ctx, None);
            return;
        };
        provider.set_overview_span(overview);
        let filter = provider.local_filter(filters);
        let motion = &mut self.live_list_motion;
        if live_follow {
            let page_filter = if show_all {
                Some(PagedFilter::default())
            } else {
                filter.as_ref().ok().cloned()
            };
            let scope = (provider.local_section(), page_filter);
            if motion
                .paged_scope
                .as_ref()
                .is_some_and(|previous| previous != &scope)
            {
                *motion = LiveListMotionState::default();
                provider.set_detached_browsing(false);
            }
            motion.paged_scope = Some(scope);
        } else if motion.paged_scope.is_some() {
            *motion = LiveListMotionState::default();
            provider.set_detached_browsing(false);
        }
        if !self.replay_active {
            provider.clear_step();
        }
        let exact = provider.exact_step().filter(|point| {
            self.replay_cursor
                .is_some_and(|(_, id)| id as u64 + 1 == point.packet_id)
        });
        let position = replay.map(|ns| (exact.map_or(ns, |point| point.time_ns), exact));
        match filter {
            Ok(filter) => {
                if let Err(error) = provider.sync_scopes_with_replay(
                    self.view,
                    self.selection,
                    filter,
                    position,
                    show_all,
                ) {
                    provider.error = Some(error);
                }
            }
            Err(_) if show_all => {
                if let Err(error) = provider.sync_scopes_with_replay(
                    self.view,
                    None,
                    crate::remote::range_view::Filter::default(),
                    position,
                    true,
                ) {
                    provider.error = Some(error);
                }
            }
            Err(_) => {}
        }
        let facets_visible =
            !obscured && (self.filter_panel_open || self.main_view == MainView::Diagnostics);
        let analytics_visible = !obscured
            && ((self.main_view == MainView::Diagnostics
                && (!provider.supports_review() || self.diagnostics_summary)
                && self.diagnostics_mode != inspector_ui::AnalysisMode::Transactions)
                || (self.filter_panel_open
                    && workbench_integration::local_paged_needs_analytics(
                        ctx,
                        self.session_generation,
                    )));
        let mut facets_sync_ok = true;
        if !obscured
            && (!provider.is_appending()
                || facets_visible
                || provider.protocol_facets_snapshot().0.is_none())
        {
            match provider.local_facet_filter(facet_base) {
                Ok(facet_filter) => {
                    if provider.sync_local_facets(self.selection, facet_filter).is_err() {
                        facets_sync_ok = false;
                    }
                }
                Err(_) => {
                    facets_sync_ok = false;
                }
            }
        }
        if analytics_visible {
            provider.request_local_analytics();
        }
        provider.pause_hidden_summary_wakeups(facets_visible && facets_sync_ok, analytics_visible);
        provider.request_local_packet_count(self.playing);
        if self.main_view != MainView::Packets {
            provider.packet_area = None;
        }
        provider.poll(ctx);
        if let Err(error) = provider.resolve_selected_jump() {
            provider.error = Some(error);
        }
        provider.frame.overview = provider.overview.as_ref().map(|bins| {
            if live_follow {
                if let Some(overlay) = provider.live_tail_overview_overlay_until(bins, horizon_ns) {
                    return overlay;
                }
            }
            bins.clone()
        });
        // Always start from the completed query, even when IPC has already
        // published a preview for this prefix or this is an animation repaint.
        provider.frame.detail = provider.viewport.as_ref().map(|bins| {
            if live_follow {
                if let Some(ref filter) = overlay_filter {
                    let filter_opt = (!filter.is_empty()).then_some(filter);
                    if let Some(overlay) = provider.live_tail_histogram_overlay_until(
                        bins,
                        provider.viewport_through_id,
                        horizon_ns,
                        filter_opt,
                    ) {
                        return overlay;
                    }
                }
            }
            bins.clone()
        });
        if live_follow {
            let overlay = provider
                .frame
                .context_buckets
                .as_ref()
                .and_then(|ctx_bins| provider.live_tail_context_overlay_until(ctx_bins, horizon_ns));
            if let Some(overlay) = overlay {
                provider.frame.context_buckets = Some(overlay);
            }
        }
        timeline_ui::set_remote_timeline_frame(ctx, Some(provider.frame.clone()));
        let nearest = provider.take_local_nearest_result().flatten();
        if let (Some(point), Some(origin)) = (provider.take_step(), origin) {
            if let Ok(index) = usize::try_from(point.packet_id - 1) {
                let seconds = (point.time_ns - origin) as f64 / 1e9;
                self.playhead = seconds;
                self.replay_cursor = Some((seconds, index));
                self.rebuild_filter();
                ctx.request_repaint();
            }
        }
        if let Some(point) = nearest {
            if let Some(index) = point
                .packet_id
                .checked_sub(1)
                .and_then(|id| usize::try_from(id).ok())
            {
                let provider = self.viewport_provider.as_mut().unwrap();
                if let Err(error) = provider.reveal_local_frame(point) {
                    provider.error = Some(error);
                }
                self.playback_list_follow = false;
                self.jump_to_frame(ctx, index, false);
            }
        }
    }

    fn request_local_timeline_jump(
        &mut self,
        ctx: &egui::Context,
        click: crate::local_viewport::LocalNearest,
    ) {
        let filters = self.local_scope_filters();
        if let Some(provider) = self.viewport_provider.as_mut().filter(|p| p.is_local()) {
            if let Ok(filter) = provider.local_filter(filters) {
                if let Err(error) = provider.request_local_nearest(click, filter) {
                    provider.error = Some(error);
                }
                ctx.request_repaint();
            }
        }
    }

    fn timeline_duration(&self) -> f64 {
        self.viewport_provider
            .as_ref()
            .filter(|provider| provider.is_local())
            .map_or_else(|| self.session.duration(), |p| p.bounds.duration_seconds())
    }

    /// Create a separate bounded data provider for the currently selected
    /// remote snapshot. This does not replace or modify the local Session.
    #[cfg(test)]
    fn prepare_viewport_provider(&mut self, remote: &crate::remote::Remote) -> Result<(), String> {
        let (identity, count, connected) = remote.selected_source().ok_or("未选择远端会话")?;
        if !connected || !remote.supports_range_view() {
            return Err("远端按需视窗不可用".into());
        }
        let (first, last) = remote
            .selected_time_bounds()
            .ok_or("远端时间范围尚不可用")?;
        let bounds = crate::remote::shared_view::TimeBounds::new(first, last)?;
        let worker = remote.start_range_view()?;
        if worker.source() != &identity {
            return Err("远端视窗来源已变化".into());
        }
        self.viewport_provider = Some(viewport_provider::ViewportProvider::new(
            worker, bounds, count,
        ));
        Ok(())
    }
    #[cfg(target_os = "macos")]
    fn has_menu_bar_companion(&self) -> bool {
        #[cfg(test)]
        if self.test_menu_bar_companion {
            return true;
        }
        self.capture.companion.is_some()
    }

    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        Self::new_with_mode(cc, false)
    }

    fn new_dormant() -> Self {
        let session = Session::new_live(protocol_analyzer_core::SourceMetadata {
            backend: "远端未选择会话".into(),
            interface: None,
            clock: None,
        })
        .expect("empty remote session is valid");
        let end = session.duration().max(0.001);
        Self {
            remote: crate::remote::Remote::from_config(
                crate::remote::config::RemoteConfig::default(),
            ),
            remote_complete: false,
            remote_header_only: false,
            remote_appending: false,
            remote_base_offset: 0,
            remote_catching_up: false,
            remote_feed_error: None,
            workspace_remote: true,
            viewport_provider: None,
            session,
            markers_ns:Vec::new(),
            viewed_source: ViewedSource::Remote("尚未选择会话".into()),
            view: (0.0, end),
            view_span_draft: None,
            view_span_focus: false,
            view_span_error: false,
            previous_view: None,
            focused_selection: None,
            selection: None,
            drag_start: None,
            drag_handle: None,
            timeline_press: None,
            chart_style: ChartStyle::Smooth,
            inspector_tab: InspectorTab::Packet,
            selected_journey_event: None,
            link_cache: None,
            journey_finder: journey::JourneyFinder::default(),
            detail_snapshot: None,
            session_generation: 1,
            retis: None,
            follow_live: false,
            live_wall_anchor: None,
            last_live_filter_refresh: Instant::now(),
            plot_detail: plot_ui::PlotCache::default(),
            plot_overview: plot_ui::PlotCache::default(),
            plot_context: plot_ui::PlotCache::default(),
            timeline_hover_frac: None,
            topology_hover_frac: None,
            show_settings: false,
            show_comparison_guides: true,
            show_idle_tracks: false,
            index_next_capture: false,
            capture_index_requested: false,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            managed_config: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            pending_managed_open: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            managed_open_scope: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            storage_preferences_path: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            storage_preferences_error: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            storage_draft: crate::recording_storage_view::RecordingStorageDraft::default(),
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            storage_auto_pending_config: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            storage_status: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            storage_preview: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            storage_inspection: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            storage_release_review_rx: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            storage_release_exec_rx: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            storage_reviewed_release: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            storage_release_notice: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            storage_keep_rx: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            storage_keep_target: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            managed_reserved: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            managed_auto_policy: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            managed_finishing: false,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            managed_seal_rx: None,
            live_window_seconds: 30.0,
            last_live_packet_at: None,
            magnetic_live_ready: false,
            magnetic_pan_overscroll: 0.0,
            pending_toast: None,
            command_palette: command_palette::State::default(),
            pending_scroll_to_selected: None,
            jump_flash_target: None,
            row_summary_cache: RowSummaryCache::default(),
            relations_cache: None,
            topology_cache: None,
            paged_map: Default::default(),
            review: Default::default(),
            investigation:Default::default(),
            remote_hydration: RemoteHydrationCache::default(),
            timeline_tracks_memo: TimelineTracksMemo::default(),
            pan_origin: None,
            overview_drag: None,
            overview_context: None,
            live_frame: None,
            track_drag_start: None,
            track_drag_projection: None,
            capture_filter_dirty: false,
            capture_filter_updated: Instant::now(),
            preparation: None,
            prepare_pending: std::collections::VecDeque::new(),
            prepare_outstanding: 0,
            prepare_next: 0,
            prepare_expected: 0,
            capture_finish_pending: None,
            prepare_barrier_required: false,
            #[cfg(target_os = "macos")]
            active_paged_source: None,
            window_hidden_to_tray: false,
            #[cfg(windows)]
            close_cancelled: false,
            local_paged_override: None,
            #[cfg(test)]
            local_cache_root_override: None,
            #[cfg(all(target_os = "macos", test))]
            test_menu_bar_companion: false,
            journey: None,
            journey_rx: None,
            packet_filters: PacketFilterSet::default(),
            main_view: MainView::default(),
            diagnostics_mode: inspector_ui::AnalysisMode::Connections,
            diagnostics_summary: false,
            summary_hover_lock: SummaryHoverLock::default(),
            filter_panel_open: false,
            timeline_tracks_expanded: false,
            packet_quick_search: String::new(),
            packet_quick_search_focus: false,
            live_list_motion: LiveListMotionState::default(),
            pending_open_stream_disclosure: false,
            pending_pinned_filter: None,
            filtered: Vec::new(),
            packet_list_total: 0,
            indexed_filter: None,
            pending_frame_query: None,
            selected: None,
            packet_from_analysis: false,
            selected_field: None,
            drawer_open: false,
            drawer_dismissal: DrawerDismissal::default(),
            drawer_presenter: drawer_presentation::Presenter::default(),
            drawer_alive: false,
            drawer_ready: false,
            drawer_fallback: false,
            inspector_embedded: false,
            inspector_auto_embedded: false,
            inspector_prefer_independent: false,
            viewport_embedded_unsupported: false,
            drawer_initial_size: None,
            initial_placement_pending: true,
            native_probe: None,
            custom_tracks: Vec::new(),
            next_custom_track: 0,
            show_custom_tracks: false,
            renaming_custom_track: None,
            reveal_custom_track: None,
            track_scope: TrackScope::Overall,
            packet_list_request: None,
            #[cfg(test)]
            track_cache: None,
            indexed_catalog: None,
            indexed_lanes: Vec::new(),
            playing: false,
            playback_list_follow: true,
            replay_active: false,
            playhead: end,
            replay_cursor: None,
            last_frame: Instant::now(),
            status: "选择远端会话后显示数据".into(),
            demo_banner_dismissed: true,
            probe: None,
            unsaved: false,
            capture_save: None,
            #[cfg(test)]
            capture_save_gate: None,
            #[cfg(test)]
            capture_save_test_destination: None,
            pending: None,
            pending_dropped_open: None,
            #[cfg(test)]
            save_dialog_intercept: None,
            #[cfg(test)]
            report_export_intercept: None,
            #[cfg(test)]
            report_worker_gate: None,
            analysis_report_jobs: Vec::new(),
            analysis_report_copy_seq: 0,
            open_rx: None,
            opening: Default::default(),
            #[cfg(test)]
            open_test_gate: None,
            open_issue: None,
            file_issue: None,
            opened_index: None,
            indexed_save_rx: None,
            pending_selection_export: None,
            selection_export_rx: None,
            capture: platform::CaptureController::default(),
            capture_session_started: false,
            capture_ingest_failed: false,
        }
    }

    fn new_with_mode(cc: &eframe::CreationContext<'_>, dormant: bool) -> Self {
        if !dormant {
            theme::install(cc);
            if let Ok(value) = std::env::var("PROTOCOL_ANALYZER_PROBE_SCALE") {
                if let Ok(scale) = value.parse::<f32>() {
                    if scale.is_finite() && (0.5..=4.0).contains(&scale) {
                        cc.egui_ctx.set_pixels_per_point(scale);
                    }
                }
            }
            if std::env::var_os("PROTOCOL_ANALYZER_PROBE_PPM").is_some() {
                eprintln!(
                    "heading font {:?}, override {:?}",
                    cc.egui_ctx
                        .style()
                        .text_styles
                        .get(&egui::TextStyle::Heading),
                    cc.egui_ctx.style().override_font_id
                );
            }
        }
        let session = Session::new_live(protocol_analyzer_core::SourceMetadata {
            backend: "workbench".into(),
            interface: None,
            clock: None,
        })
        .expect("empty workbench session");
        let end = 30.0;
        let mut app = Self::new_dormant();
        if !dormant {
            app.remote = crate::remote::Remote::load_initial();
        }
        app.workspace_remote = dormant;
        app.session = session;
        app.viewed_source = ViewedSource::Ready;
        app.view = (0.0, end);
        app.session_generation = 0;
        app.playhead = end;
        app.status.clear();
        app.demo_banner_dismissed = false;
        if dormant {
            return app;
        }
        let preference_id = egui::Id::new("workbench-preferences");
        let settings_probe = std::env::var_os("PROTOCOL_ANALYZER_PROBE_PPM").is_some()
            && std::env::var_os("PROTOCOL_ANALYZER_PROBE_SETTINGS").is_some();
        #[cfg(not(test))]
        let loaded = if settings_probe {
            Ok(None)
        } else {
            workbench_preferences::load_application()
        };
        #[cfg(test)]
        let loaded: std::io::Result<Option<workbench_preferences::WorkbenchPreferences>> = Ok(None);
        let mut preference_load_error = None;
        let (preferences, writable) = match loaded {
            Ok(value) => (value.unwrap_or_default(), !cfg!(test) && !settings_probe),
            Err(error) => {
                preference_load_error = Some(error);
                (Default::default(), false)
            }
        };
        #[cfg(not(test))]
        cc.egui_ctx
            .set_zoom_factor(f32::from(preferences.interface_scale) / 100.0);
        let settings = presentation::load(&cc.egui_ctx, settings_probe || cfg!(test));
        settings.apply(&mut app, &cc.egui_ctx);
        let lang = crate::theme::sync_thread_language(&cc.egui_ctx);
        if let Some(error) = preference_load_error {
            app.status = if lang.is_en() {
                format!("Failed to read workbench settings; original file preserved: {error}")
            } else {
                format!("工作台设置读取失败，已保留原文件：{error}")
            };
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let path = crate::recording_storage_preferences::application_path().ok();
            let loaded = path
                .as_deref()
                .map(crate::recording_storage_preferences::load);
            let (config, error) = match loaded {
                Some(Ok(config)) => (config, None),
                Some(Err(error)) => (
                    None,
                    Some(if lang.is_en() {
                        format!("Unable to read local recording storage settings: {error}")
                    } else {
                        format!("本机录制存储设置无法读取：{error}")
                    }),
                ),
                None => (
                    None,
                    Some(
                        crate::i18n::t(
                            lang,
                            "Local recording storage settings path is unavailable.",
                            "本机录制存储设置路径不可用。",
                        )
                        .into(),
                    ),
                ),
            };
            let mut draft = crate::recording_storage_view::RecordingStorageDraft::default();
            if let Some(config) = &config {
                draft.enabled = true;
                draft.selected_parent = Some(config.selected_parent.clone());
                draft.retain_days_enabled = config.retention.retain_days.is_some();
                draft.retain_days_text = config
                    .retention
                    .retain_days
                    .map_or_else(String::new, |v| v.get().to_string());
                draft.max_bytes_enabled = config.retention.max_bytes.is_some();
                draft.max_gb_text = config.retention.max_bytes.map_or_else(String::new, |v| {
                    format!("{:.3}", v.get() as f64 / 1_000_000_000.0)
                });
                draft.automatic_retention = config.automatic_retention;
            }
            app.managed_config = config.clone();
            app.storage_preferences_path = path;
            app.storage_preferences_error = error;
            app.storage_draft = draft;
            app.storage_inspection = config.map(|config| {
                crate::recording_storage_view::inspect_async(cc.egui_ctx.clone(), config, false)
            });
        }
        app.inspector_embedded = preferences.inspector_embedded;
        app.load_saved_rules(&preferences.rules);
        cc.egui_ctx.data_mut(|data| {
            data.insert_temp(
                preference_id,
                WorkbenchPreferenceState {
                    value: preferences,
                    writable,
                },
            )
        });
        app.rebuild_filter();
        if app.capture.capabilities().available {
            if let Err(error) = app.capture.refresh() {
                app.status = if lang.is_en() {
                    format!(
                        "Unable to list network interfaces: {error}. You can refresh interfaces in Settings > Capture."
                    )
                } else {
                    format!("无法获取网卡：{error}。可在设置的“采集”页刷新网卡。")
                };
            } else if app.capture.interfaces.is_empty() {
                app.status = crate::i18n::t(
                    lang,
                    "No network interfaces found. Check your network connection, then refresh interfaces in Settings > Capture.",
                    "未找到可用网卡。请检查网络连接，再到设置的“采集”页刷新网卡。",
                )
                .into();
            }
        }
        // The screenshot probe supplies its own deterministic dataset below.
        // Do not let a startup import race that probe and replace its state.
        // Unit tests pass explicit startup arguments to this same helper; the
        // test runner's own command-line flags are not capture paths.
        #[cfg(not(test))]
        if std::env::var_os("PROTOCOL_ANALYZER_PROBE_PPM").is_none()
            && std::env::var_os("PROTOCOL_ANALYZER_PROBE_MEMORY_MODE").is_none()
        {
            if std::env::var_os("PROTOCOL_ANALYZER_NATIVE_PROBE").is_some() {
                // This opt-in renderer diagnostic configures selections from
                // the supplied file during construction, so retain its old
                // synchronous setup instead of racing that configuration.
                if let Some(path) = startup_capture_path(std::env::args_os().skip(1)) {
                    match source::open(&path) {
                        Ok(session) => app.load_file(session, path),
                        Err(error) => app.report_open_issue(path, OpenKind::Capture, error),
                    }
                }
            } else {
                app.start_startup_capture(std::env::args_os().skip(1), &cc.egui_ctx);
            }
        }
        // Explicitly opted-in diagnostic: synthetic state, a renderer screenshot, then exit.
        if let Some(path) = std::env::var_os("PROTOCOL_ANALYZER_PROBE_PPM")
            .filter(|_| std::env::var_os("PROTOCOL_ANALYZER_PROBE_MEMORY_MODE").is_none())
        {
            if std::env::var_os("PROTOCOL_ANALYZER_PROBE_REMOTE").is_some() {
                app.remote.open = true;
            }
            app.show_settings = settings_probe;
            if settings_probe {
                let topic = match std::env::var("PROTOCOL_ANALYZER_PROBE_SETTINGS").as_deref() {
                    Ok("recording") => settings::Topic::Recording,
                    Ok("remote") => settings::Topic::Remote,
                    // Legacy probe topics ("timeline", "diagnostics", "appearance") live under General.
                    _ => settings::Topic::General,
                };
                cc.egui_ctx
                    .data_mut(|data| data.insert_temp(egui::Id::new("settings-topic"), topic));
            }
            let scenario=std::env::var("PROTOCOL_ANALYZER_PROBE_MODE").unwrap_or_default();
            let fixture = std::env::var_os("PROTOCOL_ANALYZER_PROBE_FIXTURE").map(PathBuf::from);
            let is_fixture=fixture.is_some();
            if scenario == "idle" {
                // Keep the real initial state, including an empty data store.
            } else if let Some(input)=fixture {
                if scenario.contains("paged"){
                    #[cfg(feature = "qa-resident")]
                    if scenario == "replace-paged" {
                        app.load_source(
                            source::sample(), "演示数据".into(), ViewedSource::Example("演示流量"),
                        );
                    }
                    app.local_paged_override=Some(true);
                    app.start_open(input,OpenKind::Capture,&cc.egui_ctx);
                }else{
                    let session=source::open(&input).expect("screenshot capture must open");
                    app.load_file(session,input);
                }
            } else {
                app.load_source(
                    source::sample(),
                    "演示数据".into(),
                    ViewedSource::Example("演示流量"),
                );
            }
            if !is_fixture && scenario!="idle" {
                app.packet_filters = PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::Is,
                        predicate: FilterPredicate::TextContains("udp".into()),
                    }],
                )
                .expect("fixed probe filter");
                app.selection = Some((1.0, 5.0));
                app.replay_active = true;
                app.playhead = 3.0;
                app.playing = true;
                app.selected = Some(10);
            }
            app.drawer_open = std::env::var_os("PROTOCOL_ANALYZER_PROBE_DRAWER").is_some();
            let detail_probe = std::env::var_os("PROTOCOL_ANALYZER_PROBE_DETAIL").is_some();
            if is_fixture && app.drawer_open && detail_probe {
                app.selected = (0..app.session.packets.len()).find(|&index| {
                    app.session
                        .attribution(index)
                        .and_then(|a| a.process)
                        .is_some()
                });
            }
            if std::env::var_os("PROTOCOL_ANALYZER_PROBE_COMPARISON").is_some() {
                let address = if is_fixture {
                    "192.0.2.10"
                } else {
                    "192.0.2.2"
                };
                let filter = PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::Is,
                        predicate: FilterPredicate::Address {
                            direction: source::AddressDirection::Either,
                            matcher: address.parse().expect("probe IP"),
                        },
                    }],
                )
                .expect("fixed probe condition");
                app.add_custom_track(format!("{address} · 任一"), filter);
            }
            app.selected_field = app
                .selected
                .and_then(|i| app.session.fields(i).ok())
                .and_then(|fields| fields.first().map(|f| (f.offset, f.len)));
            app.rebuild_filter();
            if std::env::var_os("PROTOCOL_ANALYZER_PROBE_JOURNEY").is_some() {
                match journey::run() {
                    Ok(journey) => {
                        app.journey = Some(journey);
                        app.selected_journey_event = Some(0);
                        app.inspector_tab = InspectorTab::Journey;
                    }
                    Err(error) => app.status = format!("Journey probe failed: {error}"),
                }
            }
            app.probe = Some(Probe {
                path: path.into(),
                started: Instant::now(),
                requested: false,
                detail: detail_probe,
            });
        }
        if let Some(mode) = std::env::var_os("PROTOCOL_ANALYZER_NATIVE_PROBE")
            .filter(|_| std::env::var_os("PROTOCOL_ANALYZER_PROBE_MEMORY_MODE").is_none())
        {
            let long = mode == "busy500k";
            let busy = mode == "busy" || long;
            if busy {
                let frame = source::sample().raw(0).expect("probe sample bytes");
                let source = protocol_analyzer_core::SourceMetadata {
                    backend: "synthetic-probe".into(),
                    interface: None,
                    clock: Some("synthetic".into()),
                };
                if let Ok(mut session) = Session::new_live(source) {
                    let count = if long { 500_000u64 } else { 4096u64 };
                    let started = Instant::now();
                    let mut ok = true;
                    for base in (0..count).step_by(4096) {
                        let limit = (base + 4096).min(count);
                        let observations = (base..limit)
                            .map(|i| protocol_analyzer_core::Observation {
                                timestamp_ticks: Some(i * 1000),
                                ticks_per_second: Some(1_000_000),
                                timestamp_offset_seconds: Some(0),
                                interface_id: 0,
                                section: 0,
                                linktype: 1,
                                original_len: frame.len() as u32,
                                data: frame.clone(),
                            })
                            .collect();
                        if let Err(error) = session.append_live(observations) {
                            eprintln!("NATIVE_PROBE preload failed: {error}");
                            ok = false;
                            break;
                        }
                    }
                    eprintln!(
                        "NATIVE_PROBE preload frames={} elapsed_ms={} synthetic=true",
                        session.packets.len(),
                        started.elapsed().as_millis()
                    );
                    if ok {
                        app.load_source(
                            session,
                            "合成繁忙视图 · 未采集网络".into(),
                            ViewedSource::Example("合成流量"),
                        );
                        app.follow_latest();
                    }
                }
            }
            let end = app.session.duration();
            app.selection = Some(if busy {
                (end - 5.0, end - 1.0)
            } else {
                (1.0, 5.0)
            });
            app.rebuild_filter();
            let first_index = if busy {
                app.session.packets.len().saturating_sub(3000)
            } else {
                10.min(app.session.packets.len().saturating_sub(2))
            };
            app.native_probe = Some(NativeProbe {
                started: Instant::now(),
                step: 0,
                busy,
                long,
                cycle: 0,
                appended: 0,
                last_batch: Instant::now(),
                initial_outer: None,
                initial_view: None,
                initial_selection: None,
                first_index,
                last_status: String::new(),
            });
        }
        if std::env::var_os("PROTOCOL_ANALYZER_PROBE_DENIED").is_some() {
            app.capture.permission_denied = true;
            app.status = "模拟无采集权限；可打开 PCAP 文件，程序不会自动申请管理员权限。".into();
        }
        app
    }
    #[cfg(test)]
    fn load(&mut self, session: Session, status: String) {
        self.load_source(session, status, ViewedSource::Example("测试数据"));
    }
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn workbench_preferences_writable(&self, ctx: &egui::Context) -> bool {
        let id = egui::Id::new(if self.workspace_remote {
            "remote-workbench-preferences"
        } else {
            "workbench-preferences"
        });
        ctx.data(|data| data.get_temp::<WorkbenchPreferenceState>(id))
            .is_some_and(|state| state.writable)
    }

    fn sync_workbench_preferences(&mut self, ctx: &egui::Context) {
        let id = egui::Id::new(if self.workspace_remote {
            "remote-workbench-preferences"
        } else {
            "workbench-preferences"
        });
        let fp_id = id.with("fp");
        let fp = {
            use std::fmt::Write;
            use std::hash::{Hash, Hasher};
            struct HashWriter(std::collections::hash_map::DefaultHasher);
            impl Write for HashWriter {
                fn write_str(&mut self, s: &str) -> std::fmt::Result {
                    self.0.write(s.as_bytes());
                    Ok(())
                }
            }
            let mut w = HashWriter(std::collections::hash_map::DefaultHasher::new());
            self.inspector_embedded.hash(&mut w.0);
            self.custom_tracks.len().hash(&mut w.0);
            for track in &self.custom_tracks {
                track.visible.hash(&mut w.0);
                track.pin_to_status_bar.hash(&mut w.0);
                track.custom_name.hash(&mut w.0);
                let _ = write!(w, "{:?}", track.filter);
            }
            w.0.finish()
        };
        if ctx.data(|data| data.get_temp::<u64>(fp_id)) == Some(fp) {
            return;
        }
        let Some(mut state) = ctx.data(|data| data.get_temp::<WorkbenchPreferenceState>(id)) else {
            return;
        };
        if !state.writable {
            return;
        }
        let mut next = state.value.clone();
        self.merge_portable_preferences(&mut next);
        if next != state.value {
            let path = if self.workspace_remote {
                workbench_preferences::remote_application_path()
            } else {
                workbench_preferences::application_path()
            };
            match path.and_then(|path| workbench_preferences::store(&path, &next)) {
                Ok(()) => state.value = next,
                Err(error) => {
                    state.writable = false;
                    self.status = if crate::i18n::is_en(ctx) {
                        format!("Workbench settings not saved: {error}")
                    } else {
                        format!("工作台设置未保存：{error}")
                    };
                }
            }
            ctx.data_mut(|data| data.insert_temp(id, state));
        }
        ctx.data_mut(|data| data.insert_temp(fp_id, fp));
    }

    fn merge_portable_preferences(&self, next: &mut workbench_preferences::WorkbenchPreferences) {
        next.inspector_embedded = self.inspector_embedded;
        // Recording-bound rules require a verified stable recording identity.
        // Keep any such saved rules intact instead of rebinding them by path.
        let rules = &mut next.rules;
        rules.retain(|rule| !matches!(rule.scope, workbench_preferences::RuleScope::Portable));
        for track in &self.custom_tracks {
            let bound = recording_bound_filter(&track.filter);
            if !bound && !track.filter.is_empty() {
                rules.push(workbench_preferences::SavedRule {
                    name: track.custom_name.clone().unwrap_or_default(),
                    filter: track.filter.clone(),
                    visible: track.visible,
                    pin_to_status_bar: track.pin_to_status_bar,
                    scope: workbench_preferences::RuleScope::Portable,
                    auto_named: Some(track.custom_name.is_none()),
                });
            }
        }
    }

    fn load_file(&mut self, session: Session, path: PathBuf) {
        let count = theme::grouped_u64(session.packets.len() as u64);
        let status = if crate::theme::thread_language().is_en() {
            format!("Opened capture file with {count} packets.")
        } else {
            format!("已打开抓包文件，共 {count} 条报文。")
        };
        self.load_source(session, status, ViewedSource::File(path));
    }

    pub(super) fn close_local_paged_readers(&mut self) {
        self.paged_map.shutdown();
        self.review.shutdown();
        self.investigation.shutdown();
        #[cfg(target_os = "macos")]
        {
            self.active_paged_source = None;
        }
        if let Some(provider) = self
            .viewport_provider
            .as_mut()
            .filter(|p| p.is_local())
        {
            provider.join_local_worker();
            self.viewport_provider = None;
        }
    }

    fn load_source(&mut self, mut session: Session, status: String, source: ViewedSource) {
        #[cfg(target_os = "macos")]
        let forget_session = self
            .viewport_provider
            .as_ref()
            .filter(|provider| provider.is_active_recording())
            .map(|provider| provider.source.session.clone());
        self.close_local_paged_readers();
        #[cfg(target_os = "macos")]
        if let Some(session_id) = forget_session {
            if self.selection_export_rx.is_none() && self.analysis_report_jobs.is_empty() {
                if let Some(client) = self
                    .capture
                    .companion
                    .as_mut()
                    .filter(|c| !c.phase().active() && c.session() == Some(session_id.as_str()))
                {
                    let _ = client.forget(session_id);
                }
            }
        }
        self.remote_complete = false;
        self.remote_header_only = false;
        self.remote_base_offset = 0;
        self.remote_catching_up = false;
        self.remote_hydration = RemoteHydrationCache::default();
        self.markers_ns=match &source {
            ViewedSource::File(path)=>bookmarks::open(path, &mut session),
            _=>Vec::new(),
        };
        self.viewed_source = source;
        self.open_issue = None;
        self.file_issue = None;
        self.pending_frame_query = None;
        self.pending_selection_export = None;
        self.opened_index = None;
        self.session = session;
        self.session_generation = self.session_generation.wrapping_add(2);
        self.unsaved = false;
        let end = self.session.duration().max(0.001);
        self.view = (0.0, end);
        self.view_span_draft = None;
        self.view_span_focus = false;
        self.view_span_error = false;
        self.previous_view = None;
        self.focused_selection = None;
        self.selection = None;
        self.selected = None;
        self.detail_snapshot = None;
        self.packet_from_analysis = false;
        self.selected_field = None;
        #[cfg(test)]
        {
            self.track_cache = None;
        }
        self.indexed_catalog = None;
        self.indexed_lanes.clear();
        self.show_custom_tracks = false;
        self.renaming_custom_track = None;
        self.reveal_custom_track = None;
        // Interface and section identifiers belong to a particular capture.
        self.custom_tracks
            .retain(|track| track.flow_key.is_none() && !recording_bound_filter(&track.filter));
        for track in self.custom_tracks.iter().filter(|track| track.visible) {
            self.session
                .set_custom_track(track.id, track.filter.clone());
        }
        self.track_scope = TrackScope::Overall;
        self.packet_list_request = None;
        self.packet_filters = PacketFilterSet::default();
        self.packet_quick_search.clear();
        self.packet_quick_search_focus = false;
        self.live_list_motion = LiveListMotionState::default();
        self.last_live_packet_at = None;
        self.magnetic_live_ready = false;
        self.magnetic_pan_overscroll = 0.0;
        self.pending_scroll_to_selected = None;
        self.jump_flash_target = None;
        self.row_summary_cache.clear();
        self.relations_cache = None;
        self.topology_cache = None;
        self.paged_map=Default::default();
        self.review=Default::default();
        self.diagnostics_summary=false;
        self.summary_hover_lock.clear();
        self.investigation=Default::default();
        self.plot_context = plot_ui::PlotCache::default();
        self.timeline_hover_frac = None;
        self.topology_hover_frac = None;
        self.timeline_tracks_memo.clear();
        self.pending_open_stream_disclosure = false;
        self.pending_pinned_filter = None;
        self.drawer_open = false;
        self.drawer_dismissal = DrawerDismissal::default();
        self.link_cache = None;
        self.journey_finder.reset();
        self.playing = false;
        self.replay_active = false;
        self.playback_list_follow = true;
        self.timeline_press = None;
        self.drag_start = None;
        self.drag_handle = None;
        self.follow_live = false;
        self.live_wall_anchor = None;
        self.pan_origin = None;
        self.overview_context = None;
        self.live_frame = None;
        self.overview_drag = None;
        self.track_drag_start = None;
        self.track_drag_projection = None;
        self.playhead = end;
        self.replay_cursor = None;
        self.status = status;
        self.rebuild_filter();
    }
    fn request_action(&mut self, action: Action, ctx: &egui::Context) {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if matches!(action, Action::Start) && self.storage_preferences_error.is_some() {
            self.status = "本机录制存储设置无法读取。请在设置中重新选择位置并应用，或应用关闭长期保存后再开始采集。".into();
            return;
        }
        if self.pending.is_some() || self.capture_save.is_some() {
            return;
        }
        if self.capture_busy() {
            self.status = "请先停止采集并等待数据处理完成。".into();
            return;
        }
        if self.indexed_save_rx.is_some() {
            self.status = "正在保存索引会话，请稍候。".into();
            return;
        }
        if self.selection_export_rx.is_some() {
            self.status = "正在导出选区，请稍候。".into();
            return;
        }
        if !self.analysis_report_jobs.is_empty() {
            self.status = "正在生成分析报告，请稍候。".into();
            return;
        }
        if self.open_rx.is_some() && !matches!(action, Action::Close) {
            self.status = "正在打开抓包文件，请稍候。".into();
            return;
        }
        if self.unsaved {
            self.pending = Some(action);
        } else {
            self.execute_action(action, ctx);
        }
    }
    fn execute_action(&mut self, action: Action, ctx: &egui::Context) {
        if self.capture_save.is_some()
            || self.selection_export_rx.is_some()
            || !self.analysis_report_jobs.is_empty()
        {
            return;
        }
        match action {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            Action::OpenManaged => {
                if let Some((id, directory, parent)) = self.pending_managed_open.take() {
                    if self.storage_preferences_error.is_some()
                        || self
                            .managed_config
                            .as_ref()
                            .map(|config| &config.selected_parent)
                            != Some(&parent)
                    {
                        self.status = "录制保存位置已改变，请刷新列表后重试。".into();
                    } else {
                        self.start_open_checked(
                            directory,
                            OpenKind::SavedIndex,
                            ctx,
                            Some((parent, id)),
                            None,
                        );
                    }
                }
            }
            Action::OpenDropped => {
                if let Some(path) = self.pending_dropped_open.take() {
                    self.start_open(path, OpenKind::Capture, ctx);
                }
            }
            Action::RetryOpen => {
                if let Some(issue) = self.open_issue.take() {
                    self.start_open(issue.path, issue.kind, ctx);
                }
            }
            Action::Open | Action::OpenIndex | Action::RecoverIndex => {
                let lang = crate::i18n::current(ctx);
                let dialog = rfd::FileDialog::new();
                let (kind, path) = match action {
                    Action::OpenIndex => (
                        OpenKind::SavedIndex,
                        dialog
                            .set_title(crate::i18n::t(
                                lang,
                                "Open Indexed Session Folder",
                                "打开索引会话目录",
                            ))
                            .pick_folder(),
                    ),
                    Action::RecoverIndex => (
                        OpenKind::RecoveredIndex,
                        dialog
                            .set_title(crate::i18n::t(
                                lang,
                                "Choose Indexed Cache Folder to Recover",
                                "选择要恢复的索引缓存目录",
                            ))
                            .set_directory(std::env::temp_dir())
                            .pick_folder(),
                    ),
                    _ => {
                        #[cfg(target_os = "macos")]
                        let picked = dialog
                            .set_title(crate::i18n::t(
                                lang,
                                "Open Capture File (.pcap / .pcapng)",
                                "打开抓包文件（.pcap / .pcapng）",
                            ))
                            .pick_file();
                        #[cfg(not(target_os = "macos"))]
                        let picked = dialog
                            .set_title(crate::i18n::t(lang, "Open Capture File", "打开抓包文件"))
                            .add_filter(
                                crate::i18n::t(lang, "Capture Files", "抓包文件"),
                                &["pcap", "pcapng"],
                            )
                            .pick_file();
                        (OpenKind::Capture, picked)
                    }
                };
                if let Some(path) = path {
                    self.start_open(path, kind, ctx);
                }
            }
            Action::OpenIndexWorkbench => {
                if let Some(mut archive) = self.opened_index.take() {
                    self.load_source(
                        source::sample(),
                        "按实收顺序分页查看".into(),
                        ViewedSource::Index,
                    );
                    self.plot_detail = plot_ui::PlotCache::default();
                    self.plot_overview = plot_ui::PlotCache::default();
                    self.detail_snapshot = None;
                    self.filtered.shrink_to_fit();
                    archive.workbench = true;
                    self.opened_index = Some(archive);
                }
            }
            Action::OpenArchiveCapture => {
                if let Some((path, owner)) = self
                    .opened_index
                    .as_ref()
                    .and_then(IndexedArchive::capture_with_owner)
                {
                    self.start_open_checked(path, OpenKind::Capture, ctx, None, Some(owner));
                }
            }
            Action::Demo => {
                self.demo_banner_dismissed = false;
                self.load_source(
                    source::sample(),
                    "演示数据".into(),
                    ViewedSource::Example("演示流量"),
                );
            }
            Action::Coursework => {
                match protocol_analyzer_core::Capture::from_bytes(
                    include_bytes!("../../../fixtures/coursework_attribution.pcapng").to_vec(),
                ) {
                    Ok(capture) => self.load_source(
                        source::from_capture(capture),
                        "已载入 7 条合成报文。".into(),
                        ViewedSource::Example("课程报文"),
                    ),
                    Err(error) => self.status = format!("课程样例无法打开：{error}"),
                }
            }
            Action::Start => {
                self.capture.permission_banner_dismissed = false;
                self.capture_index_requested = self.index_next_capture;
                self.capture_session_started = false;
                self.capture_ingest_failed = false;
                self.preparation = None;
                self.prepare_next = 0;
                self.prepare_expected = 0;
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                {
                    self.managed_auto_policy = None;
                }
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                let managed_start = self.managed_config.as_ref().map(|config| {
                    #[cfg(target_os="macos")]
                    if self.capture.process_capture {
                        if let Some(client)=self.capture.companion.as_mut(){
                            return client.start_in(self.capture.interface.clone(),self.capture.filter.clone(),Some(config.selected_parent.clone()));
                        }
                    }
                    self.capture_index_requested = true;
                    self.capture
                        .start_managed(config)
                        .map(|(reserved, status)| {
                            let retain_seconds = config
                                .retention
                                .retain_days
                                .map(|days| u64::from(days.get()).saturating_mul(86_400));
                            self.managed_auto_policy = Some(ManagedAutoPolicySnapshot {
                                parent: config.selected_parent.clone(),
                                policy: crate::recording_library::auto::AutoPolicy {
                                    automatic: if config.automatic_retention {
                                        crate::recording_library::auto::AutomaticRetention::AfterSuccessfulSeal
                                    } else {
                                        crate::recording_library::auto::AutomaticRetention::Off
                                    },
                                    retain_seconds,
                                    max_recognized_bytes: config.retention.max_bytes.map(|v| v.get()),
                                    max_records: 16,
                                },
                            });
                            self.managed_reserved = Some(reserved);
                            status
                        })
                });
                #[cfg(not(any(target_os = "macos", target_os = "linux")))]
                let managed_start: Option<Result<String, String>> = None;
                let result = if let Some(result) = managed_start {
                    result
                } else if self.capture.process_capture {
                    #[cfg(target_os = "macos")]
                    if self.capture.companion.is_some()||crate::local_viewport::paged_capture_enabled() {
                        let result = self.capture.start_pktap_temporary(true);
                        if result.is_ok() {
                            self.active_paged_source = self.capture.paged_source();
                        }
                        result
                    } else {
                        self.capture.start_pktap()
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        self.capture.start(true)
                    }
                } else {
                    self.capture.start(true)
                };
                self.status = match result {
                    Ok(status) => format!("{status}；当前显示原有数据。"),
                    Err(error) => format!("采集未启动：{error}；原有数据保留。"),
                };
            }
            Action::Close => {
                #[cfg(target_os = "macos")]
                {
                    let close_target = self
                        .viewport_provider
                        .as_ref()
                        .filter(|p| p.is_active_recording())
                        .and_then(|p| {
                            self.capture
                                .companion
                                .as_ref()
                                .filter(|v| {
                                    !v.detached() && v.session() == Some(p.source.session.as_str())
                                })
                                .map(|v| (p.source.session.clone(), v.phase().active()))
                        });
                    if let Some((session, phase_active)) = close_target {
                        if phase_active {
                            self.status = "录制已更改，请重试。".into();
                            return;
                        }
                        self.close_local_paged_readers();
                        if let Some(client) = self.capture.companion.as_mut() {
                            // Do not close the socket before the owner confirms discard.
                            if let Err(reason) = client.close_stopped(session) {
                                self.status = reason;
                            }
                        }
                        return;
                    }
                    let settings = presentation::current(ctx);
                    if !self.remote.has_pending_download()
                        && self.remote.background_recording_known().is_none()
                        && (!settings.show_menu_bar
                            || settings.idle_close == presentation::IdleClose::QuitApp)
                    {
                        if let Some(client) = self
                            .capture
                            .companion
                            .as_mut()
                            .filter(|v| !v.detached() && !v.phase().active())
                        {
                            let _ = client.request_quit();
                        }
                    }
                }
                self.close_local_paged_readers();
                self.drawer_presenter.shutdown();
                self.drawer_alive = false;
                self.drawer_open = false;
                self.unsaved = false;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }
    fn can_save_remote_capture(&self) -> bool {
        !self.remote_header_only
            && (self
                .viewport_provider
                .as_ref()
                .and_then(viewport_provider::ViewportProvider::local_save_name)
                .is_some()
                || (matches!(
                    self.viewed_source,
                    ViewedSource::File(_) | ViewedSource::Evidence(_)
                ) && self.session.format() != "live"))
    }

    fn can_start_capture_save(&self) -> bool {
        self.capture_save.is_none()
            && self.open_rx.is_none()
            && self.indexed_save_rx.is_none()
            && !self
                .opened_index
                .as_ref()
                .is_some_and(|index| index.workbench)
            && (!self.capture_busy()
                || self.capture_session_started
                || self
                    .viewport_provider
                    .as_ref()
                    .is_some_and(|p| p.is_active_recording()))
    }

    fn save_dialog(&mut self, ctx: &egui::Context, deferred_action: Option<Action>) -> bool {
        if !self.can_start_capture_save() || (self.pending.is_some() && deferred_action.is_none()) {
            return false;
        }
        if self.remote_header_only {
            self.status = REMOTE_HEADER_ONLY_HINT.into();
            return false;
        }
        if self.workspace_remote && !self.can_save_remote_capture() {
            self.status = "点左上角的会话名称保存整次录制，或查看已封存片段。".into();
            return false;
        }
        #[cfg(test)]
        if let Some(count) = self.save_dialog_intercept.as_mut() {
            *count += 1;
            return false;
        }
        #[cfg(test)]
        if let Some(path) = self.capture_save_test_destination.take() {
            return self.start_capture_save(path, deferred_action, ctx);
        }
        let local_save_name = self
            .viewport_provider
            .as_ref()
            .filter(|p| p.is_local())
            .and_then(viewport_provider::ViewportProvider::local_save_name);
        let Some(path) = rfd::FileDialog::new()
            .set_file_name(local_save_name.unwrap_or_else(|| {
                if matches!(self.session.format(), "pcapng" | "live") {
                    "capture.pcapng"
                } else {
                    "capture.pcap"
                }
            }))
            .save_file()
        else {
            return false;
        };
        self.start_capture_save(path, deferred_action, ctx)
    }

    fn capture_save_revision(&self) -> CaptureSaveRevision {
        match self.viewport_provider.as_ref().filter(|p| p.is_local()) {
            Some(provider) => CaptureSaveRevision::Paged {
                frames: provider.through_id,
                prefix_bytes: provider.active_prefix_bytes(),
            },
            None => CaptureSaveRevision::Resident(self.session.save_content_version()),
        }
    }

    fn start_capture_save(
        &mut self,
        destination: PathBuf,
        deferred_action: Option<Action>,
        ctx: &egui::Context,
    ) -> bool {
        if !self.can_start_capture_save() {
            return false;
        }
        enum PreparedSave {
            Resident(source::SessionSaveJob),
            Paged(crate::local_viewport::PagedSaveJob),
        }
        let prepared = match self.viewport_provider.as_ref().filter(|p| p.is_local()) {
            Some(provider) => provider
                .prepare_local_background_save()
                .map(PreparedSave::Paged),
            None => self
                .session
                .prepare_background_save()
                .map(PreparedSave::Resident),
        };
        let job = match prepared {
            Ok(job) => job,
            Err(error) => {
                self.report_capture_save_issue(&destination, error);
                return false;
            }
        };
        let revision = match &job {
            PreparedSave::Resident(job) => CaptureSaveRevision::Resident(job.content_version),
            PreparedSave::Paged(_) => self.capture_save_revision(),
        };
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let path = destination.clone();
        let marks = self.markers_ns.clone();
        let kernel_dropped = match &job {
            // Only a sealed raw copy can need an external counter. Generated
            // PCAPNG already carries the capture totals in its session block.
            _ if self.capture_busy() => None,
            PreparedSave::Resident(job) if job.encodes_capture_statistics() => None,
            _ => self.session.companion_kernel_counter(
                matches!(self.viewed_source, ViewedSource::Capture(_)),
            ),
        };
        let wake = ctx.clone();
        #[cfg(test)]
        let gate = self.capture_save_gate.take();
        match std::thread::Builder::new()
            .name("save-capture".into())
            .spawn(move || {
                let reply = WakeOnWorkerExit {
                    sender: Some(send),
                    wake,
                };
                #[cfg(test)]
                if let Some(gate) = gate {
                    let _ = gate.recv_timeout(Duration::from_secs(10));
                }
                let result = match job {
                    PreparedSave::Resident(job) => source::execute_session_save_job(job, &path),
                    PreparedSave::Paged(job) => {
                        crate::local_viewport::execute_paged_save_job(job, &path)
                    }
                };
                let result = result.and_then(|receipt| {
                    crate::recording_marks::save_as(
                        &receipt.path,
                        receipt.bytes,
                        &marks,
                        kernel_dropped,
                    )
                    .map_err(|e| format!("原始抓包已写入，标记或采集统计未保存。{e}"))?;
                    Ok(receipt)
                });
                let _ = reply.sender.as_ref().unwrap().send(result);
            }) {
            Ok(_) => {
                self.capture_save = Some(CaptureSave {
                    generation: self.session_generation,
                    revision,
                    destination,
                    deferred_action,
                    receive,
                });
                ctx.request_repaint();
                true
            }
            Err(error) => {
                self.report_capture_save_issue(&destination, error.to_string());
                false
            }
        }
    }

    fn cancel_pending_action(&mut self) {
        #[cfg(windows)]
        if matches!(self.pending, Some(Action::Close)) {
            self.close_cancelled = true;
        }
        self.pending = None;
        self.pending_dropped_open = None;
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.pending_managed_open = None;
        }
    }

    #[cfg(windows)]
    fn take_close_cancelled(&mut self) -> bool {
        std::mem::take(&mut self.close_cancelled)
    }

    fn report_capture_save_issue(&mut self, destination: &Path, error: String) {
        self.cancel_pending_action();
        self.report_file_issue_with_guidance(
            "无法保存抓包文件",
            destination,
            error,
            Some("请检查目标位置的写入权限和剩余空间，或选择新文件后重试。"),
        );
    }

    fn poll_capture_save(&mut self, ctx: &egui::Context) {
        use std::sync::mpsc::TryRecvError;
        let Some(job) = &self.capture_save else {
            return;
        };
        let result = match job.receive.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("抓包保存任务意外结束。".into()),
        };
        let job = self.capture_save.take().unwrap();
        match result {
            Ok(receipt) => {
                if self
                    .file_issue
                    .as_ref()
                    .is_some_and(|issue| issue.title == "无法保存抓包文件")
                {
                    self.file_issue = None;
                }
                self.status = format!("已保存完整抓包至 {}", receipt.path.display());
                let name = receipt.path.file_name().unwrap_or(receipt.path.as_os_str());
                theme::push_toast(
                    ctx,
                    theme::ToastKind::Success,
                    format!("已保存抓包：{}", name.to_string_lossy()),
                );
                if job.generation != self.session_generation {
                    return;
                }
                // A pending stop can still change resident metadata after publication.
                let awaiting_stop = matches!(job.revision, CaptureSaveRevision::Resident(_))
                    && job.deferred_action.is_some()
                    && self.capture_busy();
                if !awaiting_stop && job.revision == self.capture_save_revision() {
                    #[cfg(target_os="macos")]
                    if let Some(provider)=self.viewport_provider.as_ref().filter(|p|p.is_active_recording()&&!p.is_appending()){
                        if let Some(client)=self.capture.companion.as_ref().filter(|v|v.session()==Some(provider.source.session.as_str())){
                            if let Err(e)=client.copied(provider.source.session.clone(),provider.through_id,receipt.bytes,receipt.path.clone()){
                                self.status=format!("已另存抓包，菜单栏未收到保存结果。{e}");
                            }
                        }
                    }
                    self.unsaved = false;
                    if let Some(action) = job.deferred_action {
                        self.execute_action(action, ctx);
                    }
                } else if let Some(action) = job.deferred_action {
                    #[cfg(windows)]
                    if matches!(action, Action::Close) {
                        self.close_cancelled = true;
                    }
                    #[cfg(not(windows))]
                    let _ = action;
                    self.cancel_pending_action();
                }
            }
            Err(error) => {
                #[cfg(windows)]
                if matches!(job.deferred_action, Some(Action::Close)) {
                    self.close_cancelled = true;
                }
                self.report_capture_save_issue(&job.destination, error);
            }
        }
    }

    fn indexed_save_dialog(&mut self, ctx: &egui::Context) {
        if let Some(path) = rfd::FileDialog::new()
            .set_title(crate::i18n::tr(
                ctx,
                "Save Indexed Session As Folder",
                "另存索引会话为新目录",
            ))
            .set_file_name("capture.paindex")
            .save_file()
        {
            self.start_indexed_save(path, ctx);
        }
    }

    fn has_analysis_report_source(&self) -> bool {
        !self.session.packets.is_empty()
            || self
                .viewport_provider
                .as_ref()
                .is_some_and(viewport_provider::ViewportProvider::is_local)
    }

    fn local_paged_report_scope(
        &self,
        provider: &viewport_provider::ViewportProvider,
    ) -> Result<(crate::remote::range_view::Scope, PacketFilterSet), String> {
        if self.selection_editing() || self.overview_drag.is_some() || self.pan_origin.is_some() {
            return Err("请先完成时间轴拖动，再生成分析摘要。".into());
        }
        if self.replay_active || self.playing {
            return Err("请先退出回放，再生成分析摘要。".into());
        }
        let section = provider.local_section();
        if section != Some(self.session.active_section) || provider.error.is_some() {
            return Err("当前分页范围不可用，无法生成分析摘要。".into());
        }
        let (filters, filter) = self
            .local_scope_filters()
            .and_then(|filters| {
                let filter = crate::local_viewport::filter(&filters, section)?;
                Ok((filters, filter))
            })
            .map_err(|reason| format!("当前筛选条件无法生成分析摘要。{reason}"))?;
        let scope = if let Some((start, end)) = self.selection {
            if !start.is_finite() || !end.is_finite() || start == end {
                return Err("当前选区没有有效的时间范围。".into());
            }
            provider.selection_scope((start, end), filter, None)?
        } else {
            let (start_ns, end_ns) = provider.bounds.absolute();
            crate::remote::range_view::Scope {
                local_section: section,
                through_id: provider.through_id,
                start_ns,
                end_ns,
                filter,
            }
        };
        Ok((scope, filters))
    }

    fn analysis_report_blocker(&self) -> Option<String> {
        if let Some(provider) = self.viewport_provider.as_ref().filter(|p| p.is_local()) {
            self.local_paged_report_scope(provider).err()
        } else {
            (!self.analysis_report_available())
                .then(|| self.analysis_report_unavailable_reason().into())
        }
    }

    fn freeze_analysis_report(&self) -> Result<AnalysisReport, String> {
        let Some(provider) = self.viewport_provider.as_ref().filter(|p| p.is_local()) else {
            return self
                .analysis_report_snapshot()
                .map(AnalysisReport::Resident)
                .map_err(str::to_owned);
        };
        let (scope, filters) = self.local_paged_report_scope(provider)?;
        let analytics = if let Some(cached) = provider.local_analytics_for_scope(&scope) {
            PagedReportAnalytics::Cached(cached.clone())
        } else {
            PagedReportAnalytics::Query(provider.local_paged_report_handle(&scope)?)
        };
        let (kind, title) = self.viewed_source.heading();
        Ok(AnalysisReport::Paged {
            analytics,
            source_title: format!("{kind} · {title}"),
            section_label: self.session.active_section.to_string(),
            time_range_label: format!("[{}, {}) ns（Unix 时间）", scope.start_ns, scope.end_ns),
            committed_prefix: scope.through_id,
            filter_summary: if filters.is_empty() {
                String::new()
            } else {
                packet_filter_ui::filter_label(&filters)
            },
        })
    }

    fn analysis_report_export_pending(&self) -> bool {
        self.analysis_report_jobs
            .iter()
            .any(|job| job.destination.is_some())
    }

    fn handle_analysis_report_action(
        &mut self,
        ctx: &egui::Context,
        action: inspector_ui::ReportAction,
    ) {
        use inspector_ui::ReportAction;
        if matches!(action, ReportAction::ExportReportMarkdown)
            && self.analysis_report_export_pending()
        {
            return;
        }
        let report = match self.freeze_analysis_report() {
            Ok(report) => report,
            Err(reason) => {
                theme::push_toast(ctx, theme::ToastKind::Warning, reason);
                return;
            }
        };
        self.submit_report(ctx,action,report);
    }

    fn submit_report(&mut self,ctx:&egui::Context,action:inspector_ui::ReportAction,report:AnalysisReport){
        use inspector_ui::ReportAction;
        let destination = match action {
            ReportAction::CopyReportMarkdown => {
                self.analysis_report_copy_seq += 1;
                None
            }
            ReportAction::ExportReportMarkdown => {
                #[cfg(test)]
                let intercept = self.report_export_intercept.take();
                #[cfg(not(test))]
                let intercept = None;
                let Some(path) = intercept.or_else(|| {
                    rfd::FileDialog::new()
                        .set_title(crate::i18n::tr(
                            ctx,
                            "Export Analysis Report (Markdown)",
                            "导出分析报告（Markdown）",
                        ))
                        .add_filter("Markdown", &["md"])
                        .set_file_name("analysis-report.md")
                        .save_file()
                }) else {
                    return;
                };
                Some(path)
            }
        };
        let origin = ReportOrigin {
            workspace_remote: self.workspace_remote,
            session_generation: self.session_generation,
            copy_seq: self.analysis_report_copy_seq,
        };
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let wake = ctx.clone();
        let output_path = destination.clone();
        #[cfg(test)]
        let gate = self.report_worker_gate.take();
        let worker = std::thread::Builder::new()
            .name("analysis-report".into())
            .spawn(move || {
                #[cfg(test)]
                if let Some(gate) = gate {
                    let _ = gate.recv();
                }
                let result = report.render().and_then(|markdown| {
                    if let Some(path) = output_path {
                        write_file_atomically(&path, markdown.as_bytes())?;
                        Ok(String::new())
                    } else {
                        Ok(markdown)
                    }
                });
                let _ = send.send(result);
                wake.request_repaint();
            });
        match worker {
            Ok(_) => {
                self.file_issue = None;
                self.analysis_report_jobs.push(ReportJob {
                    origin,
                    destination,
                    receive,
                });
                self.status = "正在生成分析摘要…".into();
            }
            Err(error) => {
                self.report_file_issue("无法启动分析报告任务", Path::new(""), error.to_string())
            }
        }
        ctx.request_repaint();
    }

    fn poll_analysis_report(&mut self, ctx: &egui::Context, active_workspace_remote: bool) {
        use std::sync::mpsc::TryRecvError;
        let mut index = 0;
        while index < self.analysis_report_jobs.len() {
            let result = self.analysis_report_jobs[index].receive.try_recv();
            if matches!(result, Err(TryRecvError::Empty)) {
                index += 1;
                continue;
            }
            let ReportJob {
                origin,
                destination,
                ..
            } = self.analysis_report_jobs.remove(index);
            if destination.is_none()
                && (origin.workspace_remote != active_workspace_remote
                    || origin.session_generation != self.session_generation
                    || origin.copy_seq != self.analysis_report_copy_seq)
            {
                continue;
            }
            let path = destination.as_deref().unwrap_or_else(|| Path::new(""));
            match result {
                Ok(Ok(text)) => {
                    if let Some(filename) = path.file_name() {
                        self.status =
                            format!("已导出 Markdown 报告 · {}", filename.to_string_lossy());
                        theme::push_toast(ctx, theme::ToastKind::Success, &self.status);
                    } else {
                        self.status = "已复制分析摘要".into();
                        theme::copy_with_toast(ctx, text, &self.status);
                    }
                }
                Ok(Err(error)) => self.report_file_issue("生成分析摘要失败", path, error),
                Err(TryRecvError::Disconnected) => {
                    self.report_file_issue("分析报告任务中断", path, String::new())
                }
                Err(TryRecvError::Empty) => unreachable!(),
            }
        }
    }

    fn start_indexed_save(&mut self, destination: PathBuf, ctx: &egui::Context) {
        if self.indexed_save_rx.is_some() || self.capture_busy() {
            return;
        }
        let job = match self.session.prepare_indexed_snapshot_save() {
            Ok(job) => job,
            Err(error) => {
                self.report_file_issue("无法另存索引会话", &destination, error);
                return;
            }
        };
        let generation = self.session_generation;
        let worker_destination = destination.clone();
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let wake = ctx.clone();
        match std::thread::Builder::new()
            .name("save-indexed-capture".into())
            .spawn(move || {
                let result = job.write_new(&worker_destination);
                let _ = send.send(IndexedSaveResult {
                    generation,
                    destination: worker_destination,
                    result,
                });
                wake.request_repaint();
            }) {
            Ok(_) => {
                self.indexed_save_rx = Some(receive);
                self.file_issue = None;
                self.status = "正在保存索引会话…".into();
                ctx.request_repaint();
            }
            Err(error) => {
                self.report_file_issue("无法启动索引会话保存任务", &destination, error.to_string())
            }
        }
    }

    fn poll_indexed_save(&mut self) {
        let Some(receive) = &self.indexed_save_rx else {
            return;
        };
        use std::sync::mpsc::TryRecvError;
        match receive.try_recv() {
            Ok(IndexedSaveResult {
                generation,
                destination,
                result,
            }) => {
                if generation == self.session_generation {
                    match result {
                        Ok(()) => {
                            self.unsaved = false;
                            self.status = format!("已保存索引会话到 {}", destination.display());
                        }
                        Err(error) => {
                            self.report_file_issue("无法另存索引会话", &destination, error)
                        }
                    };
                }
            }
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                self.report_file_issue("索引会话保存已中断", Path::new(""), String::new())
            }
        }
        self.indexed_save_rx = None;
    }

    fn selection_editing(&self) -> bool {
        self.drag_start.is_some() || self.drag_handle.is_some() || self.track_drag_start.is_some()
    }

    fn track_scope_label(&self) -> String {
        match &self.track_scope {
            TrackScope::Overall => "总体".into(),
            TrackScope::Custom(id) => self
                .custom_tracks
                .iter()
                .find(|track| track.id == *id)
                .map_or("自定义轨道".into(), CustomTrack::display_name),
            TrackScope::App(key) => key.as_ref().map_or_else(|| "进程未知".into(), app_key_name),
            TrackScope::RecordedName(_, name) => format!("按记录名称汇总 · {name}"),
        }
    }

    fn selection_snapshot(&mut self) -> Result<(SelectionSnapshot, Vec<usize>), &'static str> {
        let (a, b) = self.selection.ok_or("请先框选要导出的时间范围。")?;
        if !a.is_finite() || !b.is_finite() || a == b {
            return Err("当前选区没有有效的时间范围。");
        }
        if self.selection_editing() {
            return Err("请先完成选区拖动。");
        }
        self.rebuild_filter();
        if self.packet_query_pending() {
            return Err("筛选中，请等当前查询完成后再导出。");
        }
        let count = self.filtered_len();
        if count == 0 {
            return Err("当前选区内没有符合条件的报文。");
        }
        // Explicit selections use the full result, including rows outside the
        // visible list and viewport. Keep the IDs owned before opening a dialog.
        let mut ids = self.filtered_page(0, count);
        if ids.len() != count {
            return Err("筛选结果已变化，请重新导出。");
        }
        ids.sort_unstable();
        Ok((
            SelectionSnapshot {
                count,
                section: self.session.active_section,
                range: (a.min(b), a.max(b)),
                clock_origin: self.clock_origin(),
                track: self.track_scope_label(),
                track_filter: if let TrackScope::Custom(id) = self.track_scope {
                    self.custom_tracks
                        .iter()
                        .find(|track| track.id == id)
                        .map(|track| track.filter.clone())
                } else {
                    None
                },
                filters: self.packet_filters.clone(),
                replay: self.replay_active.then_some(IndexedReplay {
                    playhead: self.playhead,
                    cursor: self.replay_cursor,
                }),
            },
            ids,
        ))
    }

    fn selection_export_blocker(&self) -> Option<&'static str> {
        if self.remote_header_only {
            return Some(REMOTE_HEADER_ONLY_HINT);
        }
        let local_provider = self
            .viewport_provider
            .as_ref()
            .filter(|provider| provider.is_local());
        if self.remote.open && !self.remote_complete && !local_provider.is_some_and(|p|p.supports_selection_export()) {
            return Some("远端分析视图可能尚未同步完整，请使用远端录制下载原始数据。");
        }
        if self.selection.is_none() {
            return Some("请先框选要导出的时间范围。");
        }
        if self.capture_busy() && !local_provider.is_some_and(|p|p.is_active_recording() && p.supports_selection_export()) {
            return Some("请先停止采集并等待数据处理完成。");
        }
        if self.open_rx.is_some() || self.pending.is_some() {
            return Some("请先完成当前文件操作。");
        }
        if self.selection_export_rx.is_some() || self.pending_selection_export.is_some() {
            return Some("已有一个选区导出正在处理。");
        }
        if self.selection_editing() {
            return Some("请先完成选区拖动。");
        }
        if let Some(provider) = local_provider {
            if provider.filter_error.is_some() {
                return Some("当前筛选条件暂不支持分页导出，请先调整筛选。");
            }
            if provider.error.is_some() {
                return Some("当前分页视窗发生错误，无法导出选区。");
            }
            return None;
        }
        if self.packet_query_pending() {
            return Some("筛选中，请等当前查询完成后再导出。");
        }
        self.session.selection_export_blocker()
    }

    fn prepare_selection_export(&mut self) -> Result<SelectionExport, String> {
        if let Some(reason) = self.selection_export_blocker() {
            return Err(reason.into());
        }
        if self
            .viewport_provider
            .as_ref()
            .is_some_and(viewport_provider::ViewportProvider::is_local)
        {
            let (a, b) = self.selection.ok_or("请先框选要导出的时间范围。")?;
            if !a.is_finite() || !b.is_finite() || a == b {
                return Err("当前选区没有有效的时间范围。".into());
            }
            let filters = self.local_scope_filters()?;
            let replay_end_ns = self
                .replay_active
                .then(|| capture_clock::relative_ns(self.clock_origin(), self.playhead))
                .flatten();
            let (section, job, confirmed) = {
                let provider = self.viewport_provider.as_ref().unwrap();
                let compiled = crate::local_viewport::filter(&filters, provider.local_section())?;
                let scope = provider.selection_scope((a, b), compiled, replay_end_ns)?;
                let section = provider.local_section().unwrap_or(0);
                let job = provider.local_paged_report_handle(&scope)?;
                (section,job,provider.confirmed_count(&scope))
            };
            // The reader stays pinned to the committed prefix on which the
            // selection was made. Never wait for SQL or SSH on the UI thread.
            let (count,source)=match confirmed {
                Some(0)=>return Err("当前选区内没有符合条件的报文。".into()),
                Some(n)=>(n,SelectionExportSource::Paged(job,n)),
                None=>{
                    let (tx,rx)=std::sync::mpsc::sync_channel(1);
                    std::thread::Builder::new().name("selection-count".into()).spawn(move||{
                        let reply=job.count().map(|n|(job,n));
                        let _=tx.send(reply);
                    }).map_err(|e|e.to_string())?;
                    (0,SelectionExportSource::Counting(rx))
                }
            };
            let selection = SelectionSnapshot {
                count: usize::try_from(count).unwrap_or(usize::MAX),
                section,
                range: (a.min(b), a.max(b)),
                clock_origin: self.clock_origin(),
                track: self.track_scope_label(),
                track_filter: if let TrackScope::Custom(id) = self.track_scope {
                    self.custom_tracks
                        .iter()
                        .find(|track| track.id == id)
                        .map(|track| track.filter.clone())
                } else {
                    None
                },
                filters: self.packet_filters.clone(),
                replay: self.replay_active.then_some(IndexedReplay {
                    playhead: self.playhead,
                    cursor: self.replay_cursor,
                }),
            };
            return Ok(SelectionExport {
                selection,
                source,
            });
        }
        let (selection, ids) = self.selection_snapshot()?;
        let source = self.session.selection_export_source(ids)?;
        Ok(SelectionExport {
            selection,
            source: SelectionExportSource::InMemory(source),
        })
    }

    fn show_selection_export(&mut self, ctx: &egui::Context) {
        let Some(export) = &mut self.pending_selection_export else {return};
        if let SelectionExportSource::Counting(rx)=&export.source {
            let issue=match rx.try_recv(){
                Ok(Ok((_,0)))=>Some("当前选区内没有符合条件的报文。".to_owned()),
                Ok(Ok((reader,count)))=>{
                    export.selection.count=usize::try_from(count).unwrap_or(usize::MAX);
                    export.source=SelectionExportSource::Paged(reader,count);
                    None
                }
                Ok(Err(e))=>Some(e),
                Err(std::sync::mpsc::TryRecvError::Disconnected)=>Some("无法确认选区中的报文".into()),
                Err(std::sync::mpsc::TryRecvError::Empty)=>{
                    ctx.request_repaint_after(Duration::from_millis(60));None
                }
            };
            if let Some(error)=issue{
                self.pending_selection_export=None;
                self.status=error;
                return
            }
        }
        let lang = crate::i18n::current(ctx);
        let counting = matches!(&export.source, SelectionExportSource::Counting(_));
        let response = theme::surfaces::modal(ctx, "export-selection").show(ctx, |ui| {
            theme::surfaces::dialog_header(
                ui,
                360.,
                crate::i18n::t(lang, "Export Selection", "导出选区"),
            );
            if counting {
                ui.label(crate::i18n::t(
                    lang,
                    "Counting packets in selection…",
                    "正在统计选区内的报文…",
                ));
            } else {
                let summary = if lang.is_en() {
                    format!(
                        "{} packets · {}",
                        export.selection.count,
                        export.source.format_label()
                    )
                } else {
                    format!(
                        "{} 条报文 · {}",
                        export.selection.count,
                        export.source.format_label()
                    )
                };
                ui.label(summary);
            }
            ui.label(export.selection.range_label());
            ui.label(&export.selection.track);
            if export
                .selection
                .track_filter
                .as_ref()
                .is_some_and(|filter| !filter.is_empty())
                || !export.selection.filters.is_empty()
            {
                egui::ScrollArea::vertical()
                    .max_height(116.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        if let Some(filter) = export
                            .selection
                            .track_filter
                            .as_ref()
                            .filter(|filter| !filter.is_empty())
                        {
                            ui.add(
                                egui::Label::new(format!(
                                    "{} · {}",
                                    crate::i18n::t(lang, "Track Filter", "轨道条件"),
                                    packet_filter_ui::filter_label(filter)
                                ))
                                .wrap(),
                            );
                        }
                        if !export.selection.filters.is_empty() {
                            ui.add(
                                egui::Label::new(format!(
                                    "{} · {}",
                                    crate::i18n::t(lang, "List Filter", "列表筛选"),
                                    packet_filter_ui::filter_label(&export.selection.filters)
                                ))
                                .wrap(),
                            );
                        }
                    });
            }
            if let Some(cutoff) = export.selection.replay_label(self.remote_base_offset) {
                ui.label(cutoff);
            }
            theme::surfaces::actions(ui, |ui| {
                let cancel = ui
                    .add(theme::control_button(crate::i18n::t(lang, "Cancel", "取消")))
                    .clicked();
                let choose = ui
                    .add_enabled(
                        !counting,
                        theme::control_button(crate::i18n::t(
                            lang,
                            "Choose Location…",
                            "选择保存位置…",
                        )),
                    )
                    .clicked();
                (cancel, choose)
            })
        });
        if response.inner.0 || response.should_close() {
            self.pending_selection_export = None;
            return;
        }
        if response.inner.1 {
            let Some(export) = self.pending_selection_export.take() else {
                return;
            };
            let extension = export.source.extension();
            let dialog = rfd::FileDialog::new().set_file_name(format!("selection.{extension}"));
            #[cfg(not(target_os = "macos"))]
            let dialog = dialog.add_filter(export.source.format_label(), &[extension]);
            let path = dialog.save_file();
            if let Some(path) = path {
                self.start_selection_export(export, path, ctx);
            }
        }
    }

    fn start_selection_export(
        &mut self,
        export: SelectionExport,
        path: std::path::PathBuf,
        ctx: &egui::Context,
    ) {
        let extension = export.source.extension();
        let path = if path.extension().is_none() {
            path.with_extension(extension)
        } else if path
            .extension()
            .is_some_and(|actual| actual.eq_ignore_ascii_case(extension))
        {
            path
        } else {
            self.selection_save_path_issue(
                &path,
                format!("请使用 .{extension} 扩展名导出此选区。"),
            );
            return;
        };
        if path.symlink_metadata().is_ok() {
            self.selection_save_path_issue(&path, "目标已存在，请为选区选择新文件名。".into());
            return;
        }
        let count = export.selection.count;
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let wake = ctx.clone();
        let destination = path.clone();
        let worker = std::thread::Builder::new()
            .name("selection-export".into())
            .spawn(move || {
                let result = match export.source {
                    SelectionExportSource::InMemory(source) => source
                        .write_new(&path)
                        .map(|()| format!("已导出 {count} 条报文至 {}", path.display())),
                    SelectionExportSource::Counting(_) => Err("尚未确认选区报文".into()),
                    SelectionExportSource::Paged(job,expected) => job
                        .export(&path,expected)
                        .map(|exported| format!("已导出 {exported} 帧到 {}", path.display())),
                }
                .map_err(|error| format!("{}\n{error}", path.display()));
                let _ = send.send(result);
                wake.request_repaint();
            });
        match worker {
            Ok(_) => {
                self.file_issue = None;
                self.selection_export_rx = Some(receive);
                self.status = format!("正在导出 {count} 条报文…");
            }
            Err(error) => {
                self.report_file_issue("无法启动选区导出", &destination, error.to_string())
            }
        }
    }

    fn selection_save_path_issue(&mut self, path: &Path, guidance: String) {
        self.status = "无法导出选区".into();
        self.file_issue = Some(theme::UiIssue {
            title: self.status.clone(),
            guidance: Some(guidance),
            technical_detail: Some(path.display().to_string()),
        });
    }

    fn poll_selection_export(&mut self) {
        let Some(receive) = &self.selection_export_rx else {
            return;
        };
        use std::sync::mpsc::TryRecvError;
        match receive.try_recv() {
            Ok(Ok(message)) => {
                self.status = message.clone();
                self.pending_toast = Some((theme::ToastKind::Success, message));
            }
            Ok(Err(error)) => self.report_file_issue("无法导出选区", Path::new(""), error),
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                self.report_file_issue("选区导出中断", Path::new(""), String::new())
            }
        }
        self.selection_export_rx = None;
    }

    fn report_file_issue(&mut self, title: &str, path: &Path, error: String) {
        self.report_file_issue_with_guidance(title, path, error, None);
    }

    fn report_file_issue_with_guidance(
        &mut self,
        title: &str,
        path: &Path,
        error: String,
        guidance: Option<&str>,
    ) {
        self.status = title.into();
        self.file_issue = Some(theme::UiIssue {
            title: title.into(),
            guidance: guidance.map(str::to_owned),
            technical_detail: if path.as_os_str().is_empty() {
                (!error.is_empty()).then_some(error)
            } else {
                Some(format!("{}\n{error}", path.display()))
            },
        });
    }

    fn report_open_issue(&mut self, path: PathBuf, kind: OpenKind, message: String) {
        let name = path
            .file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy();
        self.status = format!("无法打开 {name}：{message}");
        self.open_issue = Some(OpenIssue {
            path,
            kind,
            message,
        });
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn request_managed_open(&mut self, id: String, directory: PathBuf, ctx: &egui::Context) {
        if self.pending.is_some()
            || self.capture_busy()
            || self.capture_save.is_some()
            || self.indexed_save_rx.is_some()
            || self.open_rx.is_some()
        {
            self.status = "请先完成当前操作，再打开本机录制。".into();
            return;
        }
        if self.storage_preferences_error.is_some() {
            self.status = "本机录制存储设置无法读取，请先重新应用设置。".into();
            return;
        }
        let Some(parent) = self
            .managed_config
            .as_ref()
            .map(|config| config.selected_parent.clone())
        else {
            self.status = "请先应用录制保存位置，再打开本机录制。".into();
            return;
        };
        self.pending_managed_open = Some((id, directory, parent));
        self.request_action(Action::OpenManaged, ctx);
    }

    fn start_open(&mut self, path: PathBuf, kind: OpenKind, ctx: &egui::Context) {
        self.start_open_checked(path, kind, ctx, None, None);
    }

    fn start_startup_capture(
        &mut self,
        args: impl IntoIterator<Item = std::ffi::OsString>,
        ctx: &egui::Context,
    ) {
        if let Some(path) = startup_capture_path(args) {
            self.start_open(path, OpenKind::Capture, ctx);
        }
    }

    fn start_open_checked(
        &mut self,
        path: PathBuf,
        kind: OpenKind,
        ctx: &egui::Context,
        managed: Option<(PathBuf, String)>,
        archive_owner: Option<std::sync::Arc<source::IndexedRecording>>,
    ) {
        if self.capture_save.is_some() {
            return;
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.managed_open_scope = managed.as_ref().map(|(parent, _)| parent.clone());
        }
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let generation = self.session_generation;
        self.open_issue = None;
        let name = path
            .file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy();
        self.status = format!("正在打开 {name}…");
        let opening = open_activity::Opening::new(name.into_owned());
        let progress = Arc::clone(&opening.progress);
        let wake = ctx.clone();
        let paged_override = self.local_paged_override;
        let cache_root = self.resolved_paged_cache_root();
        #[cfg(test)]
        let open_test_gate = self.open_test_gate.take();
        match std::thread::Builder::new()
            .name("open-capture".into())
            .spawn(move || {
                let sender = WakeOnWorkerExit {
                    sender: Some(send),
                    wake,
                };
                // Holding the archive across the whole import removes the gap
                // before source::open acquires its own lease and snapshots bytes.
                let _archive_owner = archive_owner;
                #[cfg(test)]
                if let Some((ready, resume)) = open_test_gate {
                    let _ = ready.send(());
                    let _ = resume.recv_timeout(std::time::Duration::from_secs(10));
                }
                let result = match managed {
                    Some((parent, id)) => (|| {
                        let parent = parent
                            .canonicalize()
                            .map_err(|error| format!("无法核对本机录制：{error}"))?;
                        let expected = parent
                            .join(crate::recording_library::LIBRARY_DIR)
                            .join("captures")
                            .join(&id);
                        if path != expected
                            || path.file_name().and_then(|name| name.to_str()) != Some(id.as_str())
                        {
                            return Err("录制列表已变化或该记录尚未封存，请刷新列表后重试。".into());
                        }
                        #[cfg(any(target_os="macos",target_os="linux"))]
                        if path.join("markers.json").try_exists().map_err(|e|e.to_string())? {
                            crate::recording_library::read_record(&path,&id).map_err(|e|format!("无法验证录制。{e}"))?;
                            let recording=crate::local_viewport::Recording::open_with_progress(&path.join("capture.pcapng"),cache_root.as_deref(), &progress)
                                .map_err(|error|match error {
                                    crate::local_viewport::ImportError::Failed(e)|crate::local_viewport::ImportError::Unavailable(e)=>e
                                })?;
                            return Ok(OpenedData::Paged(Box::new(recording)))
                        }
                        let recording = source::IndexedRecording::open(&path)
                            .map_err(|error| format!("录制列表已变化或该记录尚未封存：{error}"))?;
                        // The returned recording retains a shared lease while the
                        // existing validator checks just this record's exact shape.
                        crate::recording_library::read_record(&path, &id)
                            .map_err(|error| format!("录制列表已变化或该记录尚未封存：{error}"))?;
                        Ok(OpenedData::Index(recording))
                    })(),
                    None => match kind {
                        OpenKind::Capture => {
                            match crate::local_viewport::should_page_file(&path, paged_override) {
                                Some(_) => {
                                    use crate::local_viewport::{ImportError, Recording};
                                    match Recording::open_with_progress(&path, cache_root.as_deref(), &progress) {
                                        Ok(recording) => Ok(OpenedData::Paged(Box::new(recording))),
                                        Err(ImportError::Unavailable(reason)) if !progress.is_cancelled() => {
                                            source::open(&path).map(|session| {
                                                OpenedData::PagedFallback(Box::new(session), reason)
                                            })
                                        }
                                        Err(ImportError::Failed(reason) | ImportError::Unavailable(reason)) => Err(reason),
                                    }
                                }
                                None => source::open(&path)
                                    .map(|session| OpenedData::Capture(Box::new(session))),
                            }
                        }
                        OpenKind::SavedIndex => {
                            source::IndexedRecording::open(&path).map(OpenedData::Index)
                        }
                        OpenKind::RecoveredIndex => {
                            source::IndexedRecording::open_recovered(&path).map(OpenedData::Index)
                        }
                    },
                };
                let _ = sender
                    .sender
                    .as_ref()
                    .unwrap()
                    .send((generation, path, kind, result));
            }) {
            Ok(_) => {
                self.open_rx = Some(receive);
                self.opening = opening;
            }
            Err(error) => {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                {
                    self.managed_open_scope = None;
                }
                self.status = format!("无法启动打开任务：{error}");
            }
        }
        ctx.request_repaint();
    }

    fn poll_open(&mut self, _ctx: &egui::Context) {
        if let Some(receiver) = &self.open_rx {
            match receiver.try_recv() {
                Ok((generation, path, kind, result)) => {
                    self.open_rx = None;
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    let managed_scope = self.managed_open_scope.take();
                    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
                    let managed_scope: Option<PathBuf> = None;
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    if let Some(parent) = &managed_scope {
                        if self.storage_preferences_error.is_some()
                            || self
                                .managed_config
                                .as_ref()
                                .map(|config| &config.selected_parent)
                                != Some(parent)
                        {
                            self.status = "录制保存位置已改变，请刷新列表后重试。".into();
                            return;
                        }
                    }
                    if generation != self.session_generation {
                        return;
                    }
                    // Cancellation wins even when the worker completed a moment
                    // before the click. Leave the current selection and source intact.
                    if self.opening.progress.is_cancelled() {
                        self.status = "已取消打开文件".into();
                        return;
                    }
                    match result {
                        Ok(OpenedData::Capture(session)) => {
                            self.load_file(*session, path);
                        }
                        Ok(OpenedData::PagedFallback(session, reason)) => {
                            self.load_file(*session, path);
                            self.status
                                .push_str(&format!(" 已使用完整录制读取方式（{reason}）。"));
                        }
                        Ok(OpenedData::Paged(recording)) => {
                            let path=if path.is_dir(){path.join("capture.pcapng")}else{path};
                            let sections = recording.sections.clone();
                            let frames = recording.frames;
                            let format = recording.offline_format();
                            let source = recording.inventory.source.clone();
                            let metadata_origin = recording.offline_metadata_origin();
                            let quality = recording.offline_quality();
                            let section_ids: Vec<u32> =
                                sections.iter().map(|section| section.id).collect();
                            let new_provider = crate::remote::range_view::RangeView::local(
                                *recording,
                            )
                            .and_then(|worker| {
                                let session = Session::new_offline_paged(
                                    format,
                                    source,
                                    metadata_origin,
                                    quality,
                                    section_ids,
                                )?;
                                let provider = viewport_provider::ViewportProvider::new_local(
                                    worker, sections, frames,
                                )?;
                                Ok((session, provider))
                            });
                            match new_provider {
                                Ok((session, provider)) => {
                                    let status = if crate::i18n::is_en(_ctx) {
                                        format!("Opened capture file with {frames} packets.")
                                    } else {
                                        format!("已打开抓包文件，共 {frames} 条报文。")
                                    };
                                    self.load_source(
                                        session,
                                        status,
                                        ViewedSource::File(path),
                                    );
                                    let end = provider.bounds.duration_seconds();
                                    self.view = (0.0, end.max(0.001));
                                    self.playhead = end;
                                    self.viewport_provider = Some(provider);
                                    self.sync_local_viewport(_ctx);
                                    _ctx.request_repaint();
                                }
                                Err(error) => self.report_open_issue(path, kind, error),
                            }
                        }
                        Ok(OpenedData::Index(index)) => {
                            self.status = if index.saved_capture().is_some() {
                                format!("已打开索引会话 · 实收报文索引 {} 条", index.len())
                            } else {
                                format!("未封存 · 只读恢复 · 已提交的实收报文 {} 条", index.len())
                            };
                            if let Some(metadata) = index.managed_metadata() {
                                let dropped = metadata["quality"]["application_dropped"]
                                    .as_u64()
                                    .map_or("未知".to_owned(), |n| n.to_string());
                                self.status
                                    .push_str(&format!(" · 预览队列丢弃 {dropped} 条"));
                            }
                            self.opened_index = Some(IndexedArchive::new(index));
                        }
                        Err(error) if managed_scope.is_some() => {
                            self.status = format!("无法打开本机录制：{error}");
                        }
                        Err(error) => self.report_open_issue(path, kind, error),
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.open_rx = None;
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    {
                        self.managed_open_scope = None;
                    }
                    self.status = "打开文件失败：后台任务意外结束。".into();
                }
            }
        }
    }
    fn append_capture_batch(
        &mut self,
        source: protocol_analyzer_core::SourceMetadata,
        batch: CaptureBatch,
    ) {
        if !self.capture_session_started {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            let result = if let Some(reserved) = &self.managed_reserved {
                Session::new_live_managed(source.clone(), reserved)
            } else if self.capture_index_requested {
                Session::new_live_indexed(source.clone())
            } else {
                Session::new_live(source.clone())
            };
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            let result = if self.capture_index_requested {
                Session::new_live_indexed(source.clone())
            } else {
                Session::new_live(source.clone())
            };
            match result {
                Ok(session) => {
                    let interface = source.interface.as_deref().unwrap_or("网卡未知").to_owned();
                    self.load_source(session, "采集中".into(), ViewedSource::Capture(interface));
                    self.capture_session_started = true;
                    self.follow_latest();
                }
                Err(error) => {
                    self.capture_ingest_failed = true;
                    self.status = format!("无法建立会话：{error}");
                    self.capture.stop();
                    return;
                }
            }
        }
        use source::session_worker::{PreparationWorker, PrepareCommand};
        let worker = self
            .preparation
            .get_or_insert_with(|| PreparationWorker::start(4));
        let sequence = self.prepare_next;
        self.prepare_next = self.prepare_next.wrapping_add(1);
        let command = match batch {
            #[cfg(any(target_os = "macos", test))]
            CaptureBatch::Plain(observations) => PrepareCommand::Plain {
                sequence,
                source,
                observations,
            },
            CaptureBatch::Evidenced(frames) => PrepareCommand::Evidenced {
                sequence,
                source,
                frames,
            },
        };
        self.prepare_outstanding += 1;
        if !self.prepare_pending.is_empty() {
            self.prepare_pending.push_back(command);
        } else if let Err((_reason, command)) = worker.try_send(command) {
            self.prepare_pending.push_back(command);
        }
    }
    fn commit_capture_batch(&mut self, prepared: source::PreparedLiveBatch) {
        let old_reference = self
            .session
            .time_indices(
                self.session.active_section,
                f64::NEG_INFINITY,
                f64::INFINITY,
            )
            .next()
            .map(|index| (index, self.session.packets[index].time));
        let appended = self.session.commit_prepared(prepared);
        match appended {
            Ok(range) => {
                if !range.is_empty() {
                    self.last_live_packet_at = Some(Instant::now());
                }
                if let Some((index, old_time)) = old_reference {
                    let delta = self.session.packets[index].time - old_time;
                    if delta != 0.0 {
                        #[cfg(test)]
                        {
                            self.track_cache = None;
                        }
                        self.plot_detail = plot_ui::PlotCache::default();
                        self.plot_overview = plot_ui::PlotCache::default();
                        self.plot_context = plot_ui::PlotCache::default();
                        if let Some((a, b)) = self.selection {
                            self.selection = Some((a + delta, b + delta));
                        }
                        if let Some((a, b)) = &mut self.previous_view {
                            *a += delta;
                            *b += delta;
                        }
                        if let Some((a, b)) = &mut self.focused_selection {
                            *a += delta;
                            *b += delta;
                        }
                        if let Some((a, b)) = &mut self.overview_context {
                            *a += delta;
                            *b += delta;
                        }
                        if let Some(frame) = &mut self.live_frame {
                            frame.end = frame.end.map(|end| end + delta);
                            frame.horizon = frame.horizon.map(|horizon| horizon + delta);
                            frame.overview = (frame.overview.0 + delta, frame.overview.1 + delta);
                        }
                        if let Some((_, horizon)) = &mut self.live_wall_anchor {
                            *horizon += delta;
                        }
                        if let Some(pan) = &mut self.pan_origin {
                            pan.view = (pan.view.0 + delta, pan.view.1 + delta);
                        }
                        if let Some(drag) = &mut self.overview_drag {
                            drag.context = (drag.context.0 + delta, drag.context.1 + delta);
                            drag.view = (drag.view.0 + delta, drag.view.1 + delta);
                        }
                        if let Some(start) = &mut self.track_drag_start {
                            *start += delta;
                        }
                        if let Some(projection) = &mut self.track_drag_projection {
                            projection.0 += delta;
                            projection.1 += delta;
                        }
                        if let Some(start) = &mut self.drag_start {
                            *start += delta;
                        }
                        if let Some(TimelinePress::Content(_, projection)) =
                            &mut self.timeline_press
                        {
                            projection.0 += delta;
                            projection.1 += delta;
                        }
                        self.playhead += delta;
                        if let Some((time, _)) = &mut self.replay_cursor {
                            *time += delta;
                        }
                        if !self.follow_live {
                            self.view = (self.view.0 + delta, self.view.1 + delta);
                        }
                    }
                }
                if !self.replay_active {
                    self.playhead = self.session.duration();
                }
                self.unsaved = true;
                self.capture_filter_dirty = true;
            }
            Err(error) => {
                self.capture_ingest_failed = true;
                self.status = format!("无法加入采集数据：{error}");
                self.capture.stop();
            }
        }
    }
    fn capture_busy(&self) -> bool {
        self.capture.capabilities().active
            || self.prepare_outstanding > 0
            || self.capture_finish_pending.is_some()
            || self.managed_capture_busy()
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn persist_storage_config(
        &mut self,
        config: Option<crate::recording_staging::RecordingStorageConfig>,
        ctx: &egui::Context,
    ) {
        let result = self
            .storage_preferences_path
            .as_deref()
            .ok_or_else(|| std::io::Error::other("preference path unavailable"))
            .and_then(|path| crate::recording_storage_preferences::store(path, config.as_ref()));
        match result {
            Ok(()) => {
                self.managed_config = config.clone();
                self.storage_preferences_error = None;
                self.storage_preview = None;
                self.storage_release_notice = None;
                self.storage_status = None;
                self.storage_inspection = config.map(|config| {
                    crate::recording_storage_view::inspect_async(ctx.clone(), config, false)
                });
                self.status = "本机录制存储设置已应用到之后开始的录制。".into();
            }
            Err(error) => {
                self.storage_preferences_error = Some(format!("无法保存本机录制存储设置：{error}"));
            }
        }
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn refresh_storage_inventory(&mut self, ctx: &egui::Context) {
        self.storage_preview = None;
        self.storage_status = None;
        self.storage_inspection = self
            .managed_config
            .clone()
            .map(|config| crate::recording_storage_view::inspect_async(ctx.clone(), config, false));
    }
    fn managed_capture_busy(&self) -> bool {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.managed_finishing || self.managed_seal_rx.is_some()
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }
    fn drain_preparations(&mut self) {
        use source::session_worker::{PrepareEvent, SubmitError};
        while let Some(worker) = self.preparation.as_ref() {
            match worker.try_recv() {
                Ok(PrepareEvent::Prepared { sequence, result }) => {
                    self.prepare_outstanding = self.prepare_outstanding.saturating_sub(1);
                    if sequence != self.prepare_expected {
                        self.capture_ingest_failed = true;
                        self.session.mark_ingest_incomplete();
                        self.status = "采集处理顺序异常，无法保存完整记录。".into();
                        self.capture.stop();
                    } else {
                        self.prepare_expected = self.prepare_expected.wrapping_add(1);
                        match *result {
                            Ok(batch) => self.commit_capture_batch(batch),
                            Err(error) => {
                                self.capture_ingest_failed = true;
                                self.session.mark_ingest_incomplete();
                                self.status = format!("无法处理采集数据：{error}");
                                self.capture.stop();
                            }
                        }
                    }
                }
                Ok(PrepareEvent::Barrier { sequence }) => {
                    self.prepare_outstanding = self.prepare_outstanding.saturating_sub(1);
                    if sequence != self.prepare_expected {
                        self.capture_ingest_failed = true;
                        self.session.mark_ingest_incomplete();
                        self.status = "采集处理顺序异常，无法保存完整记录。".into();
                    } else {
                        self.prepare_expected = self.prepare_expected.wrapping_add(1);
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.capture_ingest_failed = true;
                    self.session.mark_ingest_incomplete();
                    self.status = "采集处理线程意外结束，无法保存完整记录。".into();
                    self.capture.stop();
                    self.prepare_pending.clear();
                    self.prepare_outstanding = 0;
                    self.prepare_barrier_required = false;
                    self.preparation = None;
                    break;
                }
            }
        }
        while let Some(command) = self.prepare_pending.pop_front() {
            if let Some(worker) = &self.preparation {
                if let Err((reason, command)) = worker.try_send(command) {
                    match reason {
                        SubmitError::Busy => {
                            self.prepare_pending.push_front(command);
                            break;
                        }
                        SubmitError::Closed => {
                            self.prepare_outstanding = self.prepare_outstanding.saturating_sub(1);
                            self.capture_ingest_failed = true;
                            self.session.mark_ingest_incomplete();
                            self.status = "采集处理线程不可用，无法保存完整记录。".into();
                            self.capture.stop();
                        }
                    }
                }
            } else {
                self.prepare_outstanding = self.prepare_outstanding.saturating_sub(1);
            }
        }
        if self.prepare_barrier_required && self.prepare_pending.is_empty() {
            self.prepare_barrier_required = false;
            if let Some(worker) = &self.preparation {
                let sequence = self.prepare_next;
                let command = source::session_worker::PrepareCommand::Barrier { sequence };
                match worker.try_send(command) {
                    Ok(()) => {
                        self.prepare_next = self.prepare_next.wrapping_add(1);
                        self.prepare_outstanding += 1;
                    }
                    Err((SubmitError::Busy, command)) => {
                        self.prepare_next = self.prepare_next.wrapping_add(1);
                        self.prepare_outstanding += 1;
                        self.prepare_pending.push_back(command);
                    }
                    Err((SubmitError::Closed, _)) => {
                        self.capture_ingest_failed = true;
                        self.session.mark_ingest_incomplete();
                        self.status = "采集处理线程不可用，无法保存完整记录。".into();
                        self.capture.stop();
                    }
                }
            }
        }
        if self.prepare_outstanding == 0
            && !self.prepare_barrier_required
            && self.prepare_pending.is_empty()
        {
            if let Some(event) = self.capture_finish_pending.take() {
                self.preparation = None;
                self.handle_capture_event(event);
            }
        }
    }
    fn finish_capture(
        &mut self,
        reason: protocol_analyzer_core::StopReason,
        kernel_dropped: protocol_analyzer_core::Knowledge<u64>,
        queue_dropped: u64,
        recording: Option<Option<std::fs::File>>,
    ) {
        let failure = match &reason {
            protocol_analyzer_core::StopReason::Failed(error) => Some(error.clone()),
            _ => None,
        };
        let lang = crate::theme::thread_language();
        if self.capture_session_started {
            self.session.finish_live(
                reason,
                kernel_dropped,
                protocol_analyzer_core::Knowledge::Known(queue_dropped),
                protocol_analyzer_core::Knowledge::Unknown,
            );
            // A save may have completed before these terminal statistics arrived.
            self.unsaved = true;
            if recording.is_none() {
                self.status = if self.capture_ingest_failed {
                    crate::i18n::t(
                        lang,
                        "Captured data was not completely added to the session; only received packets can be saved.",
                        "采集数据未完整加入会话；仅可保存已收到的数据。",
                    )
                    .into()
                } else {
                    match &failure {
                        Some(error) => {
                            if lang.is_en() {
                                format!("Capture failed: {error}; received packets can be saved.")
                            } else {
                                format!("采集失败：{error}；已收到的数据可以保存。")
                            }
                        }
                        None => crate::i18n::t(
                            lang,
                            "Capture finished; received packets can be saved.",
                            "采集已结束，可以保存已收到的数据。",
                        )
                        .into(),
                    }
                };
            }
            if let Some(recording) = recording {
                if self.capture_ingest_failed {
                    self.status = crate::i18n::t(
                        lang,
                        "Captured data was not completely added to the session; cannot save as a complete recording.",
                        "采集数据未完整加入会话，无法保存为完整记录。",
                    )
                    .into();
                } else if let Some(recording) = recording {
                    match self.session.set_original_recording(recording) {
                        Ok(()) => {
                            self.status = if let Some(error) = &failure {
                                if lang.is_en() {
                                    format!(
                                        "Capture failed: {error}; received packets can be saved."
                                    )
                                } else {
                                    format!("采集失败：{error}；已收到的数据可以保存。")
                                }
                            } else if queue_dropped == 0 {
                                crate::i18n::t(
                                    lang,
                                    "Capture stopped; original recording is ready to save.",
                                    "采集已停止，可以保存原始记录。",
                                )
                                .into()
                            } else if lang.is_en() {
                                format!(
                                    "Capture stopped; display queue dropped {queue_dropped} frames, which remain included in the saved original recording."
                                )
                            } else {
                                format!("采集已停止；显示队列丢弃 {queue_dropped} 帧，保存的原始记录可包含这些帧。")
                            }
                        }
                        Err(error) => self.report_original_recording_issue(error),
                    }
                } else {
                    self.status = if lang.is_en() {
                        format!(
                            "Original recording is incomplete and cannot be saved as a complete record. {}",
                            failure.as_deref().unwrap_or("")
                        )
                        .trim_end()
                        .to_owned()
                    } else {
                        format!(
                            "原始录制不完整，无法保存为完整记录。{}",
                            failure.as_deref().unwrap_or("")
                        )
                    };
                }
            }
        } else if let Some(error) = &failure {
            self.status = if error.contains("已取消系统授权")
                || error.contains("System authorization")
            {
                crate::i18n::t(
                    lang,
                    "System authorization was cancelled; existing data remains displayed and saved.",
                    "已取消系统授权；当前显示和保存的仍是原有数据。",
                )
                .into()
            } else if lang.is_en() {
                format!(
                    "Capture did not start or failed: {error}; existing data remains displayed and saved."
                )
            } else {
                format!("采集未启动或失败：{error}；当前显示和保存的仍是原有数据。")
            };
        } else {
            self.status = if queue_dropped == 0 {
                crate::i18n::t(
                    lang,
                    "Capture ended without receiving any packets; existing data remains displayed and saved.",
                    "本次采集已结束，界面没有收到报文；当前显示和保存的仍是原有数据。",
                )
                .into()
            } else if lang.is_en() {
                format!(
                    "Capture ended without receiving any packets (display queue dropped {queue_dropped} frames); existing data remains displayed and saved."
                )
            } else {
                format!("本次采集已结束，界面没有收到报文，显示队列丢弃 {queue_dropped} 帧；当前显示和保存的仍是原有数据。")
            };
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some(reserved) = &self.managed_reserved {
            if self.capture_session_started && failure.is_none() && !self.capture_ingest_failed {
                self.managed_finishing = true;
                self.status = if lang.is_en() {
                    format!(
                        "Finalizing recording index: {}",
                        reserved.directory.display()
                    )
                } else {
                    format!("正在完成录制索引：{}", reserved.directory.display())
                };
            } else {
                self.status = if lang.is_en() {
                    format!(
                        "{}; incomplete recording retained at {}",
                        self.status,
                        reserved.directory.display()
                    )
                } else {
                    format!(
                        "{}；未完成录制保留在 {}",
                        self.status,
                        reserved.directory.display()
                    )
                };
                self.managed_reserved = None;
                self.managed_auto_policy = None;
            }
        }
    }
    fn report_original_recording_issue(&mut self, error: String) {
        self.report_file_issue_with_guidance(
            "无法关联原始录制",
            Path::new(""),
            error,
            Some("当前报文仍可查看。请检查原始录制是否可读。"),
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn report_managed_seal_issue(&mut self, title: &str, path: &Path, error: String) {
        self.report_file_issue_with_guidance(
            title,
            path,
            error,
            Some("请在录制库中检查这条未完成的录制。"),
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn poll_managed_seal(&mut self, ctx: &egui::Context) {
        use std::sync::mpsc::TryRecvError;
        if let Some(rx) = &self.managed_seal_rx {
            match rx.try_recv() {
                Ok(result) => {
                    self.managed_seal_rx = None;
                    let path = self
                        .managed_reserved
                        .take()
                        .map(|r| r.directory)
                        .unwrap_or_default();
                    self.managed_finishing = false;
                    match result {
                        Ok((receipt, automatic)) => {
                            self.unsaved = false;
                            if automatic.is_some() {
                                self.refresh_storage_inventory(ctx);
                            }
                            let mut message = format!("录制已保存：{}", receipt.path.display());
                            if let Some(report) = automatic {
                                message.push('；');
                                message.push_str(&automatic_report_label(report));
                            }
                            self.status = message;
                        }
                        Err(error) => self.report_managed_seal_issue("录制封存失败", &path, error),
                    }
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.managed_seal_rx = None;
                    self.managed_finishing = false;
                    let path = self
                        .managed_reserved
                        .take()
                        .map(|r| r.directory)
                        .unwrap_or_default();
                    self.report_managed_seal_issue(
                        "录制封存失败",
                        &path,
                        "录制封存任务意外结束。".into(),
                    );
                }
            }
            return;
        }
        if !self.managed_finishing {
            return;
        }
        match self.session.indexed_checkpoint_status() {
            source::IndexedCheckpointStatus::Pending => {
                request_paced_repaint(ctx, 33);
                return;
            }
            source::IndexedCheckpointStatus::Ready => (),
            status => {
                self.managed_finishing = false;
                self.managed_auto_policy = None;
                let path = self
                    .managed_reserved
                    .take()
                    .map(|r| r.directory)
                    .unwrap_or_default();
                let detail = match status {
                    source::IndexedCheckpointStatus::Failed(error) => error,
                    _ => format!("{status:?}"),
                };
                self.report_managed_seal_issue("录制索引未完成", &path, detail);
                return;
            }
        }
        let Some(reserved) = self.managed_reserved.as_ref().cloned() else {
            self.managed_finishing = false;
            self.managed_auto_policy = None;
            return;
        };
        let path = reserved.directory.clone();
        let job = match self.session.prepare_indexed_snapshot_save() {
            Ok(job) => job,
            Err(error) => {
                self.managed_finishing = false;
                self.managed_reserved = None;
                self.managed_auto_policy = None;
                self.report_managed_seal_issue("录制封存失败", &path, error);
                return;
            }
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let wake = ctx.clone();
        let automatic = self.managed_auto_policy.take();
        let spawn = std::thread::Builder::new()
            .name("seal-managed-capture".into())
            .spawn(move || {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|v| v.as_secs())
                    .map_err(|e| e.to_string());
                let seal_time = now.as_ref().ok().copied();
                let sealed = now.and_then(|now| job.publish_managed(reserved, now));
                let result =
                    after_successful_managed_seal(automatic, sealed, |snapshot, receipt| {
                        crate::recording_library::auto::LibraryMutationGuard::try_acquire(
                            &snapshot.parent,
                        )
                        .and_then(|guard| {
                            crate::recording_library::auto::run_after_seal(
                                &guard,
                                snapshot.policy,
                                seal_time.expect("successful seal requires a timestamp"),
                                receipt,
                            )
                        })
                        .map_err(|error| error.to_string())
                    });
                let _ = tx.send(result);
                wake.request_repaint();
            });
        match spawn {
            Ok(_) => {
                self.managed_seal_rx = Some(rx);
                self.status = "正在封存录制…".into();
            }
            Err(error) => {
                self.managed_finishing = false;
                self.managed_auto_policy = None;
                self.managed_reserved = None;
                self.report_managed_seal_issue("录制封存失败", &path, error.to_string());
            }
        }
    }
    #[cfg(target_os = "macos")]
    fn publish_active_workbench(
        &mut self,
        recording: std::sync::Arc<crate::local_viewport::ActiveRecording>,
        window: crate::local_viewport::ActiveWindow,
    ) -> Result<(), String> {
        if self.active_paged_source.as_ref() != Some(&recording.source) {
            return Ok(());
        }
        if let Some(provider) = self
            .viewport_provider
            .as_mut()
            .filter(|p| p.is_active_recording() && p.source == recording.source)
        {
            let old_origin = i128::from(provider.bounds.first_ns);
            let grew = provider.advance_active(window)?;
            self.session.sections = provider
                .local_sections
                .iter()
                .map(|section| section.id)
                .collect();
            let shift = (old_origin - i128::from(provider.bounds.first_ns)) as f64 / 1e9;
            let duration = provider.bounds.duration_seconds().max(0.001);
            let through_id = provider.through_id;
            if shift != 0.0 {
                if let Some((at, horizon)) = self.live_wall_anchor {
                    self.live_wall_anchor = Some((at, (horizon + shift).max(duration)));
                }
                if let Some(frame) = &mut self.live_frame {
                    frame.end = frame.end.map(|end| end + shift);
                    frame.horizon = frame.horizon.map(|h| h + shift);
                    frame.overview = (frame.overview.0 + shift, frame.overview.1 + shift);
                }
            }
            if self.follow_live {
                if self.live_frame.is_none() {
                    let span = (self.view.1 - self.view.0).max(navigation::MIN_SPAN);
                    self.view = navigation::latest(duration, span, LIVE_TAIL_FRACTION);
                    self.begin_live_follow(span, (span * 2.0).max(duration.max(60.0)));
                } else if !self.live_clock_moving() {
                    let span = (self.view.1 - self.view.0).max(navigation::MIN_SPAN);
                    self.view = navigation::latest(duration, span, LIVE_TAIL_FRACTION);
                }
            } else if shift != 0.0 {
                self.view = (self.view.0 + shift, self.view.1 + shift);
            }
            self.selection = self.selection.map(|(a, b)| (a + shift, b + shift));
            self.playhead += shift;
            self.unsaved |= grew;
            self.status = format!(
                "本机录制已提交 {} 帧",
                theme::grouped_u64(through_id)
            );
            return Ok(());
        }
        let worker =
            crate::remote::range_view::RangeView::local_active(recording.clone(), window.clone())?;
        let provider = viewport_provider::ViewportProvider::new_active(worker, window)?;
        let mut session = Session::new_live(recording.metadata.clone())?;
        session.sections = provider.local_sections.iter().map(|s| s.id).collect();
        session.select_section(session.sections[0]);
        let duration = provider.bounds.duration_seconds().max(0.001);
        let count = provider.through_id;
        self.load_source(
            session,
            format!("本机录制已提交 {} 帧", theme::grouped_u64(count)),
            ViewedSource::Capture(recording.source.interface.clone()),
        );
        self.active_paged_source = Some(recording.source.clone());
        self.view = if provider.is_appending(){ navigation::latest(duration,30.,LIVE_TAIL_FRACTION) }else{ (0.0,duration) };
        self.playhead = duration;
        self.follow_live = provider.is_appending();
        self.unsaved = true;
        self.viewport_provider = Some(provider);
        if self.follow_live {
            self.begin_live_follow(30.0, duration.max(60.0));
        }
        Ok(())
    }

    fn handle_capture_event(&mut self, event: platform::CaptureEvent) {
        let finished = match &event {
            platform::CaptureEvent::Finished { .. } => true,
            #[cfg(any(target_os = "macos", target_os = "windows", test))]
            platform::CaptureEvent::FinishedRecording { .. } => true,
            _ => false,
        };
        if finished && self.preparation.is_some() {
            self.capture_finish_pending = Some(event);
            self.prepare_barrier_required = true;
            return;
        }
        match event {
            #[cfg(target_os = "macos")]
            platform::CaptureEvent::CommittedPaged { recording, window } => {
                if self.active_paged_source.as_ref() != Some(&recording.source) {
                    return;
                }
                const TITLE: &str = "无法读取本机录制前缀";
                match self.publish_active_workbench(recording, window) {
                    Ok(()) => {
                        if self
                            .file_issue
                            .as_ref()
                            .is_some_and(|issue| issue.title == TITLE)
                        {
                            self.file_issue = None;
                        }
                    }
                    Err(error) => self.report_file_issue_with_guidance(
                        TITLE,
                        Path::new(""),
                        error,
                        Some("当前报文仍可查看。请检查录制文件是否可读及磁盘空间。"),
                    ),
                }
            }
            #[cfg(target_os = "macos")]
            platform::CaptureEvent::FinishedPaged { source, reason, kernel_dropped } => {
                use protocol_analyzer_core::{Knowledge, StopReason};
                let drops = kernel_dropped.map_or(Knowledge::Unknown, Knowledge::Known);
                if self.active_paged_source.as_ref() != Some(&source) {
                    return;
                }
                self.active_paged_source = None;
                if let Some(provider) = self
                    .viewport_provider
                    .as_mut()
                    .filter(|p| p.source == source)
                {
                    provider.stop_active();
                    let application_dropped = if matches!(reason, StopReason::Failed(_)) {
                        Knowledge::Unknown
                    } else {
                        Knowledge::Known(0)
                    };
                    self.session.finish_live(
                        reason.clone(),
                        drops,
                        application_dropped,
                        Knowledge::Unknown,
                    );
                    let lang = crate::theme::thread_language();
                    self.status = match reason {
                        StopReason::Failed(error) => {
                            if lang.is_en() {
                                format!(
                                    "Capture failed: {error}; previously committed recording prefix can be saved."
                                )
                            } else {
                                format!("采集失败：{error}；可保存此前已提交的录制前缀。")
                            }
                        }
                        _ => match kernel_dropped {
                            Some(n) if n > 0 => {
                                if lang.is_en() {
                                    format!(
                                        "Stopped. Kernel dropped {} frames; received packets can still be saved.",
                                        theme::grouped_u64(n)
                                    )
                                } else {
                                    format!(
                                        "已停止。内核丢包 {}，已收到的报文仍可保存。",
                                        theme::grouped_u64(n)
                                    )
                                }
                            }
                            _ => crate::i18n::t(
                                lang,
                                "Capture stopped; original recording is ready to save.",
                                "采集已停止，可以保存原始记录。",
                            )
                            .into(),
                        },
                    };
                } else {
                    self.finish_capture(reason, drops, 0, None);
                }
            }
            #[cfg(any(target_os = "macos", test))]
            platform::CaptureEvent::Batch {
                source,
                observations,
            } => {
                self.append_capture_batch(source, CaptureBatch::Plain(observations));
            }
            platform::CaptureEvent::BatchWithEvidence { source, frames } => {
                self.append_capture_batch(source, CaptureBatch::Evidenced(frames));
            }
            platform::CaptureEvent::Finished {
                reason,
                kernel_dropped,
                queue_dropped,
            } => {
                self.finish_capture(reason, kernel_dropped, queue_dropped, None);
            }
            #[cfg(any(target_os = "macos", target_os = "windows", test))]
            platform::CaptureEvent::FinishedRecording {
                reason,
                kernel_dropped,
                queue_dropped,
                recording,
            } => {
                let (recording, open_error) = match recording {
                    Ok(file) => (file, None),
                    Err(error) => (None, Some(error)),
                };
                self.finish_capture(reason, kernel_dropped, queue_dropped, Some(recording));
                if let Some(error) = open_error {
                    self.report_original_recording_issue(error);
                }
            }
            platform::CaptureEvent::Status(status) => {
                if self.capture_ingest_failed {
                    return;
                }
                self.status = if self.capture_session_started {
                    status
                } else if crate::theme::thread_language().is_en() {
                    format!("{status}; existing data remains displayed.")
                } else {
                    format!("{status}；当前仍显示原有数据。")
                };
            }
        }
    }
    fn is_actively_streaming(&self) -> bool {
        self.capture.capabilities().active || self.remote_appending
    }

    /// The recorder can remain busy after the last index commit, for
    /// example while saving. A sealed data source cannot acquire a later
    /// packet. Keep pumping lifecycle events without moving the time ruler.
    fn live_clock_moving(&self) -> bool {
        if !self.is_actively_streaming() || self.remote_catching_up {
            return false;
        }
        self.viewport_provider.as_ref().is_none_or(|provider| {
            !(provider.is_active_recording() || provider.is_remote_indexed())
                || provider.is_appending()
        })
    }

    fn refresh_capture_filter(&mut self) {
        if self.capture_filter_dirty
            && (!self.is_actively_streaming()
                || self.capture_filter_updated.elapsed().as_millis() >= 100)
        {
            self.rebuild_filter();
            self.capture_filter_dirty = false;
            self.capture_filter_updated = Instant::now();
        }
    }

    fn window_obscured(ctx: &egui::Context) -> bool {
        ctx.input(|i| {
            let vp = i.viewport();
            vp.minimized == Some(true)
                || vp.inner_rect
                    .is_some_and(|r| r.width() <= 0.0 || r.height() <= 0.0)
        })
    }

    fn is_window_obscured(&self, ctx: &egui::Context) -> bool {
        self.window_hidden_to_tray || Self::window_obscured(ctx)
    }

    fn window_unfocused(ctx: &egui::Context) -> bool {
        ctx.input(|i| i.viewport().focused == Some(false) || !i.focused)
    }

    fn update_capture(&mut self, ctx: &egui::Context) {
        if self.capture.poll_interface_discovery() {
            request_paced_repaint(ctx, 100);
        }
        self.drain_preparations();
        if self.prepare_outstanding > 0 || self.capture_finish_pending.is_some() {
            request_paced_repaint(ctx, 16);
            if ctx.input(|i| i.viewport().close_requested()) {
                crate::platform_window::cancel_close_and_reveal(ctx);
                self.status = "正在处理最后的采集数据，请稍后关闭窗口。".into();
            }
        }
        if self.capture.capabilities().active {
            let events = if self.prepare_pending.is_empty() {
                self.capture.poll()
            } else {
                Vec::new()
            };
            let had_preparation = self.preparation.is_some();
            for event in events {
                self.handle_capture_event(event);
            }
            if !had_preparation {
                if let Some(worker) = self.preparation.as_mut() {
                    worker.set_repaint_ctx(ctx.clone());
                }
            }
            if self.prepare_outstanding > 0 || self.capture_finish_pending.is_some() {
                request_paced_repaint(ctx, 16);
            }
        }
        self.publish_live_frame();
        if self.is_actively_streaming() {
            let obscured = self.is_window_obscured(ctx);
            if obscured {
                if self.remote_appending || !self.capture.wakes_viewer() {
                    request_paced_repaint(ctx, 1000);
                }
            } else if self.timeline_navigation_busy(ctx) {
                request_paced_repaint(ctx, 16);
            } else if self.follow_live && self.live_clock_moving() {
                let cadence_ms = if Self::window_unfocused(ctx) { 100 } else { 33 };
                request_paced_repaint(ctx, cadence_ms);
            } else if self.remote_appending || !self.capture.wakes_viewer() {
                let recent_packet = self
                    .last_live_packet_at
                    .is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(500));
                let user_active = ctx.input(|i| {
                    i.pointer.any_down() || i.raw_scroll_delta != Vec2::ZERO || !i.events.is_empty()
                });
                request_paced_repaint(ctx, if recent_packet || user_active { 33 } else { 250 });
            }
        }
        if self.capture.capabilities().active && ctx.input(|i| i.viewport().close_requested()) {
            crate::platform_window::cancel_close_and_reveal(ctx);
            self.status = match self.capture.phase() {
                platform::CapturePhase::Starting => "请先取消授权或启动，再关闭窗口。",
                platform::CapturePhase::Stopping => "正在停止，请稍后关闭窗口。",
                _ => "请先停止采集，再关闭窗口。",
            }
            .into();
        }
    }
    fn workspace_header(&mut self, ctx: &egui::Context, other_capture_saving: bool) -> Rect {
        let indexed_workbench = self
            .opened_index
            .as_ref()
            .is_some_and(|index| index.workbench);
        let can_change = !self.capture_busy()
            && self.open_rx.is_none()
            && self.indexed_save_rx.is_none()
            && self.capture_save.is_none();
        self.source_bar(ctx, indexed_workbench, can_change);
        if self.remote.open {
            let banner = self.remote.show_workspace_banner_with_error(
                ctx,
                self.remote_feed_error
                    .as_ref()
                    .map(RemoteFeedError::details),
            );
            if banner.retry_feed && self.capture_save.is_none() {
                ctx.data_mut(|data| data.insert_temp(egui::Id::new("remote-retry"), true));
                ctx.request_repaint();
            }
        } else if !indexed_workbench && !self.demo_banner_dismissed && self.is_demo_source() {
            self.show_demo_banner(ctx);
        }

        if !self.remote.open
            && self.capture.permission_denied
            && !self.capture.permission_banner_dismissed
        {
            self.show_local_permission_banner(ctx);
        }

        let open_issue = self.open_issue.as_ref().filter(|_| !self.remote.open);
        if let Some(issue) = open_issue {
            let lang = crate::i18n::current(ctx);
            let fname = issue
                .path
                .file_name()
                .unwrap_or(issue.path.as_os_str())
                .to_string_lossy();
            let ui_issue = theme::UiIssue {
                title: crate::i18n::t(lang, "Open Failed", "打开失败").into(),
                guidance: Some(if lang.is_en() {
                    format!("{fname} · Keeping currently loaded data")
                } else {
                    format!("{fname} · 保留当前查看的数据")
                }),
                technical_detail: Some(format!("{}\n{}", issue.path.display(), issue.message)),
            };
            let (retry, dismiss) = Self::file_issue_panel(
                ctx,
                &ui_issue,
                can_change.then_some(crate::i18n::t(lang, "Retry", "重试")),
            );
            if retry {
                if matches!(issue.kind, OpenKind::Capture) {
                    self.request_action(Action::RetryOpen, ctx);
                } else {
                    self.execute_action(Action::RetryOpen, ctx);
                }
            } else if dismiss {
                self.open_issue = None;
                self.status.clear();
            }
        } else if let Some(issue) = &self.file_issue {
            if Self::file_issue_panel(ctx, issue, None).1 {
                if self.status == issue.title {
                    self.status.clear();
                }
                self.file_issue = None;
            }
        }
        self.workspace_footer(ctx, indexed_workbench, other_capture_saving)
    }

    fn file_issue_panel(
        ctx: &egui::Context,
        issue: &theme::UiIssue,
        action: Option<&str>,
    ) -> (bool, bool) {
        let dismiss_label = crate::i18n::tr(ctx, "Dismiss", "关闭提示");
        egui::TopBottomPanel::top("file-issue")
            .frame(
                egui::Frame::new()
                    .fill(theme::PANEL)
                    .inner_margin(egui::Margin::symmetric(14, 4)),
            )
            .show(ctx, |ui| {
                let retry = theme::show_ui_issue(ui, &issue.title, issue, action);
                (retry, ui.add(theme::compact_button(dismiss_label)).clicked())
            })
            .inner
    }

    fn is_demo_source(&self) -> bool {
        matches!(
            self.viewed_source,
            ViewedSource::Example("演示流量" | "合成流量")
        )
    }

    fn show_demo_banner(&mut self, ctx: &egui::Context) {
        let lang = crate::i18n::current(ctx);
        let banner_text = crate::i18n::t(
            lang,
            "Viewing sample traffic. Drop a capture file or click Start Capture to inspect your network.",
            "正在查看演示流量。拖入抓包文件，或点「开始采集」查看自己的网络。",
        );
        egui::TopBottomPanel::top("demo-banner")
            .frame(
                egui::Frame::new()
                    .fill(theme::BANNER_BG)
                    .inner_margin(egui::Margin::symmetric(12, 3)),
            )
            .show_separator_line(false)
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                ui.painter().hline(
                    rect.x_range(),
                    rect.bottom() - 0.5,
                    Stroke::new(1.0_f32, theme::BANNER_BORDER),
                );
                ui.horizontal(|ui| {
                    let (_, dot) = ui.allocate_space(Vec2::splat(8.0));
                    ui.painter().circle_filled(dot.center(), 3.0, theme::ACCENT);
                    let close_slot = theme::COMPACT_HEIGHT;
                    let label_width = (ui.available_width() - close_slot - theme::CONTROL_GAP).max(20.0);
                    ui.add_sized(
                        [label_width, 20.0],
                        egui::Label::new(
                            egui::RichText::new(banner_text)
                                .size(12.0)
                                .color(theme::ACCENT_STRONG),
                        )
                        .truncate()
                        .halign(egui::Align::Min),
                    )
                    .on_hover_text(banner_text);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if theme::controls::dismiss(
                            ui,
                            crate::i18n::t(lang, "Dismiss sample banner", "关闭演示提示"),
                        )
                        .clicked()
                        {
                            self.demo_banner_dismissed = true;
                            ctx.request_repaint();
                        }
                    });
                });
            });
    }

    fn show_local_permission_banner(&mut self, ctx: &egui::Context) {
        let lang = crate::i18n::current(ctx);
        let spec = local_permission_banner_spec_localized(lang, LocalBannerPlatform::current());
        let mut dismissed = false;
        egui::TopBottomPanel::top("local-capture-permission-banner")
            .frame(
                egui::Frame::new()
                    .fill(theme::ERROR_SURFACE)
                    .inner_margin(egui::Margin::symmetric(12, 4)),
            )
            .show_separator_line(false)
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                ui.painter().hline(
                    rect.x_range(),
                    rect.bottom() - 0.5,
                    Stroke::new(1.0_f32, theme::with_alpha(theme::ERROR, 72)),
                );
                ui.horizontal_wrapped(|ui| {
                    theme::control_row(ui);
                    let (_, dot) = ui.allocate_space(Vec2::splat(10.0));
                    ui.painter().circle_filled(dot.center(), 3.5, theme::ERROR);
                    ui.label(
                        egui::RichText::new(spec.headline)
                            .size(theme::CAPTION_TEXT_SIZE)
                            .strong()
                            .color(theme::ERROR),
                    );
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(spec.detail)
                                .size(theme::CAPTION_TEXT_SIZE)
                                .color(theme::INK),
                        )
                        .wrap(),
                    )
                    .on_hover_text(spec.detail);
                    if ui
                        .add(theme::control_button(crate::i18n::t(
                            lang,
                            "Dismiss",
                            "关闭提示",
                        )))
                        .on_hover_text(crate::i18n::t(
                            lang,
                            "Dismiss local capture permission notice",
                            "关闭本地采集权限提示",
                        ))
                        .clicked()
                    {
                        dismissed = true;
                    }
                });
            });
        if dismissed {
            self.capture.permission_banner_dismissed = true;
            ctx.request_repaint();
        }
    }

    fn workbench_time_range(&self) -> (f64, f64) {
        let (a, b) = self.selection.unwrap_or(self.view);
        let end = a.max(b);
        (
            a.min(b),
            if self.selection.is_some() {
                end
            } else {
                (end + 1e-9).max(end.next_up())
            },
        )
    }

    fn show_workbench_timeline(&mut self, ctx: &egui::Context) -> Rect {
        egui::TopBottomPanel::top("workbench-timeline")
            .frame(theme::surfaces::canvas_panel_frame(2, 6))
            .show_separator_line(false)
            .show(ctx, |ui| {
                // The panel measures its contents this pass. Its saved height can
                // still describe the previous collapsed or expanded layout.
                let available = ctx.available_rect();
                ui.set_clip_rect(available.intersect(ctx.screen_rect()));
                ui.set_max_height((available.height() - 8.0).max(0.0));
                theme::surfaces::card_frame().show(ui, |ui| {
                    let before = (self.view, self.selection, self.overview_context);
                    self.timeline_toolbar(ui);
                    let magnetic_id = egui::Id::new(timeline_ui::TIMELINE_MAGNETIC_LIVE_READY_KEY);
                    ui.ctx().data_mut(|data| {
                        data.insert_temp(
                            magnetic_id,
                            self.magnetic_live_ready && !self.follow_live,
                        );
                    });
                    self.timeline(ui, true);
                    let topology_hover = (self.main_view == MainView::Topology)
                        .then_some(self.topology_hover_frac)
                        .flatten();
                    self.timeline_hover_frac =
                        self.timeline_with_hover(ui, false, topology_hover);
                    ui.ctx().data_mut(|data| {
                        data.insert_temp(
                            magnetic_id,
                            self.magnetic_live_ready && !self.follow_live,
                        );
                    });
                    if self.replay_active && self.can_replay() {
                        self.replay_controls(ui);
                    }
                    let progress = self.tracks_visibility(ui.ctx());
                    let remaining = ctx.available_rect().bottom() - ui.cursor().top();
                    let target_h = workspace_layout::tracks_height(
                        remaining,
                        self.filter_panel_open && self.main_view == MainView::Packets,
                    );
                    let anim_h = self
                        .timeline_tracks_memo
                        .settled_height
                        .filter(|(gen, h)| *gen == self.session_generation && *h > 0.0)
                        .map_or(target_h, |(_, h)| h.min(target_h));
                    let visible_h = anim_h * progress;
                    let show_tracks = if self.timeline_tracks_expanded {
                        progress > 0.0
                    } else {
                        visible_h >= 1.0
                    };
                    let target = if self.timeline_tracks_expanded {
                        1.0
                    } else {
                        0.0
                    };
                    self.timeline_tracks_memo.visible = show_tracks;
                    self.timeline_tracks_memo.visibility_pass = Some(ui.ctx().cumulative_pass_nr());
                    self.timeline_tracks_memo.animating = if show_tracks {
                        (progress - target).abs() > 1e-4
                    } else {
                        self.timeline_tracks_expanded && progress < 1.0
                    };
                    if show_tracks {
                        if self.timeline_tracks_expanded && progress >= 1.0 {
                            let before_y = ui.cursor().top();
                            self.timeline_tracks_with_height(ui, target_h);
                            let used_h = (ui.cursor().top() - before_y).clamp(1.0, target_h);
                            self.timeline_tracks_memo.settled_height =
                                Some((self.session_generation, used_h));
                        } else {
                            let width = ui.available_width().max(0.0);
                            let (rect, _) = ui.allocate_exact_size(
                                Vec2::new(width, visible_h),
                                egui::Sense::hover(),
                            );
                            let mut tracks_ui = ui.new_child(
                                egui::UiBuilder::new()
                                    .id_salt(("timeline-tracks-container", self.session_generation))
                                    .max_rect(Rect::from_min_size(
                                        rect.min,
                                        Vec2::new(rect.width(), target_h),
                                    ))
                                    .layout(egui::Layout::top_down(egui::Align::Min)),
                            );
                            tracks_ui.set_clip_rect(rect.intersect(ui.clip_rect()));
                            self.timeline_tracks_with_height(&mut tracks_ui, target_h);
                        }
                    } else {
                        if !self.indexed_lanes.is_empty() {
                            self.indexed_lanes.clear();
                            let selected = match self.track_scope {
                                TrackScope::Custom(id) | TrackScope::RecordedName(id, _) => {
                                    Some(id)
                                }
                                _ => None,
                            };
                            self.session.set_custom_track_demand(selected);
                        }
                        if let Some(p) =
                            self.viewport_provider.as_mut().filter(|p| p.is_local())
                        {
                            p.close_catalog();
                            self.timeline_tracks_memo.paged_geometry.clear();
                            self.timeline_tracks_memo.paged_bins.clear();
                        }
                    }
                    if before != (self.view, self.selection, self.overview_context) {
                        ui.ctx().request_repaint();
                    }
                });
            })
            .response
            .rect
    }

    fn apply_filter_outcome(
        &mut self,
        ctx: &egui::Context,
        outcome: workbench_integration::Outcome,
    ) {
        if outcome.packets != (self.main_view == MainView::Packets) {
            self.sync_packets_view(ctx);
        }
        if let Some(filter) = outcome.filter {
            self.apply_packet_filters(filter);
            ctx.request_repaint();
        }
        if outcome.add_track {
            if let Some((name, existed, hidden)) = self.pin_applied_filter() {
                self.status = if crate::i18n::is_en(ctx) {
                    match (existed, hidden) {
                        (true, true) => format!("Restored track: {name}"),
                        (true, false) => format!("Track already exists: {name}"),
                        _ => format!("Created track: {name}"),
                    }
                } else {
                    let message = match (existed, hidden) {
                        (true, true) => "已恢复轨道",
                        (true, false) => "已有轨道",
                        _ => "已创建轨道",
                    };
                    format!("{message}：{name}")
                };
                theme::push_toast(ctx, theme::ToastKind::Success, self.status.clone());
            }
        }
    }

    fn show_compact_filter(&mut self, ui: &mut egui::Ui, navigating_timeline: bool) {
        let generation = self.session_generation;
        let track = match self.track_scope {
            TrackScope::Custom(id) => self.custom_track(id).cloned(),
            _ => None,
        };
        if let Some(track) = track.as_ref().filter(|track| track.flow_key.is_none()) {
            let name = track.custom_name.as_deref().unwrap_or_default();
            if let Some((name, filter)) = track_conditions::show(ui, track.id, name, &track.filter) {
                self.update_custom_track(track.id, name, filter);
                workbench_integration::invalidate(ui.ctx(), generation);
            }
        }
        let track_filter = track.as_ref().map(|track| &track.filter);
        let outcome =
            if let Some(provider) = self.viewport_provider.as_ref().filter(|p| p.is_local()) {
                let matching_frames = provider.local_packet_count();
                let (protocol_facets, facets_pending) = provider.protocol_facets_snapshot();
                let (analytics, analytics_pending) = provider.local_analytics_snapshot();
                let filter_error = provider
                    .filter_error
                    .as_deref()
                    .or(provider.error.as_deref());
                workbench_integration::show_compact_local_paged(
                    ui,
                    generation,
                    &self.packet_filters,
                    workbench_integration::LocalPagedFacets {
                        matching_frames,
                        count_pending: matching_frames.is_none() && filter_error.is_none(),
                        protocol_facets,
                        facets_pending: facets_pending && filter_error.is_none(),
                        analytics,
                        analytics_pending: analytics_pending && filter_error.is_none(),
                        filter_error,
                    },
                    track_filter,
                )
            } else {
                let scope = self.indexed_scope().unwrap_or(PageScope::Overall);
                workbench_integration::show_compact_panel(
                    ui,
                    generation,
                    &self.session,
                    self.frame_query(scope),
                    self.workbench_time_range(),
                    &self.packet_filters,
                    self.replay_active
                        .then_some((self.playhead, self.replay_cursor)),
                    track_filter,
                    navigating_timeline,
                )
            };
        if let (Some(track), Some(filter)) = (&track, outcome.track_filter.as_ref()) {
            if track.flow_key.is_none() {
                self.update_custom_track(
                    track.id,
                    track.custom_name.clone().unwrap_or_default(),
                    filter.clone(),
                );
                workbench_integration::invalidate(ui.ctx(), generation);
            }
        }
        self.apply_filter_outcome(ui.ctx(), outcome);
    }

    fn show_main_workspace(&mut self, ui: &mut egui::Ui, navigating_timeline: bool) {
        let ctx = ui.ctx().clone();
        workbench_integration::sync_packet_filter(
            &ctx,
            self.session_generation,
            &self.packet_filters,
        );
        if self.main_view == MainView::Packets && self.show_all_packets(&ctx) {
            // Suspend the drawer as a whole, including its hit targets and
            // facet queries. Its open state survives a return to the search.
            self.all_packet_list(ui);
            return;
        }
        let progress = theme::animate_presence(
            &ctx,
            egui::Id::new(("filter-panel-presence", self.session_generation)),
            self.filter_panel_open,
            theme::MOTION_PANEL_SECS,
            reduce_workbench_motion(&ctx),
        );
        let mut canvas = ui.available_rect_before_wrap();
        if progress > 0.0 {
            let tracks_open = if self.timeline_tracks_memo.visibility_pass
                == Some(ctx.cumulative_pass_nr())
            {
                self.timeline_tracks_memo.visible
            } else {
                self.tracks_visibility(&ctx) > 0.0
            };
            let split = workspace_layout::Workspace {
                view: self.main_view,
                screen_height: ctx.screen_rect().height(),
                expanded: tracks_open || self.replay_active,
                indexed: self.viewport_provider.as_ref().is_some_and(|p| p.is_local()),
                editing_track: matches!(self.track_scope, TrackScope::Custom(id)
                    if self.custom_track(id).is_some_and(|t| t.flow_key.is_none())),
            }.split(canvas, progress);
            canvas = split.content;
            ui.painter().line_segment(split.separator, Stroke::new(1.0_f32, theme::HAIRLINE));
            let mut panel = ui.new_child(
                egui::UiBuilder::new()
                    .id_salt("workspace-filter")
                    .max_rect(split.panel),
            );
            panel.set_clip_rect(ui.clip_rect().intersect(split.clip));
            if split.side {
                if self.main_view == MainView::Packets {
                    ui.set_max_width(canvas.width());
                    ui.set_clip_rect(ui.clip_rect().intersect(canvas));
                }
            } else {
                ui.allocate_space(Vec2::new(canvas.width(), split.clip.height()));
            }
            self.show_compact_filter(&mut panel, navigating_timeline);
        }

        let mut topology_hover = None;
        match self.main_view {
            MainView::Topology => {
                self.paged_map.mode = self.paged_map.options.mode;
                topology_ui::indexed::activate(&ctx, &self.paged_map.options);
                let mut topology = ui.new_child(
                    egui::UiBuilder::new()
                        .id_salt(("workspace-topology", self.session_generation))
                        .max_rect(canvas),
                );
                topology.set_clip_rect(ui.clip_rect().intersect(canvas));
                if self.investigation.comparing {
                    self.comparison_canvas(&mut topology);
                    self.topology_hover_frac = None;
                    return;
                }
                {
                    let timeline_hover = self.timeline_hover_frac;
                    let allow_topology_escape = self.allow_topology_escape(&ctx);
                    topology_ui::set_allow_escape(&ctx, allow_topology_escape);
                    let graph = if self.viewport_provider.as_ref().is_some_and(|p| p.is_local()) {
                        match self.indexed_topology(&ctx, canvas) {
                            Ok(Some(graph)) => graph,
                            Ok(None) => {
                                topology.horizontal(|ui| {
                                    ui.spinner();
                                    ui.weak(crate::i18n::tr(
                                        &ctx,
                                        "Organizing relationships…",
                                        "正在整理通信关系…",
                                    ));
                                });
                                return;
                            }
                            Err(error) => {
                                let msg = if crate::i18n::is_en(&ctx) {
                                    format!("Unable to display topology · {error}")
                                } else {
                                    format!("暂时无法显示通信关系 · {error}")
                                };
                                topology.weak(msg);
                                return;
                            }
                        }
                    } else {
                        self.current_topology_in(&ctx, canvas)
                    };
                    if graph.view_range.is_none() {
                        topology.weak(crate::i18n::tr(
                            &ctx,
                            "Analyzing packet relationships…",
                            "正在分析报文关系…",
                        ));
                        return;
                    }
                    let output =
                        topology_ui::show_topology_synced(&mut topology, graph, timeline_hover);
                    self.paged_map.options = topology_ui::indexed::options(&ctx);
                    self.paged_map.mode = self.paged_map.options.mode;
                    let stale = self.viewport_provider.as_ref().is_some_and(|p|p.is_local()) && self.paged_map.preview;
                    if stale {
                        let area = canvas.shrink(8.);
                        topology.painter().text(
                            area.right_bottom(),
                            egui::Align2::RIGHT_BOTTOM,
                            crate::i18n::tr(&ctx, "Updating…", "更新中…"),
                            egui::FontId::proportional(12.),
                            theme::MUTED,
                        );
                    }
                    topology_hover = output.hover_frac;
                    if let Some(selection) = output.selection_update {
                        self.selection = selection;
                        if selection.is_some() {
                            self.follow_live = false;
                            self.live_frame = None;
                        }
                        if self.focused_selection != selection {
                            self.focused_selection = None;
                        }
                        self.rebuild_filter();
                        ctx.request_repaint();
                    }
                    let allow_when_stale = output.selection_update.is_some()
                        || matches!(
                            output.action,
                            Some(topology_ui::TopologyInteractiveAction::ClearSelection)
                        );
                    if let Some(action) = output.action.filter(|_| !stale || allow_when_stale) {
                        self.apply_topology_action(&ctx, action);
                    }
                }
            }
            MainView::Packets => self.packet_list(ui),
            MainView::Diagnostics => self.diagnostics_view(ui),
        }
        if self.topology_hover_frac != topology_hover {
            self.topology_hover_frac = topology_hover;
            ctx.request_repaint();
        }
    }

    fn workspace_footer(
        &mut self,
        ctx: &egui::Context,
        indexed_workbench: bool,
        other_capture_saving: bool,
    ) -> Rect {
        use platform::CapturePhase;

        let lang = crate::i18n::current(ctx);
        let remote = self.remote.open;
        let (mode, indicator) = if remote {
            (
                self.remote.source_status_localized(lang),
                if self.remote.is_connected() {
                    theme::ACTIVE
                } else {
                    theme::MUTED
                },
            )
        } else {
            match self.capture.phase() {
                CapturePhase::Starting => (
                    crate::i18n::t(lang, "Starting Capture", "等待采集"),
                    theme::ALERT,
                ),
                CapturePhase::Capturing => (
                    crate::i18n::t(lang, "Live Capture", "实时采集"),
                    theme::ACTIVE,
                ),
                CapturePhase::Stopping => (
                    crate::i18n::t(lang, "Stopping", "正在停止"),
                    theme::ALERT,
                ),
                CapturePhase::Idle if self.capture_busy() => (
                    crate::i18n::t(lang, "Processing", "正在处理"),
                    theme::ALERT,
                ),
                CapturePhase::Idle if self.open_rx.is_some() => (
                    crate::i18n::t(lang, "Opening File", "读取文件"),
                    theme::ACCENT,
                ),
                CapturePhase::Idle if self.awaiting_input() => {
                    (crate::i18n::t(lang, "Ready", "就绪"), theme::MUTED)
                }
                CapturePhase::Idle if self.session.format() == "live" => (
                    crate::i18n::t(lang, "Capture Stopped", "录制结束"),
                    theme::MUTED,
                ),
                CapturePhase::Idle if indexed_workbench => (
                    crate::i18n::t(lang, "Indexed Session", "索引工作台"),
                    theme::MUTED,
                ),
                CapturePhase::Idle => (
                    crate::i18n::t(lang, "Offline File", "离线查看"),
                    theme::MUTED,
                ),
            }
        };
        let (capture_summary, background_recording) = if remote {
            let (selected, background) = self.remote.footer_sessions(ctx);
            let coverage = if self.remote_header_only || self.remote.on_demand_head_active() {
                crate::i18n::t(lang, " · Headers only", " · 仅读取报文头")
            } else if self
                .viewport_provider
                .as_ref()
                .is_some_and(|provider| !provider.is_local())
                || (self.remote_base_offset > 0
                    || (!self.remote_complete && !self.session.packets.is_empty()))
            {
                crate::i18n::t(lang, " · Partial load", " · 部分读取")
            } else {
                ""
            };
            (format!("{selected}{coverage}"), background)
        } else {
            let (kind, title) = self.viewed_source.heading_localized(lang);
            (format!("{kind} · {title}"), None)
        };
        let quality = self.session.capture_quality();
        use protocol_analyzer_core::Knowledge;
        let known = |value: &Knowledge<u64>| match value {
            Knowledge::Known(n) => Some(*n),
            Knowledge::Unknown => None,
        };
        let remote_stats = remote
            .then(|| self.remote.selected_capture_stats())
            .flatten();
        let has_sample = !self.session.packets.is_empty()
            || (!remote && !indexed_workbench && self.viewport_provider.is_none());
        let counts = [
            (
                crate::i18n::t(lang, "Kernel drops", "内核丢包"),
                if remote {
                    remote_stats.as_ref().and_then(|s| s.kernel_dropped)
                } else {
                    known(&quality.dropped)
                },
            ),
            (
                crate::i18n::t(lang, "Queue drops", "队列丢包"),
                if remote {
                    remote_stats.as_ref().and_then(|s|s.queue_dropped)
                } else {
                    known(&quality.application_dropped)
                },
            ),
            (
                crate::i18n::t(lang, "Capture filtered", "采集过滤"),
                if remote {
                    None
                } else {
                    known(&quality.filtered)
                },
            ),
            (
                if remote {
                    crate::i18n::t(lang, "Loaded truncated", "已读取帧截断")
                } else {
                    crate::i18n::t(lang, "Truncated frames", "截断报文")
                },
                has_sample.then(|| self.remote_hydration.capture_truncated_count(&self.session)),
            ),
        ];
        let preparation = (remote && self.remote.is_connected() && self.remote_feed_error.is_none())
            .then(|| self.viewport_provider.as_ref()?.remote_preparation())
            .flatten()
            .map(|(indexed, total)| {
                ctx.request_repaint_after(std::time::Duration::from_millis(150));
                let percent = u128::from(indexed) * 100 / u128::from(total);
                if lang.is_en() {
                    format!(
                        "Preparing remote recording {percent}% · {} / {} frames",
                        theme::grouped_u64(indexed),
                        theme::grouped_u64(total),
                    )
                } else {
                    format!(
                        "正在准备远端录制 {percent}% · {} / {} 帧",
                        theme::grouped_u64(indexed),
                        theme::grouped_u64(total),
                    )
                }
            });
        let feedback = if self
            .file_issue
            .as_ref()
            .is_some_and(|issue| issue.title == self.status)
            || (self.open_issue.is_some() && !remote && self.status.starts_with("无法打开 "))
            || self.status.starts_with("已打开抓包文件，共 ")
            || self.status.starts_with("Opened capture file with ")
        {
            ""
        } else if remote {
            self.remote
                .listen_feedback_localized(lang)
                .or(preparation.as_deref())
                .unwrap_or(if self.remote_feed_error.is_some() {
                    ""
                } else {
                    &self.status
                })
        } else {
            &self.status
        };
        let feedback = if feedback == mode || (self.open_rx.is_some() && !remote && self.awaiting_input()) {
            ""
        } else {
            feedback
        };
        egui::TopBottomPanel::bottom("workspace-status")
            .frame(theme::surfaces::canvas_panel_frame(0, 4))
            .show_separator_line(false)
            .show(ctx, |ui| {
                theme::controls::compact_row(ui);
                if self.open_rx.is_some() && (remote || !self.awaiting_input()) {
                    self.opening.show(ui, true);
                    return;
                }
                ui.horizontal_wrapped(|ui| {
                    theme::controls::text_menu(
                        ui,
                        egui::RichText::new(mode)
                            .strong()
                            .color(indicator)
                            .size(theme::CAPTION_TEXT_SIZE),
                        |ui| {
                            ui.strong(&capture_summary);
                            if let Some(background) = &background_recording {
                                ui.label(background);
                            }
                            if !remote {
                                if let Some(interface) = self
                                    .session
                                    .capture_source()
                                    .and_then(|s| s.interface.as_deref())
                                {
                                    ui.label(format!(
                                        "{} {interface}",
                                        crate::i18n::t(lang, "Capture interface", "采集网卡")
                                    ));
                                }
                            }
                        },
                    )
                    .response
                    .on_hover_text(crate::i18n::t(lang, "Source & status", "来源与状态"));
                    theme::controls::text_menu(
                        ui,
                        egui::RichText::new(crate::i18n::t(lang, "Quality", "质量摘要"))
                            .size(theme::CAPTION_TEXT_SIZE),
                        |ui| {
                            for (label, value) in counts {
                                let value = value.map_or_else(
                                    || crate::i18n::t(lang, "Unknown", "未知").into(),
                                    |n| {
                                        if lang.is_en() {
                                            theme::grouped_u64(n)
                                        } else {
                                            format!("{} 条", theme::grouped_u64(n))
                                        }
                                    },
                                );
                                ui.label(format!("{label}  {value}"));
                            }
                            if let Some(s) = &remote_stats {
                                if let Some(lost) = s.observed_uncommitted.filter(|v| *v > 0) {
                                    let text = if lang.is_en() {
                                        format!("Uncommitted  {} frames", theme::grouped_u64(lost))
                                    } else {
                                        format!("未写入录制  {} 帧", theme::grouped_u64(lost))
                                    };
                                    ui.label(text);
                                }
                                if let Some(peak) = s.peak_queued_frames {
                                    let text = if lang.is_en() {
                                        format!("Queue peak  {} frames", theme::grouped_u64(peak))
                                    } else {
                                        format!("队列峰值  {} 帧", theme::grouped_u64(peak))
                                    };
                                    ui.label(text);
                                }
                            }
                        },
                    );
                    let shortcut_btn = theme::controls::text_menu(
                        ui,
                        egui::RichText::new(crate::i18n::t(lang, "Shortcuts", "快捷键"))
                            .color(theme::MUTED)
                            .size(theme::CAPTION_TEXT_SIZE),
                        |ui| {
                            ui.strong(crate::i18n::t(lang, "Keyboard Shortcuts", "快捷键速查"));
                            ui.add_space(4.0);
                            egui::Grid::new("workspace-shortcut-cheatsheet")
                                .num_columns(2)
                                .spacing([14.0, 4.0])
                                .show(ui, |ui| {
                                    let shortcuts: [(std::borrow::Cow<'static, str>, &'static str);
                                        14] = [
                                        (
                                            theme::shortcut_label("K").into(),
                                            crate::i18n::t(
                                                lang,
                                                "Command palette / jump to frame",
                                                "打开命令面板 / 跳转帧",
                                            ),
                                        ),
                                        (
                                            format!("{} / /", theme::shortcut_label("F")).into(),
                                            crate::i18n::t(lang, "Quick search packets", "快速搜索报文"),
                                        ),
                                        (
                                            "g".into(),
                                            crate::i18n::t(lang, "Jump by frame (#N)", "按帧号跳转 (#帧号)"),
                                        ),
                                        (
                                            "j / k / ↑ / ↓".into(),
                                            crate::i18n::t(lang, "Next / previous packet", "下一条 / 上一条报文"),
                                        ),
                                        (
                                            "Enter".into(),
                                            crate::i18n::t(lang, "Inspect selected packet", "打开当前报文详情"),
                                        ),
                                        (
                                            "i".into(),
                                            crate::i18n::t(lang, "Toggle inspector", "展开 / 收起检视器"),
                                        ),
                                        (
                                            "x".into(),
                                            crate::i18n::t(lang, "Toggle raw bytes (Hex)", "展开 / 收起原始字节 (Hex)"),
                                        ),
                                        (
                                            "l".into(),
                                            crate::i18n::t(lang, "Toggle Follow Live", "切换跟随最新流量"),
                                        ),
                                        (
                                            "f".into(),
                                            crate::i18n::t(lang, "Focus selection / live edge", "定位时间选区 / 跟随实时"),
                                        ),
                                        (
                                            "0".into(),
                                            crate::i18n::t(lang, "Reset timeline zoom", "重置时间轴缩放"),
                                        ),
                                        (
                                            "Space".into(),
                                            crate::i18n::t(lang, "Play / pause replay", "播放 / 暂停回放"),
                                        ),
                                        (
                                            format!(
                                                "{} / {}",
                                                theme::shortcut_label("O"),
                                                theme::shortcut_label("S")
                                            )
                                            .into(),
                                            crate::i18n::t(lang, "Open / save capture file", "打开 / 保存抓包文件"),
                                        ),
                                        (
                                            "Esc".into(),
                                            crate::i18n::t(lang, "Close inspector or modal", "关闭详情或弹窗"),
                                        ),
                                        (
                                            theme::shortcut_label("C").into(),
                                            crate::i18n::t(lang, "Copy selection", "复制选中内容"),
                                        ),
                                    ];
                                    for (key, desc) in shortcuts {
                                        ui.label(
                                            egui::RichText::new(key.as_ref())
                                                .font(egui::FontId::proportional(
                                                    theme::CAPTION_TEXT_SIZE,
                                                ))
                                                .strong()
                                                .color(theme::ACCENT_STRONG),
                                        );
                                        ui.label(
                                            egui::RichText::new(desc)
                                                .size(theme::CAPTION_TEXT_SIZE)
                                                .color(theme::INK),
                                        );
                                        ui.end_row();
                                    }
                                });
                        },
                    );
                    shortcut_btn.response.on_hover_text(crate::i18n::t(
                        lang,
                        "View keyboard shortcuts",
                        "查看常用键盘快捷键",
                    ));

                    let mut has_meta = false;
                    let sep = |ui: &mut egui::Ui, has_meta: &mut bool| {
                        if *has_meta {
                            ui.label(
                                egui::RichText::new("·")
                                    .color(theme::MUTED)
                                    .size(theme::CAPTION_TEXT_SIZE),
                            );
                        }
                        *has_meta = true;
                    };
                    if self.capture_save.is_some() || other_capture_saving {
                        sep(ui, &mut has_meta);
                        ui.label(
                            egui::RichText::new(crate::i18n::t(
                                lang,
                                "Saving capture…",
                                "正在保存抓包…",
                            ))
                            .color(theme::ALERT)
                            .size(theme::CAPTION_TEXT_SIZE),
                        );
                    }
                    if self.unsaved {
                        sep(ui, &mut has_meta);
                        ui.label(
                            egui::RichText::new(crate::i18n::t(lang, "Unsaved", "未保存"))
                                .color(theme::ALERT)
                                .size(theme::CAPTION_TEXT_SIZE),
                        );
                    }
                    match self.session.indexed_checkpoint_status() {
                        source::IndexedCheckpointStatus::Pending => {
                            sep(ui, &mut has_meta);
                            ui.label(
                                egui::RichText::new(crate::i18n::t(
                                    lang,
                                    "Saving index",
                                    "正在保存索引",
                                ))
                                .color(theme::ALERT)
                                .size(theme::CAPTION_TEXT_SIZE),
                            );
                        }
                        source::IndexedCheckpointStatus::Failed(error) => {
                            sep(ui, &mut has_meta);
                            let durable = self.session.indexed_durable_frames();
                            let title = if durable == 0 {
                                crate::i18n::t(lang, "Index save failed", "索引保存失败").into()
                            } else if lang.is_en() {
                                format!(
                                    "Index save failed · {} saved",
                                    theme::grouped_u64(durable as u64)
                                )
                            } else {
                                format!(
                                    "索引保存失败 · 已保存 {} 条",
                                    theme::grouped_u64(durable as u64)
                                )
                            };
                            ui.label(
                                egui::RichText::new(title)
                                    .color(theme::ERROR)
                                    .size(theme::CAPTION_TEXT_SIZE),
                            )
                            .on_hover_text(error);
                        }
                        _ => {}
                    }
                    if !feedback.is_empty() {
                        if ui.available_width() < 150.0 {
                            ui.end_row();
                        } else {
                            sep(ui, &mut has_meta);
                        }
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(feedback).size(theme::CAPTION_TEXT_SIZE),
                            )
                            .truncate(),
                        )
                        .on_hover_text(feedback);
                    }
                });
            })
            .response
            .rect
    }

    fn can_replay(&self) -> bool {
        !self.view_is_appending()
            && (self
                .viewport_provider
                .as_ref()
                .is_some_and(viewport_provider::ViewportProvider::is_local)
                || self
                    .session
                    .time_bounds(self.session.active_section)
                    .is_some())
    }

    fn view_is_appending(&self) -> bool {
        self.capture_busy()
            || self.remote_appending
            || self
                .viewport_provider
                .as_ref()
                .is_some_and(|provider| provider.is_appending())
    }

    // Selection is half-open for packets; the end itself is a valid stopped
    // playhead position so playback can reach the end without including it.
    fn replay_bounds(&self) -> (f64, f64) {
        let (first, last) =
            if let Some(provider) = self.viewport_provider.as_ref().filter(|p| p.is_local()) {
                (0.0, provider.bounds.duration_seconds())
            } else {
                self.session
                    .time_bounds(self.session.active_section)
                    .unwrap_or((0.0, self.session.duration()))
            };
        self.selection
            .map_or((first, last), |(a, b)| (a.min(b), a.max(b)))
    }

    fn replay_start(&mut self) {
        if let Some(provider) = self.viewport_provider.as_mut().filter(|p| p.is_local()) {
            provider.clear_step();
        }
        let (start, end) = self.replay_bounds();
        if !self.replay_active || self.playhead < start || self.playhead >= end {
            self.playhead = start;
        }
        self.replay_cursor = None;
        self.follow_live = false;
        self.live_frame = None;
        self.playing = true;
    }

    fn replay_seek(&mut self, time: f64) -> bool {
        if let Some(provider) = self.viewport_provider.as_mut().filter(|p| p.is_local()) {
            provider.clear_step();
        }
        let (start, end) = self.replay_bounds();
        let time = time.clamp(start, end);
        let was_playing = std::mem::replace(&mut self.playing, false);
        if self.replay_active && self.playhead == time && self.replay_cursor.is_none() {
            return was_playing;
        }
        self.playhead = time;
        self.replay_cursor = None;
        self.replay_active = true;
        self.rebuild_filter();
        true
    }

    fn replay_advance(&mut self, dt: f64) {
        let dt = dt.clamp(0.0, 0.25);
        let (start, end) = self.replay_bounds();
        self.playhead = (self.playhead.clamp(start, end) + dt).min(end);
        self.replay_cursor = None;
        if self.playhead >= end {
            self.playing = false;
        }
        self.rebuild_filter();
    }

    fn replay_step(&mut self, forward: bool) {
        if self.packet_query_pending() {
            return;
        }
        let playhead_ns = capture_clock::relative_ns(self.clock_origin(), self.playhead);
        let filters = self.local_scope_filters();
        if let Some(provider) = self.viewport_provider.as_mut().filter(|p| p.is_local()) {
            self.playing = false;
            self.replay_active = true;
            self.follow_live = false;
            self.live_frame = None;
            if let Some(playhead_ns) = playhead_ns {
                let filter = provider.local_filter(filters);
                if let Err(error) = filter
                    .and_then(|filter| provider.step(self.selection, filter, playhead_ns, forward))
                {
                    provider.filter_error = Some(error);
                }
            }
            return;
        }
        let (start, end) = self.replay_bounds();
        let end_exclusive = if self.selection.is_some() {
            end
        } else {
            end.next_up()
        };
        if self.playhead < start || self.playhead > end {
            self.playhead = self.playhead.clamp(start, end);
            self.replay_cursor = None;
        }
        let found = self.indexed_scope().and_then(|scope| {
            let query = self.frame_query(scope);
            self.session
                .with_frame_range(&query, start, end_exclusive, |range| {
                    range.step(self.playhead, self.replay_cursor, forward, |_| true)
                })
        });
        self.playing = false;
        self.replay_active = true;
        self.follow_live = false;
        self.live_frame = None;
        if let Some(cursor) = found {
            self.playhead = cursor.0;
            self.replay_cursor = Some(cursor);
        }
        self.rebuild_filter();
    }

    fn capture_action(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
    ) -> (Option<Rect>, Option<Rect>) {
        if !self.capture.capabilities().available {
            return (None, None);
        }
        let busy = self.capture_busy();
        let phase = self.capture.phase();
        let mut start_rect = None;
        let mut stop_rect = None;
        let lang = crate::i18n::current(ctx);
        let label = match phase {
            platform::CapturePhase::Idle if busy => crate::i18n::t(lang, "Working…", "正在处理…"),
            platform::CapturePhase::Starting => crate::i18n::t(lang, "Cancel Start", "取消启动"),
            platform::CapturePhase::Capturing => crate::i18n::t(lang, "Stop Capture", "停止采集"),
            _ => phase.button_localized(lang),
        };
        let enabled = phase != platform::CapturePhase::Stopping
            && (phase != platform::CapturePhase::Idle
                || (!busy && self.open_rx.is_none() && self.capture_save.is_none()));
        let primary = if phase == platform::CapturePhase::Idle {
            theme::prominent_action(ui, label, enabled, theme::ACCENT)
        } else {
            theme::soft_danger_action(ui, label, enabled, true)
        };
        if phase == platform::CapturePhase::Idle {
            primary.clone().on_hover_ui(|ui| {
                ui.label(if self.capture.interface.is_empty() {
                    crate::i18n::t(
                        lang,
                        "Select a capture interface in Settings first",
                        "先在设置中选择采集网卡",
                    )
                    .into()
                } else if lang.is_en() {
                    format!("Interface: {}", self.capture.interface)
                } else {
                    format!("采集网卡：{}", self.capture.interface)
                });
                if !self.capture.filter.trim().is_empty() {
                    let filter_line = if lang.is_en() {
                        format!("Capture filter: {}", self.capture.filter)
                    } else {
                        format!("采集条件：{}", self.capture.filter)
                    };
                    ui.label(filter_line);
                }
            });
            start_rect = Some(primary.rect);
        } else {
            stop_rect = Some(primary.rect);
        }
        if primary.clicked() {
            match phase {
                platform::CapturePhase::Idle if self.capture.interface.is_empty() => {
                    ctx.data_mut(|data| {
                        data.insert_temp(
                            egui::Id::new("settings-topic"),
                            settings::Topic::Recording,
                        )
                    });
                    self.show_settings = true;
                    self.status = crate::i18n::t(
                        lang,
                        "Select an interface first; refresh interfaces if the list is empty.",
                        "请先选择网卡；若列表为空，可刷新网卡。",
                    )
                    .into();
                }
                platform::CapturePhase::Idle => self.request_action(Action::Start, ctx),
                platform::CapturePhase::Starting | platform::CapturePhase::Capturing => {
                    self.capture.stop()
                }
                platform::CapturePhase::Stopping => {}
            }
        }
        (start_rect, stop_rect)
    }

    fn remote_committed_end(&self) -> u64 {
        self.remote_base_offset
            .saturating_add(self.session.packets.len() as u64)
    }

    fn remote_feed_resume_after(&mut self, control: &crate::remote::Remote, count: u64) -> u64 {
        if self.remote_committed_end() == 0 {
            self.remote_base_offset = control.initial_feed_offset(count);
        }
        self.remote_committed_end()
    }

    fn drain_remote_feed(
        &mut self,
        ready: &mut ReadyRemoteBatches,
        identity: &crate::remote::feed::SourceId,
        count: u64,
        mut take_update: impl FnMut() -> Option<crate::remote::feed::Update>,
        mut acknowledge: impl FnMut(u64) -> Result<(), String>,
    ) -> Result<(), RemoteFeedError> {
        use crate::remote::feed::{coalesce_ready_batches, Update};
        use RemoteFeedError::{RequiresReload, Retryable};

        let started = Instant::now();
        while may_drain_remote_batch(ready.len(), started.elapsed()) {
            match take_update() {
                None => break,
                Some(Update::Batch(batch)) => ready.push_back(batch),
                Some(Update::Error(error)) => {
                    return Err(
                        if matches!(
                            error.as_str(),
                            "远端录制身份不匹配" | "远端已提交帧数回退，读取已停止"
                        ) || error.starts_with("远端：stale_generation:")
                        {
                            RequiresReload(error)
                        } else {
                            Retryable(error)
                        },
                    );
                }
            }
        }
        let Some(group) = coalesce_ready_batches(ready).map_err(RequiresReload)? else {
            return Ok(());
        };
        self.commit_remote_batch(group.batch, identity, count)
            .map_err(RequiresReload)?;
        // Retry starts from the published tail, even if only some ACKs got through.
        for end in group.ack_ends {
            acknowledge(end).map_err(|error| {
                Retryable(format!(
                    "已读取至第 {} 帧，但远端提交确认失败：{error}",
                    theme::grouped_u64(self.remote_committed_end())
                ))
            })?;
        }
        Ok(())
    }

    fn commit_remote_batch(
        &mut self,
        batch: crate::remote::feed::Batch,
        identity: &crate::remote::feed::SourceId,
        count: u64,
    ) -> Result<(), String> {
        let effective_count = count.max(batch.snapshot);
        let before = self.session.packets.len() as u64;
        if batch.source != *identity
            || self
                .remote_base_offset
                .checked_add(before)
                .and_then(|end| end.checked_add(1))
                != Some(batch.start)
            || batch.end < batch.start
            || batch.end > effective_count
        {
            return Err("远端帧序号或提交结果不一致，已停止读取".into());
        }
        self.commit_capture_batch(batch.prepared);
        if self.capture_ingest_failed {
            return Err(self.status.clone());
        }
        if self.remote_committed_end() != batch.end {
            return Err("远端帧序号或提交结果不一致，已停止读取".into());
        }
        self.remote_header_only |= batch.header_only;
        self.unsaved = false;
        for (offset, &omitted) in batch.body_omitted.iter().enumerate() {
            if !omitted {
                continue;
            }
            let index = before as usize + offset;
            if self
                .session
                .captured_len(index)
                .is_some_and(|len| len < self.session.packets[index].original_len as usize)
            {
                self.remote_hydration.omitted_truncations += 1;
            }
        }
        self.remote_hydration
            .body_omitted
            .extend(batch.body_omitted);
        self.remote_catching_up =
            effective_count.saturating_sub(batch.end) > REMOTE_CATCH_UP_THRESHOLD;
        self.status = if self.remote_base_offset > 0 {
            format!(
                "远端实时窗口：已载入最新 {} 帧（会话累计 {} 帧）",
                theme::grouped_u64(self.session.packets.len() as u64),
                theme::grouped_u64(effective_count)
            )
        } else {
            format!(
                "远端已读取 {} / {} 帧",
                theme::grouped_u64(batch.end),
                theme::grouped_u64(effective_count)
            )
        };
        Ok(())
    }

    fn remote_packet_id(&self, index: usize) -> u64 {
        self.remote_base_offset
            .saturating_add(index as u64)
            .saturating_add(1)
    }

    fn apply_remote_full_packet(
        &mut self,
        packet_id: u64,
        result: Result<Vec<u8>, String>,
        ctx: &egui::Context,
    ) {
        let Some(local_idx) = packet_id.checked_sub(self.remote_packet_id(0)) else {
            return;
        };
        if local_idx >= self.session.packets.len() as u64 {
            return;
        }
        let idx = local_idx as usize;
        let hydration = &mut self.remote_hydration;
        if hydration.inflight == Some(idx) {
            hydration.inflight = None;
        }
        match result {
            Ok(bytes) => {
                if hydration.error.as_ref().is_some_and(|(i, _)| *i == idx) {
                    hydration.error = None;
                }
                hydration.insert(idx, bytes);
                if self.selected == Some(idx) {
                    self.detail_snapshot = None;
                }
            }
            Err(error) => {
                if self.selected == Some(idx) {
                    hydration.error = Some((idx, error));
                }
            }
        }
        ctx.request_repaint();
    }

    fn needs_remote_full_packet(&self, index: usize) -> bool {
        let hydration = &self.remote_hydration;
        self.workspace_remote
            && self.viewport_provider.is_none()
            && hydration.body_omitted.get(index) == Some(&true)
            && !hydration.full_packets.contains_key(&index)
            && hydration.inflight != Some(index)
            && hydration.error.as_ref().map(|(i, _)| *i) != Some(index)
    }

    fn maybe_request_remote_full_packet_with(
        &mut self,
        remote_ctl: &mut crate::remote::Remote,
        source: &crate::remote::feed::SourceId,
        ctx: &egui::Context,
    ) {
        if !remote_ctl.is_connected() {
            return;
        }
        let Some(idx) = self.selected else { return };
        if self.needs_remote_full_packet(idx) {
            self.remote_hydration.inflight = Some(idx);
            remote_ctl.request_full_packet(source, self.remote_packet_id(idx), ctx);
        }
    }

    fn maybe_request_remote_full_packet(&mut self, ctx: &egui::Context) {
        if !self.workspace_remote || !self.remote.is_connected() {
            return;
        }
        let Some(idx) = self.selected else { return };
        if !self.needs_remote_full_packet(idx) {
            return;
        }
        if let Some((source, _, _)) = self.remote.selected_source() {
            self.remote_hydration.inflight = Some(idx);
            let packet_id = self.remote_packet_id(idx);
            self.remote.request_full_packet(&source, packet_id, ctx);
        }
    }

    fn refresh_detail_snapshot(&mut self) {
        if !self.drawer_open {
            return;
        }
        let Some(index) = self.selected else { return };
        if self
            .detail_snapshot
            .as_ref()
            .is_some_and(|p| p.index == index && p.generation == self.session_generation)
        {
            return;
        }
        if let Some(provider) = self.viewport_provider.as_ref() {
            if let Some(detail) = provider
                .detail
                .as_ref()
                .filter(|d| usize::try_from(d.row.packet_id - 1).ok() == Some(index))
            {
                use protocol_analyzer_core::{Capture, Knowledge, Observation, StopReason};
                let row = &detail.row;
                let clock = detail
                    .local_clock
                    .unwrap_or(crate::remote::range_view::LocalClock {
                        section: 0,
                        interface: 0,
                        ticks: Some(row.time_ns),
                        ticks_per_second: Some(1_000_000_000),
                        offset_seconds: Some(0),
                    });
                let observation = Observation {
                    timestamp_ticks: clock.ticks,
                    ticks_per_second: clock.ticks_per_second,
                    timestamp_offset_seconds: clock.offset_seconds,
                    interface_id: clock.interface,
                    section: clock.section,
                    linktype: row.linktype,
                    original_len: row.original_len,
                    data: detail.raw.clone(),
                };
                let capture = Capture::from_observations(
                    vec![observation],
                    provider.source.metadata(),
                    StopReason::Completed,
                    Knowledge::Unknown,
                    Knowledge::Unknown,
                );
                if let Ok(capture) = capture {
                    let fields = capture.packets[0].fields.clone();
                    let layers = protocol_analyzer_core::inspect_frame_layers(
                        row.linktype,
                        &detail.raw,
                        &fields,
                    );
                    let endpoints = provider.bounds.packet_row(row);
                    if let Ok(packet) = endpoints {
                        let l7 = inspector_ui::detect_l7(&detail.raw, &layers);
                        self.detail_snapshot = Some(DetailSnapshot {
                            generation: self.session_generation,
                            index,
                            protocol: row.protocol.clone(),
                            original_len: row.original_len,
                            section: clock.section,
                            relative_time: packet.time,
                            timestamp_ns: Ok(Some(i128::from(row.time_ns))),
                            linktype: Some(row.linktype),
                            source: packet.source,
                            destination: packet.destination,
                            fields: Ok(fields),
                            layers,
                            l7,
                            attribution: detail.local_attribution.clone(),
                            direction: detail.local_direction,
                            raw: Ok(detail.raw.clone()),
                        });
                    }
                }
            }
            return;
        }
        let Some(packet) = self.session.packets.get(index) else {
            return;
        };
        let linktype = self.session.packet_linktype(index);
        let (protocol, fields, raw) =
            if let Some(full_bytes) = self.remote_hydration.full_packets.get(&index) {
                let full = full_bytes.clone();
                let decoded = match linktype {
                    Some(lt) => {
                        use protocol_analyzer_core::{
                            Capture, Knowledge, Observation, SourceMetadata, StopReason,
                        };
                        Capture::from_observations(
                            vec![Observation {
                                timestamp_ticks: None,
                                ticks_per_second: None,
                                timestamp_offset_seconds: None,
                                interface_id: 0,
                                section: packet.section,
                                linktype: lt,
                                original_len: packet.original_len,
                                data: full.clone(),
                            }],
                            SourceMetadata {
                                backend: "remote full packet".into(),
                                interface: None,
                                clock: None,
                            },
                            StopReason::Completed,
                            Knowledge::Unknown,
                            Knowledge::Unknown,
                        )
                        .map(|mut capture| {
                            let decoded_pkt = &mut capture.packets[0];
                            (
                                decoded_pkt.protocol.clone(),
                                std::mem::take(&mut decoded_pkt.fields),
                            )
                        })
                    }
                    None => Err("Frame linktype unavailable".into()),
                };
                match decoded {
                    Ok((proto, fields)) => (proto, Ok(fields), Ok(full)),
                    Err(err) => (packet.protocol.clone(), Err(err), Ok(full)),
                }
            } else {
                (
                    packet.protocol.clone(),
                    self.session.fields(index),
                    self.session.raw(index),
                )
            };
        let layers = match (linktype, &raw, &fields) {
            (Some(linktype), Ok(raw), Ok(fields)) => {
                protocol_analyzer_core::inspect_frame_layers(linktype, raw, fields)
            }
            _ => Vec::new(),
        };
        let l7 = match &raw {
            Ok(bytes) => inspector_ui::detect_l7(bytes, &layers),
            Err(_) => None,
        };
        let (source, destination) = self.session.packet_endpoints(index);
        self.detail_snapshot = Some(DetailSnapshot {
            generation: self.session_generation,
            index,
            protocol,
            original_len: packet.original_len,
            section: packet.section,
            relative_time: packet.time,
            timestamp_ns: self.session.try_packet_timestamp_ns(index),
            linktype,
            source,
            destination,
            fields,
            layers,
            l7,
            attribution: self.session.attribution(index),
            direction: self.session.packet_direction(index),
            raw,
        });
    }

    fn show_paged_query_issue(
        ui: &mut egui::Ui,
        provider: &mut viewport_provider::ViewportProvider,
    ) -> bool {
        let Some(error) = provider.filter_error.as_ref().or(provider.error.as_ref()) else {
            return false;
        };
        let lang = crate::i18n::current(ui.ctx());
        let is_filter_error = provider.filter_error.is_some();
        let guidance = if is_filter_error {
            crate::i18n::t(
                lang,
                "If a filter condition is not supported in paged mode, adjust the filter and try again.",
                "如果筛选条件不受分页模式支持，请调整筛选后重试。",
            )
        } else {
            crate::i18n::t(
                lang,
                "Try again in a moment, or reopen the current source.",
                "请稍后重试，或重新打开当前来源。",
            )
        };
        let retry_label = (!is_filter_error).then(|| crate::i18n::t(lang, "Retry", "重试"));
        if theme::show_ui_issue(
            ui,
            "paged-query",
            &theme::UiIssue {
                title: crate::i18n::t(
                    lang,
                    "Unable to query paged range",
                    "无法查询当前分页范围",
                )
                .into(),
                guidance: Some(guidance.into()),
                technical_detail: Some(error.clone()),
            },
            retry_label,
        ) {
            provider.retry();
            ui.ctx().request_repaint();
        }
        true
    }

    fn missing_packet_notice(ui: &mut egui::Ui, index: usize, display_offset: u64) {
        let frame = packet_list::display_frame_number(index, display_offset);
        let text = if crate::i18n::is_en(ui.ctx()) {
            format!("Packet #{frame} is not in the current list")
        } else {
            format!("报文 #{frame} 不在当前列表")
        };
        ui.label(egui::RichText::new(text).small().color(theme::MUTED));
    }

    fn viewport_packet_list(&mut self, ui: &mut egui::Ui) {
        let live = self.paged_live_follow();
        let preview = self.paged_live_preview();
        let provider = self.viewport_provider.as_mut().unwrap();
        let is_local = provider.is_local();
        if !is_local {
            let lang = crate::i18n::current(ui.ctx());
            ui.horizontal(|ui| {
                theme::control_row(ui);
                ui.label(crate::i18n::t(lang, "Packets", "报文"));
                let summary = if lang.is_en() {
                    format!("{} frames on page · newest first", provider.rows.len())
                } else {
                    format!("当前页 {} 帧 · 按帧号倒序", provider.rows.len())
                };
                ui.label(summary);
            });
        }
        Self::show_paged_query_issue(ui, provider);
        let columns = packet_list::ColumnWidths::new(
            ui,
            usize::try_from(provider.through_id).unwrap_or(usize::MAX),
        );
        packet_list::headings(ui, &columns);
        let motion = &mut self.live_list_motion;
        let now = Instant::now();
        let pitch = columns.row_height();
        let scroll_salt = (
            "remote-common-rows",
            self.session_generation,
            self.replay_active && is_local,
        );
        let scroll_id = ui.make_persistent_id(egui::Id::new(scroll_salt));
        let follow_local_scroll = is_local && !self.replay_active;
        let (mut baseline, mut restore) = if follow_local_scroll {
            provider.local_scroll_position(pitch)
        } else {
            (
                egui::scroll_area::State::load(ui.ctx(), scroll_id)
                    .map(|s| s.offset.y)
                    .unwrap_or(0.0),
                false,
            )
        };
        let section = provider
            .local_section()
            .filter(|_| preview && !provider.live_tail.is_empty());
        let mut reset = false;
        if live {
            match motion.plan_pre_render(ui, pitch) {
                LiveListScrollAction::None => {}
                LiveListScrollAction::ResumeLive => {
                    provider.set_detached_browsing(false);
                    motion.request_latest_page(provider);
                    reset = true;
                }
                LiveListScrollAction::EnterDetached {
                    top_ord,
                    top_sub,
                    manual_pause,
                    hover_frozen,
                    restore_scroll,
                } => {
                    if motion.paged_preview.is_some() {
                        let _ = provider.splice_newer_from_live_tail(
                            crate::live_tail::IPC_TAIL_BATCH_LIMIT,
                        );
                        let _ = provider.extend_older_from_live_tail(
                            crate::live_tail::IPC_TAIL_BATCH_LIMIT,
                        );
                    }
                    motion.paged_preview = None;
                    if !hover_frozen {
                        motion.hover_frozen = false;
                    }
                    if let Some(anchor) = provider
                        .rows
                        .get(top_ord.min(provider.rows.len().saturating_sub(1)))
                    {
                        let top_id = provider
                            .rows
                            .first()
                            .map_or(anchor.packet_id, |r| r.packet_id);
                        motion.enter_detached(anchor.packet_id, top_sub, manual_pause, top_id);
                        motion.hover_frozen = hover_frozen;
                        if hover_frozen {
                            motion.future_revealed = 0;
                        }
                        if restore_scroll {
                            restore = true;
                        }
                    }
                }
            }
            if !motion.is_detached() {
                if motion.stability_hold(ui) {
                    if motion.transient_hold.is_none() {
                        if motion.paged_preview.is_none() {
                            motion.prepare_paged_rows(provider, section, false);
                        }
                        motion.transient_hold =
                            motion.paged_rows(provider).first().map(|r| r.packet_id);
                    }
                } else {
                    motion.transient_hold = None;
                }
            } else {
                motion.transient_hold = None;
            }
            provider.set_detached_browsing(motion.is_detached() || motion.transient_hold.is_some());
        } else {
            provider.set_detached_browsing(false);
            *motion = LiveListMotionState::default();
        }
        let is_detached = live && motion.is_detached();
        let hold_active = live && motion.transient_hold.is_some();
        let mut slide_offset = 0.0;
        let mut live_paged_freshness = 0.0;
        if is_detached {
            motion.paged_preview = None;
            motion.batch_time = None;
            if let LiveListMode::Detached {
                anchor_packet_id,
                anchor_sub_row_px,
                ..
            } = motion.mode
            {
                if let Some(pos) = provider
                    .rows
                    .iter()
                    .position(|r| r.packet_id == anchor_packet_id)
                {
                    let anchored_y = (pos as f32 * pitch + anchor_sub_row_px).max(0.0);
                    if restore || (anchored_y - motion.last_scroll_offset).abs() > 0.25 {
                        baseline = anchored_y;
                        restore = true;
                    } else {
                        baseline = anchored_y;
                    }
                }
            }
        } else if hold_active {
            motion.batch_time = None;
        } else {
            motion.prepare_paged_rows(provider, section, self.replay_active);
            if live {
                let rows = motion.paged_rows(provider);
                let top = rows
                    .first()
                    .and_then(|r| usize::try_from(r.packet_id.checked_sub(1)?).ok());
                let new_count = rows
                    .iter()
                    .take(8)
                    .take_while(|row| {
                        motion
                            .last_top_id
                            .is_some_and(|prev| row.packet_id.saturating_sub(1) > prev as u64)
                    })
                    .count();
                if reset {
                    motion.last_top_id = top;
                    motion.batch_time = None;
                    self.pending_scroll_to_selected = None;
                }
                let was_sliding = motion.batch_time.is_some();
                (slide_offset, live_paged_freshness) =
                    motion.arrival_motion(ui.ctx(), now, top, new_count);
                if reset || was_sliding || slide_offset > 0.0 {
                    restore = true;
                    baseline = 0.0;
                }
            }
        }
        let rows = motion.paged_rows(provider);
        let prev_top_id = motion.prev_top_id;
        if self.drawer_open {
            if let Some(index) = self.selected.filter(|&id| {
                !rows
                    .iter()
                    .any(|r| r.packet_id.checked_sub(1) == Some(id as u64))
            }) {
                Self::missing_packet_notice(ui, index, 0);
            }
        }
        let mut row_action = None;
        let mut visible_rows = 0..0;
        let mut scroll = egui::ScrollArea::vertical()
            .id_salt(scroll_salt)
            .auto_shrink([false, false]);
        if restore {
            scroll = scroll.vertical_scroll_offset(baseline + slide_offset);
        }
        if self.replay_active && is_local {
            if Self::replay_scroll_input(ui, scroll_id) {
                self.playback_list_follow = false;
            }
            if self.playback_list_follow {
                scroll = scroll.vertical_scroll_offset(
                    (rows.len() as f32 * pitch - ui.available_height()).max(0.0),
                );
            }
        }
        let page_rows = (ui.available_height() / pitch)
            .floor()
            .clamp(1.0, 200.0) as usize;
        ui.ctx().data_mut(|d| {
            d.insert_temp(
                egui::Id::new(("packet-list-page-rows", self.workspace_remote)),
                page_rows,
            );
        });
        if let Some(target_id) = self.pending_scroll_to_selected {
            if let Some(ord) = rows.iter().position(|r| {
                usize::try_from(r.packet_id.saturating_sub(1)).ok() == Some(target_id)
            }) {
                self.pending_scroll_to_selected = None;
                self.jump_flash_target = Some((target_id, Instant::now()));
                let row_h = pitch;
                let y = ord as f32 * row_h;
                let visible_h = ui.available_height().max(row_h);
                if y < baseline || y + row_h > baseline + visible_h {
                    let target_y = (y - (visible_h - row_h) * 0.35).max(0.0);
                    scroll = scroll.vertical_scroll_offset(target_y);
                }
            } else if !provider.revealing_local_frame(target_id as u64 + 1) {
                self.pending_scroll_to_selected = None;
            }
        }
        let session_generation = self.session_generation;
        let selected = self.selected;
        let row_summary_cache = &mut self.row_summary_cache;
        let jump_flash_target = &mut self.jump_flash_target;
        let previous_spacing = ui.spacing().item_spacing.y;
        ui.spacing_mut().item_spacing.y = 0.0;
        let rendered = scroll.show_rows(ui, columns.row_height(), rows.len(), |ui, visible| {
            visible_rows = visible.clone();
            for row in &rows[visible] {
                if let Ok(packet) = provider.bounds.packet_row(row) {
                    let clock =
                        capture_clock::format_local(Some(i128::from(row.time_ns)), 3, false);
                    let freshness = if live_paged_freshness > 0.0
                        && prev_top_id.is_some_and(|prev| packet.id > prev)
                    {
                        live_paged_freshness
                    } else {
                        0.0
                    };
                    let captured = Some(row.captured_len as usize);
                    let jump_flash = jump_flash_intensity(jump_flash_target, packet.id, ui.ctx());
                    let hint = if let Some(tail) = provider.live_tail_row(row.packet_id) {
                        live_tail_hint(tail, jump_flash)
                    } else {
                        let entry =
                            row_summary_cache.get_or_insert(session_generation, packet.id, || {
                                compute_row_summary_entry(
                                    &packet.protocol,
                                    &packet.info,
                                    captured,
                                    row.original_len,
                                    Some(row.linktype),
                                    None,
                                )
                            });
                        packet_list::RowSummaryHint {
                            smart_tag: if !entry.smart_tag.is_empty() {
                                Some(entry.smart_tag.as_str())
                            } else if entry.suppress_raw_fallback {
                                Some("")
                            } else {
                                None
                            },
                            l7_badge: entry
                                .l7_badge
                                .map(|proto| (proto.label(), theme::l7_protocol_color(proto))),
                            severity: entry.severity,
                            jump_flash,
                        }
                    };
                    if let Some(action) = packet_list::page_row_with_cue(
                        ui,
                        &packet,
                        selected == Some(packet.id),
                        protocol_color(&packet.protocol),
                        clock.as_deref(),
                        captured,
                        &columns,
                        packet_list::RowVisualCue { freshness },
                        hint,
                    ) {
                        row_action = Some((
                            action,
                            row.clone(),
                            packet.source,
                            packet.destination,
                            packet.protocol,
                        ));
                    }
                }
            }
        });
        ui.spacing_mut().item_spacing.y = previous_spacing;
        let pane_rect = rendered.inner_rect;
        let post_pointer_in_list = pointer_in_rect(ui, pane_rect);
        let post_pointer_in_trigger =
            live_list_motion::pointer_in_rect(ui, live_list_motion::hover_freeze_rect(pane_rect));
        let post_hover_suppressed = motion.update_hover_guard(post_pointer_in_list);
        let wheel = if post_pointer_in_list.is_some() {
            ui.input(|input| input.raw_scroll_delta.y)
        } else {
            0.0
        };
        // Animation is a paint offset, not a user request for the next page.
        let offset = (rendered.state.offset.y - slide_offset).max(0.0);
        motion.list_rect = Some(pane_rect);
        motion.last_scroll_offset = offset;
        provider.packet_area = Some(pane_rect);
        if live && !hold_active {
            let rows_snapshot_len = motion.paged_rows(provider).len();
            let (top_vis_ord, top_vis_sub) = scroll_anchor_from_offset(offset, pitch);
            let top_vis_id = (rows_snapshot_len > 0).then(|| {
                motion.paged_rows(provider)[top_vis_ord.min(rows_snapshot_len - 1)].packet_id
            });
            let head_id = motion.paged_rows(provider).first().map(|r| r.packet_id);
            if !motion.is_detached()
                && !motion.manual_pause
                && (offset > packet_list::ROW_HEIGHT * 0.5
                    || (post_pointer_in_trigger.is_some() && !post_hover_suppressed))
            {
                let hover_enter = offset <= packet_list::ROW_HEIGHT * 0.5;
                if let Some(anchor_id) = top_vis_id {
                    let detached_top = head_id.unwrap_or(anchor_id);
                    if provider
                        .rows
                        .first()
                        .is_some_and(|r| r.packet_id < detached_top)
                    {
                        let _ = provider.splice_newer_from_live_tail(
                            crate::live_tail::IPC_TAIL_BATCH_LIMIT,
                        );
                    }
                    if motion.paged_preview.is_some() {
                        let _ = provider.extend_older_from_live_tail(
                            crate::live_tail::IPC_TAIL_BATCH_LIMIT,
                        );
                    }
                    motion.paged_preview = None;
                    motion.enter_detached(anchor_id, top_vis_sub, false, detached_top);
                    motion.hover_frozen = hover_enter;
                    if hover_enter {
                        motion.future_revealed = 0;
                    }
                    provider.set_detached_browsing(true);
                }
            } else {
                motion.update_detached_anchor_and_hover(pitch, offset, top_vis_id, top_vis_sub, true);
            }
        }
        if follow_local_scroll {
            if live && motion.is_detached() {
                let may_have_newer = provider
                    .rows
                    .first()
                    .is_some_and(|top| top.packet_id < provider.through_id);
                let (to_splice, freeze_bounded) = motion.plan_future_reveal(
                    visible_rows.start,
                    wheel,
                    offset,
                    Some(baseline),
                    if may_have_newer { usize::MAX } else { 0 },
                    32,
                );
                let mut spliced = 0usize;
                if to_splice > 0 {
                    spliced = provider.splice_newer_from_live_tail(to_splice);
                    if spliced > 0 {
                        if freeze_bounded {
                            motion.future_revealed += spliced;
                        }
                        ui.ctx().request_repaint();
                    }
                }
                if spliced == 0 {
                    if let Err(error) = provider.update_local_scroll_bounded(
                        offset,
                        baseline,
                        visible_rows,
                        wheel,
                        !freeze_bounded,
                    ) {
                        provider.error = Some(error);
                    }
                }
                let live_head = provider.rows.first().map(|r| r.packet_id);
                if motion.settle_detached_top(
                    offset,
                    spliced,
                    provider.rows_pending() || provider.has_newer_rows(),
                    post_pointer_in_trigger,
                    post_hover_suppressed,
                    live_head,
                    None,
                ) {
                    provider.set_detached_browsing(false);
                    ui.ctx().request_repaint();
                }
            } else {
                // Translate the visible interval to SQLite ordinals when live_tail preview is active.
                if live && !visible_rows.is_empty() {
                    let rows_ref = motion.paged_rows(provider);
                    if visible_rows.end <= rows_ref.len() {
                        let first = rows_ref[visible_rows.start].packet_id;
                        let last = rows_ref[visible_rows.end - 1].packet_id;
                        visible_rows = provider.rows.partition_point(|r| r.packet_id > first)
                            ..provider.rows.partition_point(|r| r.packet_id >= last);
                    }
                }
                if let Err(error) =
                    provider.update_local_scroll(offset, baseline, visible_rows, wheel)
                {
                    provider.error = Some(error);
                }
            }
        }
        if live {
            if let LiveListMode::Detached {
                anchor_packet_id,
                detached_top_id,
                ..
            } = motion.mode
            {
                let pending = provider.through_id.saturating_sub(detached_top_id);
                let dist = provider.through_id.saturating_sub(anchor_packet_id);
                if motion.show_floating_pill(
                    ui,
                    ("paged-live-floating-pill", self.session_generation),
                    pane_rect,
                    pending,
                    dist,
                ) {
                    provider.set_detached_browsing(false);
                    motion.request_latest_page(provider);
                }
            }
        }
        if let Some((action, row, source_endpoint, destination_endpoint, protocol)) = row_action {
            match action {
                packet_list::RowAction::Inspect
                | packet_list::RowAction::InspectFocus
                | packet_list::RowAction::FollowStream => {
                    if motion.select_paged_row(provider, &row).is_ok() {
                        let index = usize::try_from(row.packet_id - 1).unwrap();
                        self.detail_snapshot = None;
                        self.activate_frame(index);
                        if action == packet_list::RowAction::FollowStream {
                            self.pending_open_stream_disclosure = true;
                        }
                        if action == packet_list::RowAction::InspectFocus
                            && !self.use_embedded_inspector()
                        {
                            ui.ctx().send_viewport_cmd_to(
                                egui::ViewportId::from_hash_of("packet-details"),
                                egui::ViewportCommand::Focus,
                            );
                        }
                        ui.ctx().request_repaint();
                    }
                }
                other => {
                    let index = usize::try_from(row.packet_id - 1).unwrap();
                    self.handle_packet_row_action(
                        ui.ctx(),
                        other,
                        index,
                        &source_endpoint,
                        &destination_endpoint,
                        &protocol,
                    );
                }
            }
        }
    }

    fn format_paged_bytes(bytes: u64) -> String {
        theme::byte_count(bytes)
    }

    fn replay_scroll_input(ui: &egui::Ui, scroll_id: egui::Id) -> bool {
        ui.ctx().dragged_id() == Some(scroll_id.with(1_usize))
            || (ui.ctx().dragged_id() == Some(scroll_id.with("area"))
                && ui.input(|input| {
                    input
                        .pointer
                        .press_origin()
                        .zip(input.pointer.interact_pos())
                        .is_some_and(|(start, now)| (start.y - now.y).abs() > 2.0)
                }))
            || ui
                .ctx()
                .read_response(scroll_id.with(1_usize))
                .is_some_and(|bar| bar.is_pointer_button_down_on() || bar.clicked())
            || (ui.rect_contains_pointer(ui.available_rect_before_wrap())
                && ui.input(|input| input.raw_scroll_delta.y != 0.0))
    }

    fn current_relations(&mut self, ctx: &egui::Context) -> Arc<SessionRelations> {
        let revision = self.session.data_revision();
        let len = self.session.packets.len();
        let appending = self.view_is_appending();
        let live = self.session.format() == "live"
            || matches!(self.viewed_source, ViewedSource::Capture(_))
            || self.remote_appending;
        if self
            .relations_cache
            .as_ref()
            .is_none_or(|cache| !cache.revision.is_prefix_of(revision) || (live && !cache.bounded))
        {
            self.relations_cache = Some(RelationsCache {
                revision: revision.prefix(0),
                processed_len: 0,
                built_at: Instant::now(),
                bounded: live,
                catching_up: true,
                last_pass: None,
                builder: if live {
                    RelationsBuilder::new_with_limits(RelationsLimits::live_default())
                } else {
                    RelationsBuilder::new()
                },
                relations: Arc::new(SessionRelations::default()),
            });
        }
        let cache = self.relations_cache.as_mut().unwrap();
        if cache.revision == revision {
            return Arc::clone(&cache.relations);
        }
        let pass = (ctx.viewport_id(), ctx.cumulative_pass_nr());
        if cache.last_pass == Some(pass) {
            ctx.request_repaint();
            return Arc::clone(&cache.relations);
        }
        if appending && !cache.catching_up {
            if let Some(remaining) = LIVE_RELATIONS_INTERVAL.checked_sub(cache.built_at.elapsed()) {
                ctx.request_repaint_after(remaining);
                return Arc::clone(&cache.relations);
            }
        }
        let started = Instant::now();
        let end = len.min(
            cache
                .processed_len
                .saturating_add(LIVE_RELATIONS_PASS_FRAMES),
        );
        let relations = Arc::make_mut(&mut cache.relations);
        let begin = cache.processed_len;
        for index in begin..end {
            if index > begin && started.elapsed() >= LIVE_RELATIONS_PASS_BUDGET {
                break;
            }
            cache.processed_len = index + 1;
            let packet = &self.session.packets[index];
            let transport = matches!(packet.protocol.as_str(), "TCP" | "UDP" | "ICMP" | "ICMPv6");
            let observed =
                if transport && self.session.captured_len(index).is_some_and(|len| len > 0) {
                    self.session.packet_linktype(index).and_then(|linktype| {
                        self.session.raw(index).ok().map(|raw| (linktype, raw))
                    })
                } else {
                    None
                };
            let Some((linktype, raw)) = observed.filter(|(_, raw)| !raw.is_empty()) else {
                cache.builder.advance_watermark(index);
                continue;
            };
            let timestamp_ns = self.session.try_packet_timestamp_ns(index).ok().flatten();
            cache.builder.observe_raw_in_section_and_interface(
                relations,
                packet.section,
                self.session.packet_interface(index),
                index,
                timestamp_ns,
                linktype,
                &raw,
            );
        }
        cache.builder.prune_links(relations);
        cache.revision = revision.prefix(cache.processed_len);
        cache.built_at = Instant::now();
        cache.last_pass = Some(pass);
        cache.catching_up = cache.processed_len < len;
        if cache.catching_up {
            ctx.request_repaint();
        }
        Arc::clone(&cache.relations)
    }

    pub(super) fn cached_topology_graph(&self) -> Option<&topology_ui::TopologyGraph> {
        if self.viewport_provider.as_ref().is_some_and(|p| p.is_local()) {
            self.paged_map.current_or_stale()
        } else {
            self.topology_cache.as_ref().map(|cache| &cache.graph)
        }
    }

    #[cfg(test)]
    fn current_topology(&mut self,ctx:&egui::Context)->&topology_ui::TopologyGraph{
        self.current_topology_in(ctx,ctx.screen_rect())
    }

    fn selected_topology_ports(&self) -> std::collections::HashSet<u16> {
        self.packet_filters
            .groups()
            .flatten()
            .flatten()
            .filter_map(|condition| match (&condition.relation, &condition.predicate) {
                (FilterRelation::Is, FilterPredicate::Port { range, .. })
                    if range.start() == range.end() =>
                {
                    Some(*range.start())
                }
                _ => None,
            })
            .collect()
    }

    fn current_topology_in(&mut self, ctx: &egui::Context, canvas: Rect) -> &topology_ui::TopologyGraph {
        let options = topology_ui::indexed::options(ctx);
        let mut layout = topology_ui::indexed::Layout::adaptive(canvas, options.rank);
        layout.mode = options.mode;
        if self.timeline_tracks_memo.animating {
            if let Some(cache) = self.topology_cache.as_ref() {
                if cache.key.layout.mode == layout.mode
                    && cache.key.layout.rank == layout.rank
                {
                    layout = cache.key.layout;
                }
            }
        }
        let generation = self.session_generation;
        let exclude_disabled_reason = self.topology_exclude_disabled_reason();
        workbench_integration::sync_packet_filter(ctx, generation, &self.packet_filters);
        let (processes, hosts, protocols) =
            workbench_integration::active_topology_selections(ctx, generation);
        let selected_ports = self.selected_topology_ports();
        let unattributed_selected =
            workbench_integration::is_unattributed_selected(ctx, generation);
        let mut selection_hash = DefaultHasher::new();
        for selections in [&processes, &hosts] {
            let mut ordered: Vec<_> = selections.iter().collect();
            ordered.sort_unstable();
            ordered.hash(&mut selection_hash);
        }
        protocols.hash(&mut selection_hash);
        let mut ordered_ports: Vec<_> = selected_ports.iter().copied().collect();
        ordered_ports.sort_unstable();
        ordered_ports.hash(&mut selection_hash);
        let (start, end) = self.workbench_time_range();
        let target_bins = topology_ui::lens::chart_rect(ctx).map_or(
            topology_ui::SPARKLINE_BINS,
            |r| {
                density_bins(r.width(), ctx.pixels_per_point())
                    .min(protocol_analyzer_paged_history::topology::MAX_BINS)
            },
        );
        let spark_grid = plot_ui::stable_grid(self.view, target_bins);
        let live_bounds = self
            .session
            .time_bounds(self.session.active_section)
            .map(|(first, last)| (first, self.live_follow_endpoint().unwrap_or(last)));
        let key = TopologyKey {
            layout,related_only:options.related_only,
            section: self.session.active_section,
            scope: self.indexed_scope(),
            range_bits: (start.to_bits(), end.to_bits()),
            selection_bits: self.selection.map(|(a, b)| (a.to_bits(), b.to_bits())),
            spark_grid,
            replay: self.replay_active.then_some(IndexedReplay {
                playhead: self.playhead,
                cursor: self.replay_cursor,
            }),
            data_revision: self.session.data_revision(),
            // The complete filter also keys node exclusions, including in live-follow.
            filter: self.effective_packet_filters(),
            selection_hash: selection_hash.finish(),
            unattributed_selected,
            frame_counts: self.workbench_frame_counts(),
        };
        let view_span = plot_ui::chart_span(self.view);
        let (spark_start, spark_end) = spark_grid.range();
        let appending = self.view_is_appending();
        let rebuild = self.topology_cache.as_mut().is_none_or(|cache| {
            if cache.key == key {
                return false;
            }
            let old_revision = std::mem::replace(&mut cache.key.data_revision, key.data_revision);
            if cache.key == key
                && old_revision.is_prefix_of(key.data_revision)
                && !self
                    .session
                    .track_changed_since(
                        old_revision,
                        key.section,
                        source::TrackScope::Overall,
                        start.min(spark_start),
                        end.max(spark_end).next_up(),
                    )
                    .unwrap_or(true)
            {
                return false;
            }
            cache.key.data_revision = old_revision;
            // Automatic live-follow moves the window even between packet arrivals.
            // Keep explicit navigation and changes to the query responsive.
            if self.follow_live
                && cache.follow_live
                && appending
                && self.selection.is_none()
                && cache.key.layout == key.layout && cache.key.related_only==key.related_only
                && cache.key.selection_bits == key.selection_bits
                && cache.view_span == view_span
                && cache.key.section == key.section
                && cache.key.scope == key.scope
                && cache.key.replay == key.replay
                && cache.key.filter == key.filter
                && cache.key.selection_hash == key.selection_hash
                && cache.key.unattributed_selected == key.unattributed_selected
                && cache.key.data_revision.is_prefix_of(key.data_revision)
                && !ctx.input(|input| input.pointer.any_pressed() || input.pointer.any_released())
            {
                if let Some(remaining) =
                    LIVE_TOPOLOGY_INTERVAL.checked_sub(cache.built_at.elapsed())
                {
                    ctx.request_repaint_after(remaining);
                    return false;
                }
            }
            true
        });
        let relations = self.current_relations(ctx);
        let relations_cache = self.relations_cache.as_ref().unwrap();
        let relations_revision = relations_cache.revision;
        let relations_pending = relations_revision != key.data_revision;
        if relations_pending
            && self
                .relations_cache
                .as_ref()
                .is_some_and(|cache| !cache.bounded)
            && self
                .topology_cache
                .as_ref()
                .is_none_or(|cache| cache.graph.view_range.is_none())
        {
            // The topology is the default page. Publish its loading state
            // without scanning the entire offline recording on the first paint.
            let cache = self.topology_cache.insert(TopologyCache {
                relations_pending,
                relations_revision,
                key,
                graph: topology_ui::TopologyGraph::default(),
                built_at: Instant::now(),
                #[cfg(test)]
                row_count: 0,
                view_span,
                follow_live: self.follow_live,
            });
            cache.graph.exclude_disabled_reason = exclude_disabled_reason;
            return &cache.graph;
        }
        if rebuild
            || !relations_pending
                && self
                    .topology_cache
                    .as_ref()
                    .is_some_and(|cache| cache.relations_pending)
        {
            let exclusions: Vec<_> = self.packet_filters.topology_exclusions().collect();
            let port_exclusions: Vec<_> = (layout.mode
                == protocol_analyzer_paged_history::topology::Mode::Port)
                .then(|| {
                    self.packet_filters
                        .topology_port_exclusions()
                        .filter_map(|condition| match &condition.predicate {
                            FilterPredicate::Port { direction, range } => {
                                Some((*direction, range.clone()))
                            }
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            let endpoints = |index| {
                let (endpoints, process) = self.session.packet_ips_and_process(index);
                if exclusions
                    .iter()
                    .any(|node| node.matches(endpoints, process))
                {
                    return None;
                }
                if !port_exclusions.is_empty() {
                    if let Some((src_sock, dst_sock)) = self.session.packet_socket_endpoints(index)
                    {
                        let (sp, dp) = (src_sock.port(), dst_sock.port());
                        if port_exclusions.iter().any(|(direction, range)| match direction {
                            source::AddressDirection::Source => range.contains(&sp),
                            source::AddressDirection::Destination => range.contains(&dp),
                            source::AddressDirection::Either => {
                                range.contains(&sp) || range.contains(&dp)
                            }
                        }) {
                            return None;
                        }
                    }
                }
                let (src, dst) = (endpoints.0?, endpoints.1?);
                Some((index, process, src, dst))
            };
            let has_active_filter = !key.filter.is_empty();
            let matching_query = FrameQuery {
                filter: key.filter.clone(),
                ..self.frame_query(key.scope.clone().unwrap_or(PageScope::Overall))
            };
            let query = FrameQuery {
                filter: if key.related_only{key.filter.clone()}else{PacketFilterSet::default()},
                ..matching_query.clone()
            };
            let mut rows = Vec::new();
            let mut collect_rows = |lo, hi, in_scope, matches: Option<source::TrackRange<'_>>| {
                // Both ranges are ordered by capture time and frame index.
                let mut matching = matches.as_ref().map(|range| range.ids().peekable());
                self.session.with_frame_range(&query, lo, hi, |range| {
                    let range = match key.replay {
                        Some(replay) => range.through(replay.playhead, replay.cursor),
                        None => range,
                    };
                    rows.extend(range.ids().filter_map(|index| {
                        let matched = !has_active_filter
                            || matching
                                .as_mut()
                                .is_some_and(|ids| ids.next_if_eq(&index).is_some());
                        endpoints(index).map(|endpoints| (endpoints, matched, in_scope))
                    }));
                });
            };
            if key.scope.is_some() && !self.custom_track_preparing() {
                // Keep the selection's aggregation and query budget independent of grid padding.
                for (lo, hi, in_scope) in [
                    (start, end, true),
                    (spark_start, spark_end.min(start), false),
                    (spark_start.max(end), spark_end, false),
                ] {
                    if lo >= hi {
                        continue;
                    }
                    if has_active_filter
                        && !self
                            .session
                            .should_prepare_frame_query(&matching_query, lo, hi)
                    {
                        self.session
                            .with_frame_range(&matching_query, lo, hi, |matching| {
                                collect_rows(lo, hi, in_scope, Some(matching));
                            });
                    } else {
                        collect_rows(lo, hi, in_scope, None);
                    }
                }
            }
            let mut graph = topology_ui::TopologyGraph::from_workbench(
                rows.iter().map(
                    |((index, process, local_ip, remote_ip), matched, in_scope)| {
                        let packet = &self.session.packets[*index];
                        let link = relations.causal_link(*index);
                        let icmp_severity =
                            crate::live_tail::icmp_summary_severity(&packet.protocol, &packet.info);
                        let topology_packet = topology_ui::TopologyPacketCompact {
                            direction: self.session.packet_direction(*index),
                            index: *index,
                            process: *process,
                            local_ip: *local_ip,
                            remote_ip: *remote_ip,
                            remote_host: None,
                            protocol: &packet.protocol,
                            bytes: packet.original_len.into(),
                            rtt_ms: relations.rtt_for_frame(*index).map(|us| us as f32 / 1000.0),
                            is_error: icmp_severity == IcmpSeverity::Error
                                || (packet.protocol == "TCP" && packet.info.contains("RST"))
                                || packet.protocol.starts_with("Malformed"),
                            is_warn: icmp_severity == IcmpSeverity::Warn
                                || self
                                    .remote_hydration
                                    .captured_len_for_truncation(
                                        *index,
                                        self.session.captured_len(*index),
                                    )
                                    .is_some_and(|len| len < packet.original_len as usize)
                                || link.is_some_and(|link| {
                                    link.kind == CausalKind::TcpRetransmissionOf
                                }),
                        };
                        (
                            topology_packet,
                            packet.time.is_finite().then_some(packet.time),
                            *matched,
                            *in_scope,
                        )
                    },
                ),
                self.view,
                self.chart_style as u8,
                live_bounds,
                has_active_filter,
                &processes,
                &hosts,
                unattributed_selected,
                &protocols,
                |ip| relations.resolve_host_in_section(key.section, ip),
                layout,&self.session,
            );
            if ctx.input(|i|i.pointer.hover_pos().is_some_and(|p|canvas.contains(p))||i.pointer.any_down()){
                if let Some(old)=self.topology_cache.as_ref().filter(|old|old.key.layout==key.layout&&old.key.section==key.section){
                    topology_ui::indexed::preserve_positions(&mut graph,&old.graph);
                }
            }
            // The badge counts all rows in the packet scope, including non-IP frames.
            if let (Some(matched), Some(total)) = key.frame_counts {
                graph.matched_frames_total = matched as u64;
                graph.total_frames = if key.related_only{matched as u64}else{total as u64};
            }
            graph.unpaired=graph.total_frames.saturating_sub(rows.iter().filter(|r|r.2).count() as u64);
            graph.mark_selected_ports(&selected_ports);
            graph.selection = self.selection;
            self.topology_cache = Some(TopologyCache {
                relations_pending,
                relations_revision,
                key,
                graph,
                built_at: Instant::now(),
                #[cfg(test)]
                row_count: rows.len(),
                view_span,
                follow_live: self.follow_live,
            });
        }
        let cache = self.topology_cache.as_mut().unwrap();
        if cache.relations_revision != relations_revision {
            cache.graph.refresh_remote_labels(|ip| {
                relations
                    .resolve_ip_str_in_section(cache.key.section, ip)
                    .map(str::to_owned)
            });
            cache.relations_revision = relations_revision;
        }
        let graph = &mut cache.graph;
        graph.view_range = Some(self.view);
        graph.spark_style = self.chart_style as u8;
        graph.live_bounds = live_bounds;
        graph.exclude_disabled_reason = exclude_disabled_reason;
        graph
    }

    fn topology_filter(&self, process: Option<String>, ip: Option<String>) -> PacketFilterSet {
        let mut terms=Vec::new();
        if let Some(name)=process {
            let identity=source::packet_filter::TopologyExclusion::Process(
                (name!=topology_ui::UNATTRIBUTED_NODE_KEY).then_some(name.as_str()));
            terms.push(identity.selected());
        }
        if let Some(host)=ip.as_deref().and_then(workbench_integration::topology_address) {
            terms.push(host);
        }
        PacketFilterSet::new(FilterMode::All,terms).unwrap_or_default()
    }

    fn topology_exclude_disabled_reason(&self) -> Option<&'static str> {
        self.viewport_provider
            .as_ref()
            .is_some_and(|provider| !provider.is_local())
            .then(|| {
                crate::i18n::t(
                    crate::theme::thread_language(),
                    "Exclude selection is not supported in remote paged view",
                    "当前远端分页视图暂不支持反选排除",
                )
            })
    }

    fn pin_investigation_filter(&mut self, ctx:&egui::Context, label:String, filter:PacketFilterSet) {
        if filter.is_empty(){return}
        let id = self.custom_tracks.iter().find(|track|track.filter==filter).map(|track|track.id)
            .unwrap_or_else(||self.add_custom_track(label,filter));
        self.set_custom_track_visible(id,true);
        self.set_custom_track_status_bar(id, true);
        self.reveal_custom_track=Some(id);
        self.timeline_tracks_expanded=true;
        let name = self.custom_track(id).unwrap().display_name();
        let message = if crate::i18n::is_en(ctx) {
            format!("Pinned monitor: {name}")
        } else {
            format!("已钉选监控：{name}")
        };
        theme::push_toast(ctx, theme::ToastKind::Success, message);
    }

    fn apply_topology_action(
        &mut self,
        ctx: &egui::Context,
        action: topology_ui::TopologyInteractiveAction,
    ) {
        use topology_ui::TopologyInteractiveAction::*;
        use workbench_integration::ExcludeTopologyTarget;
        if matches!(
            action,
            ExcludeProcess(_)
                | ExcludeUnattributed
                | ExcludeHost(_)
                | ExcludePort(_)
                | ExcludeSelection
        ) && self.topology_exclude_disabled_reason().is_some()
        {
            return;
        }
        let generation = self.session_generation;
        workbench_integration::sync_packet_filter(ctx, generation, &self.packet_filters);
        let exclude =
            |target| workbench_integration::toggle_exclude_topology_target(ctx, generation, target);
        let filter = match action {
            Projected(subject, intent) => {
                use topology_ui::subject::Intent;
                let Ok(condition)=subject.filter() else{
                    theme::push_toast(
                        ctx,
                        theme::ToastKind::Warning,
                        crate::i18n::tr(
                            ctx,
                            "Unable to confirm node; refresh the topology",
                            "无法确认节点，请刷新拓扑",
                        ),
                    );
                    return
                };
                match intent {
                    Intent::Toggle | Intent::Exclude => subject.toggle(&self.packet_filters,intent==Intent::Exclude),
                    Intent::Scope=>{
                        if self.packet_filters.groups().any(|f|condition.groups().any(|g|f==g)){return}
                        self.packet_filters.intersect(&condition)
                    }
                    Intent::Neighbours=>{ self.show_neighbours(ctx,condition); return; }
                    Intent::Connections=>{
                        self.drill_into(ctx,condition,None,None);
                        self.review=Default::default();
                        self.diagnostics_summary=false;
                        self.summary_hover_lock.clear();
                        self.switch_analysis(ctx,inspector_ui::AnalysisMode::Connections);
                        return;
                    }
                    Intent::Inspect(sample)=>{
                        self.drill_into(ctx,condition,None,Some(sample as u64+1));
                        return;
                    }
                    Intent::Pin(label)=>{ self.pin_investigation_filter(ctx,label,condition);return; }
                }
            }
            ScopeNode { is_process, key } => {
                let condition=if is_process {self.topology_filter(Some(key),None)} else {self.topology_filter(None,Some(key))};
                if self.packet_filters.groups().any(|f|condition.groups().any(|g| f==g)){return}
                self.packet_filters.intersect(&condition)
            }
            ScopePort(port) => {
                if self.selected_topology_ports().contains(&port) {
                    return;
                }
                workbench_integration::toggle_port_filter(
                    ctx,
                    generation,
                    &self.packet_filters,
                    port,
                )
            }
            ToggleProcess(name) if name == topology_ui::UNATTRIBUTED_NODE_KEY => {
                workbench_integration::toggle_unattributed_filter(ctx, generation)
            }
            ToggleProcess(name) => {
                workbench_integration::toggle_process_filter(ctx, generation, &name)
            }
            ToggleHost(ip) => workbench_integration::toggle_host_filter(ctx, generation, &ip),
            TogglePort(port) => workbench_integration::toggle_port_filter(
                ctx,
                generation,
                &self.packet_filters,
                port,
            ),
            ExcludeProcess(name) => exclude(ExcludeTopologyTarget::Process(Some(&name))),
            ExcludeUnattributed => exclude(ExcludeTopologyTarget::Process(None)),
            ExcludeHost(key) => exclude(ExcludeTopologyTarget::Host(&key)),
            ExcludePort(port) => workbench_integration::toggle_exclude_port_filter(
                ctx,
                generation,
                &self.packet_filters,
                port,
            ),
            ToggleProtocol(protocol) => {
                workbench_integration::toggle_protocol_filter(ctx, generation, protocol.as_deref())
            }
            InspectPair{process,remote_ip,sample_frame} if self.main_view==MainView::Topology&&(self.viewport_provider.is_some()||self.packet_list_contains(sample_frame))=>{
                let filter=self.topology_filter(process,Some(remote_ip));
                if !filter.is_empty(){
                    self.drill_into(ctx,filter,None,None);
                    self.review = Default::default();
                    self.diagnostics_summary=false;
                    self.summary_hover_lock.clear();
                    self.switch_analysis(ctx,inspector_ui::AnalysisMode::Connections);
                }
                return;
            }
            InspectPort { port, sample_frame }
                if self.main_view == MainView::Topology
                    && self.viewport_provider.as_ref().is_some_and(|p| p.is_local()) =>
            {
                if let Ok(filter) = PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::Is,
                        predicate: FilterPredicate::Port {
                            direction: source::AddressDirection::Either,
                            range: port..=port,
                        },
                    }],
                ) {
                    self.drill_into(ctx, filter, None, Some(sample_frame as u64 + 1));
                }
                return;
            }
            InspectNode {sample_frame,is_process,key} if self.main_view==MainView::Topology &&
                self.viewport_provider.as_ref().is_some_and(|p|p.is_local())=>{
                let filter=if is_process{self.topology_filter(Some(key),None)}else{self.topology_filter(None,Some(key))};
                if !filter.is_empty(){self.drill_into(ctx,filter,None,Some(sample_frame as u64+1));}
                return;
            }
            InspectPort { sample_frame, .. }
            | InspectNode { sample_frame, .. }
            | InspectPair { sample_frame, .. } => {
                self.clear_analysis_origin(ctx);
                if self.packet_list_contains(sample_frame) {
                    self.jump_to_frame(ctx, sample_frame, false);
                } else {
                    self.activate_frame(sample_frame);
                    theme::push_toast(
                        ctx,
                        theme::ToastKind::Warning,
                        crate::i18n::tr(
                            ctx,
                            "Representative frame is outside the current filter",
                            "代表帧在当前筛选之外",
                        ),
                    );
                    ctx.request_repaint();
                }
                return;
            }
            PinTrack {
                label,
                process,
                remote_ip,
            } => {
                let filter = self.topology_filter(process, remote_ip);
                self.pin_investigation_filter(ctx,label,filter);
                return;
            }
            PinPort(port) => {
                if let Ok(filter) = PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::Is,
                        predicate: FilterPredicate::Port {
                            direction: source::AddressDirection::Either,
                            range: port..=port,
                        },
                    }],
                ) {
                    self.pin_investigation_filter(ctx, String::new(), filter);
                }
                return;
            }
            ExcludeSelection => {
                let current = self.effective_packet_filters();
                if current.is_empty() {
                    return;
                }
                let inverted = invert_packet_filter_selection(&current);
                self.packet_quick_search.clear();
                self.apply_packet_filters(inverted);
                self.rebuild_filter();
                workbench_integration::sync_packet_filter(ctx, generation, &self.packet_filters);
                workbench_integration::invalidate(ctx, generation);
                ctx.request_repaint();
                return;
            }
            ViewPackets => {
                self.switch_to_packets(ctx);
                ctx.request_repaint();
                return;
            }
            ClearSelection => {
                self.packet_quick_search.clear();
                self.set_scope(TrackScope::Overall);
                self.apply_packet_filters(PacketFilterSet::default());
                self.rebuild_filter();
                workbench_integration::sync_packet_filter(ctx, generation, &self.packet_filters);
                workbench_integration::invalidate(ctx, generation);
                ctx.request_repaint();
                return;
            }
        };
        self.apply_packet_filters(filter);
        ctx.request_repaint();
    }

    fn apply_local_quick_filter(&mut self, ctx: &egui::Context, condition: FilterCondition) {
        if let Ok(added) = PacketFilterSet::new(FilterMode::All, vec![condition]) {
            self.apply_packet_filters(self.packet_filters.intersect(&added));
            self.switch_to_packets(ctx);
        }
    }

    fn local_paged_analysis_view(&mut self, ui: &mut egui::Ui, mode: inspector_ui::AnalysisMode) {
        use inspector_ui::AnalysisMode;
        let lang = crate::i18n::current(ui.ctx());
        if matches!(mode, AnalysisMode::Diagnostics | AnalysisMode::Connections) {
            if let Some(provider) = self
                .viewport_provider
                .as_mut()
                .filter(|provider| provider.is_local())
            {
                provider.request_local_analytics();
            }
        }
        let query_failed =
            Self::show_paged_query_issue(ui, self.viewport_provider.as_mut().unwrap());
        match mode {
            AnalysisMode::Diagnostics => {
                self.summary_hover_lock.clear();
                let (diagnostics, pending) = {
                    let provider = self.viewport_provider.as_ref().unwrap();
                    let (analytics, pending) = provider.local_analytics_snapshot();
                    (analytics.map(|a| a.diagnostics.clone()), pending)
                };
                let Some(diag) = diagnostics else {
                    if query_failed {
                        return;
                    }
                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new(crate::i18n::t(
                            lang,
                            "Computing diagnostic events…",
                            "正在统计诊断事件…",
                        ))
                        .color(theme::MUTED),
                    );
                    return;
                };
                let updating = if pending {
                    crate::i18n::t(lang, " · Updating", " · 正在更新")
                } else {
                    ""
                };
                ui.label(
                    egui::RichText::new(format!(
                        "{}{updating}",
                        crate::i18n::t(lang, "Capture Quality", "捕获质量")
                    ))
                    .size(12.0)
                    .color(theme::MUTED),
                );
                ui.add_space(4.0);
                let mut jump_frame: Option<u64> = None;
                let frame_metric = |n: u64| {
                    if lang.is_en() {
                        format!("{} frames", theme::grouped_u64(n))
                    } else {
                        format!("{} 帧", theme::grouped_u64(n))
                    }
                };
                let cards: [(&str, String, &str, bool, &[u64]); 3] = [
                    (
                        crate::i18n::t(lang, "Truncated Frames", "截断帧数"),
                        frame_metric(diag.truncated_frames),
                        crate::i18n::t(
                            lang,
                            "Packets whose captured length is shorter than original wire length",
                            "捕获长度小于原始长度的报文",
                        ),
                        diag.truncated_frames > 0,
                        &diag.sample_truncated_ids,
                    ),
                    (
                        crate::i18n::t(lang, "Partially Parsed Frames", "部分解析帧数"),
                        frame_metric(diag.malformed_frames),
                        crate::i18n::t(
                            lang,
                            "Packets with truncated or malformed protocol fields",
                            "协议字段存在截断或畸形标记的报文",
                        ),
                        diag.malformed_frames > 0,
                        &diag.sample_malformed_ids,
                    ),
                    (
                        crate::i18n::t(lang, "Checksum Sample Errors", "校验和异常采样"),
                        if lang.is_en() {
                            format!(
                                "{} / {} sampled",
                                theme::grouped_u64(diag.bad_checksum_frames),
                                theme::grouped_u64(diag.bad_checksum_sampled)
                            )
                        } else {
                            format!(
                                "{} / {} 采样",
                                theme::grouped_u64(diag.bad_checksum_frames),
                                theme::grouped_u64(diag.bad_checksum_sampled)
                            )
                        },
                        crate::i18n::t(
                            lang,
                            "IPv4/TCP/UDP/ICMP checksum verification sampled across the first 256 frames in scope",
                            "从当前范围前 256 帧抽样校验 IPv4/TCP/UDP/ICMP 校验和",
                        ),
                        diag.bad_checksum_frames > 0,
                        &diag.sample_bad_checksum_ids,
                    ),
                ];
                egui::ScrollArea::vertical()
                    .id_salt(("local-paged-diagnostics", self.session_generation))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 8.0;
                        for (title, metric, description, alert, samples) in cards {
                            egui::Frame::new()
                                .fill(theme::CARD_BG)
                                .stroke(Stroke::new(1.0_f32, theme::SUBTLE_BORDER))
                                .corner_radius(6.0)
                                .inner_margin(egui::Margin::same(10))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new(title).strong().color(theme::INK),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                ui.label(
                                                    egui::RichText::new(metric).strong().color(
                                                        if alert {
                                                            theme::ALERT
                                                        } else {
                                                            theme::MUTED
                                                        },
                                                    ),
                                                );
                                            },
                                        );
                                    });
                                    ui.label(
                                        egui::RichText::new(description)
                                            .small()
                                            .color(theme::MUTED),
                                    );
                                    if !samples.is_empty() {
                                        ui.add_space(4.0);
                                        ui.horizontal_wrapped(|ui| {
                                            ui.spacing_mut().item_spacing = Vec2::new(4.0, 4.0);
                                            ui.label(
                                                egui::RichText::new(crate::i18n::t(
                                                    lang,
                                                    "Samples:",
                                                    "样本帧：",
                                                ))
                                                .small()
                                                .color(theme::MUTED),
                                            );
                                            for &id in samples {
                                                let hover = if lang.is_en() {
                                                    format!("Inspect frame #{id}")
                                                } else {
                                                    format!("在详情面板中打开第 #{id} 帧")
                                                };
                                                if ui
                                                    .add(theme::compact_button(format!("#{id}")))
                                                    .on_hover_text(hover)
                                                    .clicked()
                                                {
                                                    jump_frame = Some(id);
                                                }
                                            }
                                        });
                                    }
                                });
                        }
                        if diag.truncated_frames == 0
                            && diag.malformed_frames == 0
                            && diag.bad_checksum_frames == 0
                        {
                            ui.label(
                                egui::RichText::new(crate::i18n::t(
                                    lang,
                                    "No truncated, malformed, or checksum-error packets found in current scope.",
                                    "当前范围内未发现截断、部分解析或校验和异常报文。",
                                ))
                                .small()
                                .color(theme::ACTIVE),
                            );
                        }
                    });
                if let Some(packet_id) = jump_frame {
                    if let Ok(index) = usize::try_from(packet_id.saturating_sub(1)) {
                        self.jump_to_frame(ui.ctx(), index, false);
                    }
                }
            }
            AnalysisMode::Connections => {
                let (endpoints, pending, live_appending, supports_review) = {
                    let provider = self.viewport_provider.as_ref().unwrap();
                    let (analytics, pending) = provider.local_analytics_snapshot();
                    (
                        analytics.map(|a| a.endpoints.clone()),
                        pending,
                        provider.is_appending(),
                        provider.supports_review(),
                    )
                };
                let updating = if pending {
                    crate::i18n::t(lang, " · Updating", " · 正在更新")
                } else {
                    ""
                };
                let hint = if supports_review {
                    crate::i18n::t(
                        lang,
                        "Switch to Details above to inspect full bidirectional flows and handshake RTT.",
                        "切换上方「明细」可查看当前视窗或整段录制的完整双向连接与握手 RTT。",
                    )
                } else {
                    crate::i18n::t(
                        lang,
                        "Use Follow Stream / Filter This Flow in any packet inspector.",
                        "在任意报文详情中可查看「追踪流 / 仅看此流」。",
                    )
                };
                let heading_prefix =
                    crate::i18n::t(lang, "Top Endpoints · By Bytes", "主要端点 · 按字节排序");
                let Some(endpoints) = endpoints else {
                    self.summary_hover_lock
                        .sync_scope(self.session_generation, mode);
                    ui.label(
                        egui::RichText::new(format!("{heading_prefix}{updating}"))
                            .size(12.0)
                            .color(theme::INK),
                    );
                    ui.label(egui::RichText::new(hint).small().color(theme::MUTED));
                    if query_failed {
                        return;
                    }
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(crate::i18n::t(
                            lang,
                            "Computing top endpoints…",
                            "正在统计主要端点…",
                        ))
                        .color(theme::MUTED),
                    );
                    return;
                };
                if endpoints.is_empty() {
                    self.summary_hover_lock.clear();
                    ui.label(
                        egui::RichText::new(format!("{heading_prefix}{updating}"))
                            .size(12.0)
                            .color(theme::INK),
                    );
                    ui.label(egui::RichText::new(hint).small().color(theme::MUTED));
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(crate::i18n::t(
                            lang,
                            "No endpoints identified in current scope",
                            "当前范围内未识别出通信端点",
                        ))
                        .color(theme::INK),
                    );
                    return;
                }
                let pointer_pos = ui.input(|i| i.pointer.hover_pos());
                let (hover_locked, order) = self.summary_hover_lock.update_for_rows(
                    self.session_generation,
                    mode,
                    live_appending,
                    pointer_pos,
                    &endpoints,
                    |row| row.address.as_str(),
                );
                let locked = if hover_locked {
                    crate::i18n::t(lang, " · Hover locked", " · 悬停锁定排序")
                } else {
                    ""
                };
                ui.label(
                    egui::RichText::new(format!("{heading_prefix}{updating}{locked}"))
                        .size(12.0)
                        .color(theme::INK),
                );
                ui.label(egui::RichText::new(hint).small().color(theme::MUTED));
                let mut clicked_filter: Option<FilterCondition> = None;
                ui.add_space(2.0);
                ui.spacing_mut().item_spacing.y = 0.0;
                let scroll_out = egui::ScrollArea::vertical()
                    .id_salt(("local-paged-endpoints", self.session_generation))
                    .auto_shrink([false, false])
                    .show_rows(
                        ui,
                        packet_list::ANALYSIS_ROW_HEIGHT,
                        order.len(),
                        |ui, rows| {
                            for ordinal in rows {
                                let row = &endpoints[order[ordinal]];
                                let secondary = if lang.is_en() {
                                    format!(
                                        "{} frames · {} · Click to filter endpoint",
                                        theme::grouped_u64(row.frames),
                                        Self::format_paged_bytes(row.bytes)
                                    )
                                } else {
                                    format!(
                                        "{} 帧 · {} · 点击筛选此端点",
                                        theme::grouped_u64(row.frames),
                                        Self::format_paged_bytes(row.bytes)
                                    )
                                };
                                if packet_list::analysis_row(
                                    ui,
                                    ordinal,
                                    &row.address,
                                    &secondary,
                                    row.frames as usize,
                                    false,
                                ) {
                                    if let Ok(matcher) =
                                        row.address.parse::<source::AddressMatcher>()
                                    {
                                        clicked_filter = Some(FilterCondition {
                                            relation: FilterRelation::Is,
                                            predicate: FilterPredicate::Address {
                                                direction: source::AddressDirection::Either,
                                                matcher,
                                            },
                                        });
                                    }
                                }
                            }
                        },
                    );
                self.summary_hover_lock.record_rect(scroll_out.inner_rect);
                if let Some(condition) = clicked_filter {
                    self.apply_local_quick_filter(ui.ctx(), condition);
                }
            }
            AnalysisMode::Transactions => {
                let (facets, pending, live_appending) = {
                    let provider = self.viewport_provider.as_ref().unwrap();
                    let (facets, pending) = provider.protocol_facets_snapshot();
                    (
                        facets.map(|slice| slice.to_vec()),
                        pending,
                        provider.is_appending(),
                    )
                };
                let Some(facets) = facets else {
                    self.summary_hover_lock
                        .sync_scope(self.session_generation, mode);
                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new(crate::i18n::t(
                            lang,
                            "Computing protocol breakdown…",
                            "正在统计协议层级…",
                        ))
                        .color(theme::MUTED),
                    );
                    return;
                };
                let updating = if pending {
                    crate::i18n::t(lang, " · Updating", " · 正在更新")
                } else {
                    ""
                };
                let total_bytes: u64 = facets.iter().map(|(_, _, bytes)| *bytes).sum();
                if facets.is_empty() {
                    self.summary_hover_lock.clear();
                    let header = if lang.is_en() {
                        format!(
                            "Protocol Mix · {} protocols · Total {}{updating}",
                            facets.len(),
                            Self::format_paged_bytes(total_bytes)
                        )
                    } else {
                        format!(
                            "协议层级统计 · {} 种协议 · 共 {}{updating}",
                            facets.len(),
                            Self::format_paged_bytes(total_bytes)
                        )
                    };
                    ui.label(egui::RichText::new(header).size(12.0).color(theme::MUTED));
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(crate::i18n::t(
                            lang,
                            "No protocol statistics in current scope",
                            "当前范围内没有协议统计记录",
                        ))
                        .color(theme::INK),
                    );
                    return;
                }
                let pointer_pos = ui.input(|i| i.pointer.hover_pos());
                let (hover_locked, order) = self.summary_hover_lock.update_for_rows(
                    self.session_generation,
                    mode,
                    live_appending,
                    pointer_pos,
                    &facets,
                    |(protocol, _, _)| protocol.as_str(),
                );
                let locked = if hover_locked {
                    crate::i18n::t(lang, " · Hover locked", " · 悬停锁定排序")
                } else {
                    ""
                };
                let header = if lang.is_en() {
                    format!(
                        "Protocol Mix · {} protocols · Total {}{updating}{locked}",
                        facets.len(),
                        Self::format_paged_bytes(total_bytes)
                    )
                } else {
                    format!(
                        "协议层级统计 · {} 种协议 · 共 {}{updating}{locked}",
                        facets.len(),
                        Self::format_paged_bytes(total_bytes)
                    )
                };
                ui.label(egui::RichText::new(header).size(12.0).color(theme::MUTED));
                let mut clicked_filter: Option<FilterCondition> = None;
                ui.spacing_mut().item_spacing.y = 0.0;
                let scroll_out = egui::ScrollArea::vertical()
                    .id_salt(("local-paged-protocols", self.session_generation))
                    .auto_shrink([false, false])
                    .show_rows(
                        ui,
                        packet_list::ANALYSIS_ROW_HEIGHT,
                        order.len(),
                        |ui, rows| {
                            for ordinal in rows {
                                let (protocol, frames, bytes) = &facets[order[ordinal]];
                                let share = if total_bytes > 0 {
                                    (*bytes as f64) * 100.0 / (total_bytes as f64)
                                } else {
                                    0.0
                                };
                                let title = theme::protocol_display_label(protocol);
                                let secondary = if lang.is_en() {
                                    format!(
                                        "{} frames · {} · {:.1}% bytes · Click to filter protocol",
                                        theme::grouped_u64(*frames),
                                        Self::format_paged_bytes(*bytes),
                                        share
                                    )
                                } else {
                                    format!(
                                        "{} 帧 · {} · 字节占比 {:.1}% · 点击按协议筛选",
                                        theme::grouped_u64(*frames),
                                        Self::format_paged_bytes(*bytes),
                                        share
                                    )
                                };
                                if packet_list::analysis_row(
                                    ui,
                                    ordinal,
                                    &title,
                                    &secondary,
                                    *frames as usize,
                                    false,
                                ) {
                                    clicked_filter = Some(FilterCondition {
                                        relation: FilterRelation::Is,
                                        predicate: FilterPredicate::Protocol(protocol.clone()),
                                    });
                                }
                            }
                        },
                    );
                self.summary_hover_lock.record_rect(scroll_out.inner_rect);
                if let Some(condition) = clicked_filter {
                    self.apply_local_quick_filter(ui.ctx(), condition);
                }
            }
            AnalysisMode::Packets | AnalysisMode::Topology | AnalysisMode::Processes => {
                unreachable!()
            }
        }
    }

    fn diagnostics_switcher(&mut self, ui: &mut egui::Ui, local_paged: bool) {
        if ui
            .ctx()
            .data_mut(|d| {
                d.remove_temp::<bool>(egui::Id::new("pa-inline-diagnostics-bar-rendered"))
            })
            .unwrap_or(false)
        {
            return;
        }
        use inspector_ui::AnalysisMode::*;
        let lang = crate::i18n::current(ui.ctx());
        let review = self
            .viewport_provider
            .as_ref()
            .is_some_and(|p| p.supports_review());
        ui.horizontal(|ui| {
            let labels = if local_paged {
                if lang.is_en() {
                    ["Top Endpoints", "Protocol Mix", "Capture Quality"]
                } else {
                    ["主要端点", "协议分布", "捕获质量"]
                }
            } else if lang.is_en() {
                ["Connections", "Transactions", "Anomalies"]
            } else {
                ["双向连接", "协议事务", "异常诊断"]
            };
            theme::control_row(ui);
            if let Some(mode) = workbench_bar::segmented_tabs(
                ui,
                self.diagnostics_mode,
                &[
                    (Connections, labels[0]),
                    (Transactions, labels[1]),
                    (Diagnostics, labels[2]),
                ],
                true,
            ) {
                self.switch_analysis(ui.ctx(), mode);
            }
            if review {
                ui.add_space(4.0);
                if let Some(summary) = workbench_bar::segmented_tabs(
                    ui,
                    self.diagnostics_summary,
                    &[
                        (false, crate::i18n::t(lang, "Details", "明细")),
                        (true, crate::i18n::t(lang, "Summary", "统计")),
                    ],
                    true,
                ) {
                    if summary != self.diagnostics_summary {
                        self.diagnostics_summary = summary;
                        ui.ctx().request_repaint();
                    }
                }
            }
            if review && !self.diagnostics_summary {
                self.review_actions(ui);
            } else if let Some(action) = self.show_analysis_report_header(ui) {
                self.handle_analysis_report_action(ui.ctx(), action);
            }
        });
        let (sep_rect, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width().max(0.0), 1.0),
            egui::Sense::hover(),
        );
        ui.painter().hline(
            sep_rect.x_range(),
            sep_rect.center().y,
            Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
        );
    }

    fn diagnostics_view(&mut self, ui: &mut egui::Ui) {
        let local_paged = self
            .viewport_provider
            .as_ref()
            .is_some_and(|provider| provider.is_local());
        let review=self.viewport_provider.as_ref().is_some_and(|p|p.supports_review());
        self.diagnostics_switcher(ui, local_paged && (!review || self.diagnostics_summary));
        self.evidence_section(ui);
        let mode = self.diagnostics_mode;
        if review && !self.diagnostics_summary {
            if !Self::show_paged_query_issue(ui, self.viewport_provider.as_mut().unwrap()) {
                self.review_view(ui);
            }
            return;
        }
        if local_paged {
            self.local_paged_analysis_view(ui, mode);
            return;
        }
        let relations = self.current_relations(ui.ctx());
        self.show_diagnostics_results(
            ui,
            mode,
            Some(&|ip| relations.resolve_ip_str(ip)),
            self.remote_base_offset,
        );
    }

    fn packet_list(&mut self, ui: &mut egui::Ui) {
        let local_pages = self
            .viewport_provider
            .as_ref()
            .is_some_and(viewport_provider::ViewportProvider::is_local);
        if self.viewport_provider.is_some() && !local_pages {
            self.viewport_packet_list(ui);
            return;
        }
        let lang = crate::i18n::current(ui.ctx());
        self.packet_search_toolbar(ui);
        let selection = self.selection;
        if let Some((a, b)) = selection {
            ui.add_space(2.0);
            let scope = self.track_scope_label();
            let range_name = if self.selection_editing() {
                crate::i18n::t(lang, "Selecting", "正在框选")
            } else {
                crate::i18n::t(lang, "Time Selection", "时间选区")
            };
            let scope_title = if self.track_scope != TrackScope::Overall {
                scope.clone()
            } else {
                range_name.to_owned()
            };
            let bounds = (a.min(b), a.max(b));
            let subtitle = self.clock_span(bounds, 3, false, "–");
            let tooltip = if lang.is_en() {
                format!(
                    "{scope} · Selection {} [start, end)",
                    self.clock_span(bounds, 9, true, " – ")
                )
            } else {
                format!(
                    "{scope} · 选区 {}（左闭右开）",
                    self.clock_span(bounds, 9, true, " – ")
                )
            };
            let export_label = crate::i18n::t(lang, "Export Selection…", "导出选区…");
            let clear_label = crate::i18n::t(lang, "Clear", "清除");
            packet_list::scope_controls(
                ui,
                &scope_title,
                &subtitle,
                TIME_SELECTION,
                &tooltip,
                &[export_label, clear_label],
                |ui| {
                    let empty_msg = crate::i18n::t(
                        lang,
                        "No matching packets in current selection.",
                        "当前选区内没有符合条件的报文。",
                    );
                    let blocker = self.selection_export_blocker().or_else(|| {
                        if let Some(provider) = self
                            .viewport_provider
                            .as_ref()
                            .filter(|provider| provider.is_local())
                        {
                            // A live prefix can advance before the previous count
                            // arrives. Confirm the exact selected snapshot in the dialog.
                            (provider.local_packet_count() == Some(0)).then_some(empty_msg)
                        } else {
                            (self.filtered_len() == 0).then_some(empty_msg)
                        }
                    });
                    let export =
                        ui.add_enabled(blocker.is_none(), theme::control_button(export_label));
                    if let Some(reason) = blocker {
                        export.on_disabled_hover_text(reason);
                    } else if export.clicked() {
                        match self.prepare_selection_export() {
                            Ok(request) => self.pending_selection_export = Some(request),
                            Err(reason) => self.status = reason,
                        }
                    }
                    if ui.add(theme::control_button(clear_label)).clicked() {
                        self.selection = None;
                        self.rebuild_filter();
                        ui.ctx().request_repaint();
                    }
                },
            );
        }
        ui.add_space(2.0);
        if self.replay_active {
            let label = if self.playback_list_follow {
                crate::i18n::t(lang, "Pause Follow", "暂停跟随")
            } else {
                crate::i18n::t(lang, "Resume Follow", "恢复跟随")
            };
            if ui.add(theme::control_button(label)).clicked() {
                self.playback_list_follow = !self.playback_list_follow;
            }
        }
        if local_pages {
            let paged_preview = self.paged_live_preview();
            let (rows_empty, has_preview, rows_pending, through_id) = {
                let provider = self.viewport_provider.as_ref().unwrap();
                let has_preview = paged_preview
                    && provider
                        .local_section()
                        .is_some_and(|section| !provider.live_tail_newest_rows(section, 1).is_empty());
                (
                    provider.rows.is_empty(),
                    has_preview,
                    provider.rows_pending(),
                    provider.through_id,
                )
            };
            if rows_empty && !has_preview {
                let columns = packet_list::ColumnWidths::new(
                    ui,
                    usize::try_from(through_id).unwrap_or(usize::MAX),
                );
                packet_list::headings(ui, &columns);
                ui.add_space(8.0);
                if let Some(index) = self.selected.filter(|_| self.drawer_open) {
                    Self::missing_packet_notice(ui, index, 0);
                }
                if Self::show_paged_query_issue(ui, self.viewport_provider.as_mut().unwrap()) {
                    return;
                }
                if rows_pending {
                    theme::surfaces::empty_state(
                        ui,
                        crate::i18n::t(lang, "Loading packets…", "正在加载报文…"),
                        None,
                    );
                } else {
                    let has_any_filter = self.has_active_packet_filters();
                    let message = if has_any_filter {
                        crate::i18n::t(
                            lang,
                            "No packets match current filters",
                            "没有符合筛选条件的报文",
                        )
                    } else if self.replay_active {
                        crate::i18n::t(
                            lang,
                            "No matching packets at current replay position",
                            "当前回放位置尚无匹配报文",
                        )
                    } else if selection.is_some() {
                        crate::i18n::t(lang, "No packets in time selection", "时间选区内没有报文")
                    } else if self.track_scope != TrackScope::Overall {
                        crate::i18n::t(lang, "No packets in this track", "当前轨道内没有报文")
                    } else {
                        crate::i18n::t(lang, "No packets in this source", "此来源没有报文")
                    };
                    let detail = has_any_filter.then_some(crate::i18n::t(
                        lang,
                        "Clearing filters preserves the current track and time range.",
                        "清除筛选会保留轨道和时间范围。",
                    ));
                    theme::surfaces::empty_state(ui, message, detail);
                    if has_any_filter
                        || selection.is_some()
                        || self.track_scope != TrackScope::Overall
                    {
                        ui.vertical_centered(|ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                                if has_any_filter
                                    && ui
                                        .add(theme::compact_button(crate::i18n::t(
                                            lang,
                                            "Clear Filters",
                                            "清除筛选",
                                        )))
                                        .clicked()
                                {
                                    self.clear_packet_filters(ui.ctx());
                                }
                                if selection.is_some()
                                    && ui
                                        .add(theme::compact_button(crate::i18n::t(
                                            lang,
                                            "Clear Time Selection",
                                            "清除时间选区",
                                        )))
                                        .clicked()
                                {
                                    self.selection = None;
                                    self.focused_selection = None;
                                    self.rebuild_filter();
                                    ui.ctx().request_repaint();
                                }
                                if self.track_scope != TrackScope::Overall
                                    && ui
                                        .add(theme::compact_button(crate::i18n::t(
                                            lang,
                                            "Back to Overall Track",
                                            "返回总体轨道",
                                        )))
                                        .clicked()
                                {
                                    self.set_scope(TrackScope::Overall);
                                    self.rebuild_filter();
                                    ui.ctx().request_repaint();
                                }
                            });
                        });
                    }
                }
                return;
            }
            self.viewport_packet_list(ui);
            return;
        }
        let columns = packet_list::ColumnWidths::with_display_id_offset(
            ui,
            self.session.packets.len(),
            self.remote_base_offset,
        );
        packet_list::headings(ui, &columns);
        let count = self.filtered_len();
        let live_streaming = self.is_actively_streaming()
            && self.follow_live
            && self.selection.is_none()
            && !self.replay_active;
        if !live_streaming {
            self.live_list_motion.reset_for_inactive_live();
        }
        if self.packet_query_pending() {
            ui.weak(crate::i18n::t(lang, "Filtering…", "筛选中…"));
            return;
        }
        if count == 0 {
            self.live_list_motion.resident_ceiling_len = None;
            self.live_list_motion.future_revealed = 0;
            let has_any_filter = self.has_active_packet_filters();
            let message = if self.session.packets.is_empty() {
                if self.capture.phase() == platform::CapturePhase::Capturing {
                    crate::i18n::t(lang, "Waiting for first packet", "正在等待首条报文")
                } else {
                    crate::i18n::t(lang, "No packets in this source", "此来源没有报文")
                }
            } else if has_any_filter {
                crate::i18n::t(
                    lang,
                    "No packets match current filters",
                    "当前筛选无匹配报文",
                )
            } else if self.replay_active {
                crate::i18n::t(
                    lang,
                    "No matching packets at current replay position",
                    "当前回放位置尚无匹配报文",
                )
            } else if selection.is_some() {
                crate::i18n::t(lang, "No packets in time selection", "时间选区内没有报文")
            } else if self.track_scope != TrackScope::Overall {
                crate::i18n::t(lang, "No packets in this track", "当前轨道内没有报文")
            } else {
                crate::i18n::t(lang, "No packets in current window", "当前视窗内没有报文")
            };
            let detail = has_any_filter.then_some(crate::i18n::t(
                lang,
                "Clearing filters preserves the current track and time range.",
                "清除筛选会保留轨道和时间范围。",
            ));
            theme::surfaces::empty_state(ui, message, detail);
            ui.vertical_centered(|ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    if self.session.packets.is_empty()
                        && self.capture.phase() != platform::CapturePhase::Capturing
                    {
                        if !self.capture_busy()
                            && ui
                                .add(theme::compact_button(crate::i18n::t(
                                    lang,
                                    "Start Capture",
                                    "开始采集",
                                )))
                                .clicked()
                        {
                            self.request_action(Action::Start, ui.ctx());
                        }
                        if ui
                            .add(theme::compact_button(crate::i18n::t(
                                lang,
                                "Open Capture File…",
                                "打开抓包文件…",
                            )))
                            .clicked()
                        {
                            self.request_action(Action::Open, ui.ctx());
                        }
                        if ui
                            .add(theme::compact_button(crate::i18n::t(
                                lang,
                                "Load Sample",
                                "载入课程样例",
                            )))
                            .clicked()
                        {
                            self.request_action(Action::Coursework, ui.ctx());
                        }
                    } else if has_any_filter
                        || selection.is_some()
                        || self.track_scope != TrackScope::Overall
                    {
                        if has_any_filter
                            && ui
                                .add(theme::compact_button(crate::i18n::t(
                                    lang,
                                    "Clear Filters",
                                    "清除筛选",
                                )))
                                .on_hover_text(crate::i18n::t(
                                    lang,
                                    "Preserves track and time range",
                                    "保留轨道和时间范围",
                                ))
                                .clicked()
                        {
                            self.clear_packet_filters(ui.ctx());
                        }
                        if selection.is_some()
                            && ui
                                .add(theme::compact_button(crate::i18n::t(
                                    lang,
                                    "Clear Time Selection",
                                    "清除时间选区",
                                )))
                                .clicked()
                        {
                            self.selection = None;
                            self.focused_selection = None;
                            self.rebuild_filter();
                            ui.ctx().request_repaint();
                        }
                        if self.track_scope != TrackScope::Overall
                            && ui
                                .add(theme::compact_button(crate::i18n::t(
                                    lang,
                                    "Back to Overall Track",
                                    "返回总体轨道",
                                )))
                                .clicked()
                        {
                            self.set_scope(TrackScope::Overall);
                            self.rebuild_filter();
                            ui.ctx().request_repaint();
                        }
                    } else if !self.session.packets.is_empty() && !self.replay_active {
                        let entire = (0.0, self.session.duration().max(navigation::MIN_SPAN));
                        if (self.view.0 > entire.0 || self.view.1 < entire.1)
                            && ui
                                .add(theme::compact_button(crate::i18n::t(
                                    lang,
                                    "View Full Range",
                                    "查看完整时段",
                                )))
                                .clicked()
                        {
                            self.previous_view = Some(self.view);
                            self.view = entire;
                            self.follow_live = false;
                            self.live_frame = None;
                            self.rebuild_filter();
                        }
                    }
                });
            });
            return;
        }
        let pitch = columns.row_height();
        let total = count;
        let mut display_count = total;
        let mut slide_offset = 0.0_f32;
        let mut batch_freshness = 0.0_f32;
        let mut anchored_scroll: Option<f32> = None;
        if live_streaming {
            let now = Instant::now();
            let mut reset = false;
            match self.live_list_motion.plan_pre_render(ui, pitch) {
                LiveListScrollAction::None => {}
                LiveListScrollAction::ResumeLive => {
                    reset = true;
                }
                LiveListScrollAction::EnterDetached {
                    top_ord,
                    top_sub,
                    manual_pause,
                    hover_frozen,
                    ..
                } => {
                    let anchor = self
                        .displayed_packet_page(top_ord.min(total - 1), 1, true)
                        .first()
                        .copied();
                    let live_top = self.displayed_packet_page(0, 1, true).first().copied();
                    if let Some(anchor_id) = anchor {
                        self.live_list_motion.enter_detached(
                            anchor_id as u64,
                            top_sub,
                            manual_pause,
                            live_top.unwrap_or(anchor_id) as u64,
                        );
                        self.live_list_motion.hover_frozen = hover_frozen;
                        self.live_list_motion.resident_ceiling_len = Some(total);
                        self.live_list_motion.future_revealed = 0;
                    }
                }
            }
            if !self.live_list_motion.is_detached() {
                if self.live_list_motion.stability_hold(ui) {
                    if self.live_list_motion.transient_hold.is_none() {
                        self.live_list_motion.transient_hold = self
                            .displayed_packet_page(0, 1, true)
                            .first()
                            .map(|&id| id as u64);
                    }
                } else {
                    self.live_list_motion.transient_hold = None;
                }
            } else {
                self.live_list_motion.transient_hold = None;
            }

            if let LiveListMode::Detached {
                anchor_packet_id,
                anchor_sub_row_px,
                detached_top_id,
                ..
            } = self.live_list_motion.mode
            {
                self.live_list_motion.batch_time = None;
                let base_ceiling = self
                    .packet_list_ordinal(detached_top_id as usize)
                    .map(|asc| asc + 1)
                    .or(self.live_list_motion.resident_ceiling_len)
                    .unwrap_or(total);
                let mut effective = base_ceiling
                    .saturating_add(self.live_list_motion.future_revealed)
                    .min(total);
                if let Some(target_id) = self.pending_scroll_to_selected {
                    if let Some(ord) = self.packet_list_ordinal(target_id) {
                        if ord >= effective {
                            effective = (ord + 1).min(total);
                        }
                    }
                }
                self.live_list_motion.resident_ceiling_len = Some(effective);
                display_count = effective;
                if let Some(asc_ord) = self.packet_list_ordinal(anchor_packet_id as usize) {
                    let vis_ord = display_count.saturating_sub(1).saturating_sub(asc_ord);
                    let target_y = (vis_ord as f32 * pitch + anchor_sub_row_px).max(0.0);
                    if (target_y - self.live_list_motion.last_scroll_offset).abs() > 0.25 {
                        anchored_scroll = Some(target_y);
                    }
                }
            } else if let Some(hold_id) = self.live_list_motion.transient_hold {
                self.live_list_motion.batch_time = None;
                if let Some(asc_ord) = self.packet_list_ordinal(hold_id as usize) {
                    let vis_ord = display_count.saturating_sub(1).saturating_sub(asc_ord);
                    anchored_scroll = Some(vis_ord as f32 * pitch);
                }
            } else {
                let live_top_id = self.displayed_packet_page(0, 1, true).first().copied();
                let new_count = match (self.live_list_motion.last_top_id, live_top_id) {
                    (Some(prev), Some(curr)) if curr > prev => self
                        .displayed_packet_page(0, 8, true)
                        .iter()
                        .take_while(|&&id| id > prev)
                        .count(),
                    _ => 0,
                };
                if reset {
                    self.live_list_motion.last_top_id = live_top_id;
                    self.live_list_motion.batch_time = None;
                    anchored_scroll = Some(0.0);
                } else {
                    (slide_offset, batch_freshness) = self.live_list_motion.arrival_motion(
                        ui.ctx(),
                        now,
                        live_top_id,
                        new_count,
                    );
                }
            }
        }
        let prev_top_id = self.live_list_motion.prev_top_id;
        let is_detached = live_streaming && self.live_list_motion.is_detached();
        let hold_active = live_streaming && self.live_list_motion.transient_hold.is_some();
        let relations = (display_count > 0).then(|| self.current_relations(ui.ctx()));
        if self.drawer_open {
            if let Some(index) = self.selected.filter(|&id| !self.packet_list_contains(id)) {
                Self::missing_packet_notice(ui, index, self.remote_base_offset);
            }
        }
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.push_id(self.session_generation, |ui| {
                let newest_first = !self.replay_active;
                let scroll_salt = if self.replay_active {
                    "packets-replay"
                } else {
                    "packets-live"
                };
                let scroll_id = ui.make_persistent_id(egui::Id::new(scroll_salt));
                if self.replay_active && Self::replay_scroll_input(ui, scroll_id) {
                    self.playback_list_follow = false;
                }
                let mut scroll = egui::ScrollArea::vertical()
                    .id_salt(scroll_salt)
                    .auto_shrink([false, false]);
                if let Some(target_id) = self.pending_scroll_to_selected.take() {
                    let target_ord = self.packet_list_ordinal(target_id).map(|ordinal| {
                        if newest_first {
                            display_count.saturating_sub(1).saturating_sub(ordinal)
                        } else {
                            ordinal
                        }
                    });
                    if let Some(ord) = target_ord {
                        let row_h = columns.row_height();
                        let y = ord as f32 * row_h;
                        let visible_h = ui.available_height().max(row_h);
                        let current_offset = egui::scroll_area::State::load(ui.ctx(), scroll_id)
                            .map_or(self.live_list_motion.last_scroll_offset, |s| s.offset.y);
                        if y < current_offset || y + row_h > current_offset + visible_h {
                            let target_y = (y - (visible_h - row_h) * 0.35).max(0.0);
                            scroll = scroll.vertical_scroll_offset(target_y);
                        }
                    }
                } else if let Some(target_y) = anchored_scroll {
                    scroll = scroll.vertical_scroll_offset(target_y);
                } else if live_streaming && !is_detached && !hold_active && slide_offset > 0.0 {
                    scroll = scroll.vertical_scroll_offset(slide_offset);
                } else if self.replay_active
                    && self.playback_list_follow
                    && display_count as f32 * columns.row_height() > ui.available_height()
                {
                    let max_offset = (display_count as f32 * columns.row_height()
                        - ui.available_height())
                    .max(0.0);
                    scroll = scroll.vertical_scroll_offset(max_offset);
                }
                let mut pending_action = None;
                let mut visible_rows = 0..0;
                let page_rows = (ui.available_height() / columns.row_height())
                    .floor()
                    .clamp(1.0, 200.0) as usize;
                ui.ctx().data_mut(|d| {
                    d.insert_temp(
                        egui::Id::new(("packet-list-page-rows", self.workspace_remote)),
                        page_rows,
                    );
                });
                let session_generation = self.session_generation;
                let selected = self.selected;
                let output =
                    scroll.show_rows(ui, columns.row_height(), display_count, |ui, rows| {
                        visible_rows = rows.clone();
                        let ids = self.displayed_packet_page_capped(
                            rows.start,
                            rows.len(),
                            newest_first,
                            display_count,
                        );
                        let session = &self.session;
                        let hydration = &self.remote_hydration;
                        let row_summary_cache = &mut self.row_summary_cache;
                        let jump_flash_target = &mut self.jump_flash_target;
                        for (ordinal, index) in (rows.start..).zip(ids) {
                            let Some(p) = session.packets.get(index) else {
                                continue;
                            };
                            let capture_clock = match session.try_packet_timestamp_ns(index) {
                                Ok(time) => capture_clock::format_local(time, 3, false),
                                Err(_) => Some("时间读取失败".into()),
                            };
                            let (source, destination) = session.packet_endpoints(index);
                            let freshness = if !is_detached
                                && !hold_active
                                && batch_freshness > 0.0
                                && prev_top_id.is_some_and(|prev| index > prev)
                            {
                                batch_freshness
                            } else {
                                0.0
                            };
                            let captured_len = session.captured_len(index);
                            let entry =
                                row_summary_cache.get_or_insert(session_generation, index, || {
                                    let raw_owned = if matches!(p.protocol.as_str(), "TCP" | "UDP")
                                    {
                                        session.raw(index).ok()
                                    } else {
                                        None
                                    };
                                    let linktype = session.packet_linktype(index);
                                    compute_row_summary_entry(
                                        &p.protocol,
                                        &p.info,
                                        hydration.captured_len_for_truncation(index, captured_len),
                                        p.original_len,
                                        linktype,
                                        raw_owned.as_deref(),
                                    )
                                });
                            let jump_flash =
                                jump_flash_intensity(jump_flash_target, index, ui.ctx());
                            let tag = relations.as_deref().and_then(|r| entry.tag(r, index));
                            let hint = packet_list::RowSummaryHint {
                                smart_tag: tag.as_deref(),
                                l7_badge: entry
                                    .l7_badge
                                    .map(|proto| (proto.label(), theme::l7_protocol_color(proto))),
                                severity: entry.severity,
                                jump_flash,
                            };
                            if let Some(action) = packet_list::row_with_cue(
                                ui,
                                p,
                                (&source, &destination),
                                index,
                                ordinal,
                                selected == Some(index),
                                protocol_color(&p.protocol),
                                capture_clock.as_deref(),
                                captured_len,
                                &columns,
                                packet_list::RowVisualCue { freshness },
                                hint,
                            ) {
                                pending_action =
                                    Some((action, index, source, destination, p.protocol.clone()));
                            }
                        }
                    });
                let pane_rect = output.inner_rect;
                self.live_list_motion.list_rect = Some(pane_rect);
                let post_pointer_in_list = pointer_in_rect(ui, pane_rect);
                let post_pointer_in_trigger = live_list_motion::pointer_in_rect(
                    ui,
                    live_list_motion::hover_freeze_rect(pane_rect),
                );
                let post_hover_suppressed = self
                    .live_list_motion
                    .update_hover_guard(post_pointer_in_list);
                let wheel = if post_pointer_in_list.is_some() {
                    ui.input(|input| input.raw_scroll_delta.y)
                } else {
                    0.0
                };
                let raw_offset = output.state.offset.y;
                let offset = if !is_detached && !hold_active {
                    (raw_offset - slide_offset).max(0.0)
                } else {
                    raw_offset.max(0.0)
                };
                self.live_list_motion.last_scroll_offset = offset;
                if live_streaming && display_count > 0 && !hold_active {
                    let (top_ord, top_sub) = scroll_anchor_from_offset(offset, pitch);
                    let top_id = self
                        .displayed_packet_page_capped(
                            top_ord.min(display_count - 1),
                            1,
                            true,
                            display_count,
                        )
                        .first()
                        .copied();
                    let head_id = self
                        .displayed_packet_page_capped(0, 1, true, display_count)
                        .first()
                        .copied();
                    if !self.live_list_motion.is_detached()
                        && !self.live_list_motion.manual_pause
                        && (offset > packet_list::ROW_HEIGHT * 0.5
                            || (post_pointer_in_trigger.is_some() && !post_hover_suppressed))
                    {
                        let hover_enter = offset <= packet_list::ROW_HEIGHT * 0.5;
                        if let Some(anchor_id) = top_id {
                            let live_top = head_id.unwrap_or(anchor_id);
                            self.live_list_motion.enter_detached(
                                anchor_id as u64,
                                top_sub,
                                false,
                                live_top as u64,
                            );
                            self.live_list_motion.hover_frozen = hover_enter;
                            self.live_list_motion.resident_ceiling_len = Some(display_count);
                            self.live_list_motion.future_revealed = 0;
                        }
                    } else if self.live_list_motion.is_detached() {
                        let snapped_to_anchor = anchored_scroll
                            .is_some_and(|target| (offset - target).abs() < 0.5);
                        self.live_list_motion.update_detached_anchor_and_hover(
                            pitch,
                            offset,
                            top_id.map(|id| id as u64),
                            top_sub,
                            !snapped_to_anchor,
                        );
                        let unrevealed = total.saturating_sub(display_count);
                        let (revealed_now, _) = self.live_list_motion.plan_future_reveal(
                            visible_rows.start,
                            wheel,
                            offset,
                            None,
                            unrevealed,
                            16,
                        );
                        if revealed_now > 0 {
                            self.live_list_motion.future_revealed += revealed_now;
                            self.live_list_motion.resident_ceiling_len =
                                Some(display_count + revealed_now);
                            ui.ctx().request_repaint();
                        }
                        if self.live_list_motion.settle_detached_top(
                            offset,
                            revealed_now,
                            unrevealed > 0,
                            post_pointer_in_trigger,
                            post_hover_suppressed,
                            head_id.map(|id| id as u64),
                            Some(total),
                        ) {
                            ui.ctx().request_repaint();
                        }
                    }
                    if let LiveListMode::Detached {
                        anchor_packet_id,
                        detached_top_id,
                        ..
                    } = self.live_list_motion.mode
                    {
                        let pending = self
                            .packet_list_ordinal(detached_top_id as usize)
                            .map_or_else(
                                || total.saturating_sub(display_count),
                                |asc| total.saturating_sub(1).saturating_sub(asc),
                            ) as u64;
                        let dist = self
                            .packet_list_ordinal(anchor_packet_id as usize)
                            .map_or(1, |asc| total.saturating_sub(1).saturating_sub(asc))
                            as u64;
                        self.live_list_motion.show_floating_pill(
                            ui,
                            ("resident-live-floating-pill", self.session_generation),
                            pane_rect,
                            pending,
                            dist,
                        );
                    }
                }
                if let Some((action, index, source, destination, protocol)) = pending_action {
                    self.handle_packet_row_action(
                        ui.ctx(),
                        action,
                        index,
                        &source,
                        &destination,
                        &protocol,
                    );
                }
                #[cfg(test)]
                ui.ctx().data_mut(|data| {
                    data.insert_temp(
                        egui::Id::new("test-packet-list-scroll-id"),
                        (self.replay_active, output.id),
                    );
                });
                let _ = output.id;
            });
        });
    }

    fn all_packet_section_index(
        &self,
        ctx: &egui::Context,
    ) -> Option<Arc<std::sync::Mutex<SectionArrivalIndex>>> {
        let id = egui::Id::new(("all-packets-index", self.workspace_remote));
        if self.session.sections.as_slice() == [self.session.active_section] {
            if let Some(shared) = ctx.data(|data| {
                data.get_temp::<Arc<std::sync::Mutex<SectionArrivalIndex>>>(id)
            }) {
                let mut cache = shared.lock().expect("all packet index lock");
                cache.scanned = 0;
                cache.ids = Vec::new();
            }
            return None;
        }
        let generation = self.session_generation;
        let section = self.session.active_section;
        let revision = self.session.data_revision();
        let shared = ctx.data_mut(|data| {
            data.get_temp_mut_or_insert_with(id, || {
                Arc::new(std::sync::Mutex::new(SectionArrivalIndex {
                    generation,
                    section,
                    revision,
                    scanned: 0,
                    ids: Vec::new(),
                }))
            })
            .clone()
        });
        {
            let mut cache = shared.lock().expect("all packet index lock");
            if cache.generation != generation || cache.section != section {
                cache.generation = generation;
                cache.section = section;
                cache.scanned = 0;
                cache.ids = Vec::new();
            } else if !cache.revision.is_prefix_of(revision) {
                cache.scanned = 0;
                cache.ids.clear();
            }
            let scanned = cache.scanned;
            cache.ids.extend(
                self.session
                    .packets
                    .iter()
                    .enumerate()
                    .skip(scanned)
                    .filter_map(|(id, packet)| (packet.section == section).then_some(id)),
            );
            cache.revision = revision;
            cache.scanned = self.session.packets.len();
        }
        Some(shared)
    }

    fn arrival_rows<'a>(&self, index: Option<&'a SectionArrivalIndex>) -> ArrivalRows<'a> {
        ArrivalRows {
            len: index.map_or(self.session.packets.len(), |index| index.ids.len()),
            section_ids: index.map(|index| index.ids.as_slice()),
        }
    }

    fn all_packet_list(&mut self, ui: &mut egui::Ui) {
        if let Some(provider) = self.viewport_provider.as_ref().filter(|p| p.is_local()) {
            let total = provider.local_frame_count();
            if total == 0 {
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(crate::i18n::tr(
                        ui.ctx(),
                        "No packets in this recording section",
                        "当前记录段暂无报文",
                    ))
                    .strong()
                    .color(theme::INK),
                );
                return;
            }
            self.viewport_packet_list(ui);
            return;
        }
        let section_index = self.all_packet_section_index(ui.ctx());
        let section_index = section_index
            .as_ref()
            .map(|index| index.lock().expect("all packet index lock"));
        let arrival = self.arrival_rows(section_index.as_deref());
        if arrival.len == 0 {
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(crate::i18n::tr(
                    ui.ctx(),
                    "No packets in this recording section",
                    "当前记录段暂无报文",
                ))
                .strong()
                .color(theme::INK),
            );
            return;
        }
        let columns = packet_list::ColumnWidths::with_display_id_offset(
            ui,
            self.session.packets.len(),
            self.remote_base_offset,
        );
        packet_list::headings(ui, &columns);
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut pending_action = None;
        let session_generation = self.session_generation;
        let selected = self.selected;
        let relations = self.current_relations(ui.ctx());
        let session = &self.session;
        let hydration = &self.remote_hydration;
        let arrow_pressed = !self.workspace_keyboard_blocked(ui.ctx())
            && ui.input(|input| {
                input.key_pressed(egui::Key::ArrowUp) || input.key_pressed(egui::Key::ArrowDown)
            });
        let row_summary_cache = &mut self.row_summary_cache;
        let jump_flash_target = &mut self.jump_flash_target;
        let scroll_salt = ("all-packet-rows", session_generation);
        let mut scroll = egui::ScrollArea::vertical()
            .id_salt(scroll_salt)
            .auto_shrink([false, false]);
        if let Some(ordinal) = self
            .pending_scroll_to_selected
            .take()
            .and_then(|id| arrival.ordinal_of(id))
        {
            let row_h = columns.row_height();
            let y = ordinal as f32 * row_h;
            let visible_h = ui.available_height().max(row_h);
            let id = ui.make_persistent_id(egui::Id::new(scroll_salt));
            let offset =
                egui::scroll_area::State::load(ui.ctx(), id).map_or(0.0, |state| state.offset.y);
            if y < offset || y + row_h > offset + visible_h {
                scroll = scroll.vertical_scroll_offset((y - (visible_h - row_h) * 0.35).max(0.0));
            }
        }
        let page_rows = (ui.available_height() / columns.row_height())
            .floor()
            .clamp(1.0, 200.0) as usize;
        ui.ctx().data_mut(|d| {
            d.insert_temp(
                egui::Id::new(("packet-list-page-rows", self.workspace_remote)),
                page_rows,
            );
        });
        scroll.show_rows(ui, columns.row_height(), arrival.len, |ui, rows| {
            for ordinal in rows {
                let index = arrival.frame_at(ordinal).expect("visible arrival row");
                let p = &session.packets[index];
                let clock = match session.try_packet_timestamp_ns(index) {
                    Ok(time) => capture_clock::format_local(time, 3, false),
                    Err(_) => Some("时间读取失败".into()),
                };
                let (source, destination) = session.packet_endpoints(index);
                let captured_len = session.captured_len(index);
                let entry = row_summary_cache.get_or_insert(session_generation, index, || {
                    let raw_owned = if matches!(p.protocol.as_str(), "TCP" | "UDP") {
                        session.raw(index).ok()
                    } else {
                        None
                    };
                    let linktype = session.packet_linktype(index);
                    compute_row_summary_entry(
                        &p.protocol,
                        &p.info,
                        hydration.captured_len_for_truncation(index, captured_len),
                        p.original_len,
                        linktype,
                        raw_owned.as_deref(),
                    )
                });
                let jump_flash = jump_flash_intensity(jump_flash_target, index, ui.ctx());
                let tag = entry.tag(&relations, index);
                let hint = packet_list::RowSummaryHint {
                    smart_tag: tag.as_deref(),
                    l7_badge: entry
                        .l7_badge
                        .map(|proto| (proto.label(), theme::l7_protocol_color(proto))),
                    severity: entry.severity,
                    jump_flash,
                };
                if let Some(action) = packet_list::row_with_cue(
                    ui,
                    p,
                    (&source, &destination),
                    index,
                    ordinal,
                    selected == Some(index),
                    protocol_color(&p.protocol),
                    clock.as_deref(),
                    captured_len,
                    &columns,
                    packet_list::RowVisualCue::default(),
                    hint,
                ) {
                    pending_action = Some((action, index, source, destination, p.protocol.clone()));
                }
                let row_id = ui.make_persistent_id(("packet", index));
                if ui.memory(|memory| memory.has_focus(row_id)) {
                    ui.memory_mut(|memory| {
                        if arrow_pressed {
                            // The workspace owns arrival-order selection.
                            memory.surrender_focus(row_id);
                        } else {
                            memory.set_focus_lock_filter(
                                row_id,
                                egui::EventFilter {
                                    vertical_arrows: true,
                                    ..Default::default()
                                },
                            );
                        }
                    });
                }
            }
        });
        drop(section_index);
        if let Some((action, index, source, destination, protocol)) = pending_action {
            self.handle_packet_row_action(
                ui.ctx(),
                action,
                index,
                &source,
                &destination,
                &protocol,
            );
        }
    }

    fn filtered_len(&self) -> usize {
        self.indexed_filter
            .as_ref()
            .map_or(self.filtered.len(), |filter| filter.count)
    }
    fn with_indexed_filter<R>(
        &self,
        filter: &IndexedFilter,
        consume: impl FnOnce(source::TrackRange<'_>) -> R,
    ) -> R {
        self.session
            .with_frame_range(&filter.query, filter.start, filter.end, |range| {
                if let Some(replay) = filter.replay {
                    consume(range.through(replay.playhead, replay.cursor))
                } else {
                    consume(range)
                }
            })
    }
    fn filtered_page(&self, start: usize, count: usize) -> Vec<usize> {
        if let Some(filter) = &self.indexed_filter {
            self.indexed_filter_page(filter, start, count)
        } else {
            self.filtered
                .iter()
                .skip(start)
                .take(count)
                .copied()
                .collect()
        }
    }

    fn indexed_filter_page(
        &self,
        filter: &IndexedFilter,
        start: usize,
        count: usize,
    ) -> Vec<usize> {
        let count = count.min(filter.count.saturating_sub(start));
        if count == 0 {
            return Vec::new();
        }
        self.with_indexed_filter(filter, |range| {
            // The query, bounds and replay cutoff are fixed. New arrivals can
            // still sort anywhere in the range, so exclude them by arrival ID.
            if range.count() == filter.count
                && filter.revision.is_prefix_of(self.session.data_revision())
            {
                range.page_ids(start, count).collect()
            } else {
                let ids = range.ids().filter(|&id| filter.revision.includes(id));
                let from_end = filter.count - start - count;
                if from_end < start {
                    let mut page: Vec<_> = ids.rev().skip(from_end).take(count).collect();
                    page.reverse();
                    page
                } else {
                    ids.skip(start).take(count).collect()
                }
            }
        })
    }

    fn packet_list_len(&self) -> usize {
        self.filtered_len()
    }

    fn displayed_packet_page(&self, start: usize, count: usize, newest_first: bool) -> Vec<usize> {
        self.displayed_packet_page_capped(start, count, newest_first, self.packet_list_len())
    }

    fn displayed_packet_page_capped(
        &self,
        start: usize,
        count: usize,
        newest_first: bool,
        total_cap: usize,
    ) -> Vec<usize> {
        let total = total_cap.min(self.packet_list_len());
        let end = start.saturating_add(count).min(total);
        if start >= end {
            return Vec::new();
        }
        let offset = if newest_first { total - end } else { start };
        let count = end - start;
        let mut ids = self.filtered_page(offset, count);
        if newest_first {
            ids.reverse();
        }
        ids
    }

    fn packet_list_ordinal(&self, id: usize) -> Option<usize> {
        let Some(filter) = self.indexed_filter.as_ref() else {
            return self.filtered.iter().position(|&row| row == id);
        };
        let time = self.session.packets.get(id)?.time;
        if !filter.revision.includes(id) {
            return None;
        }
        self.with_indexed_filter(filter, |range| {
            let ordinal = range.ordinal(time, id)?;
            Some(if range.count() == filter.count {
                ordinal
            } else {
                range
                    .page_ids(0, ordinal)
                    .filter(|&row| filter.revision.includes(row))
                    .count()
            })
        })
    }

    fn packet_list_contains(&self, id: usize) -> bool {
        self.filtered_contains(id)
    }

    fn indexed_filter_contains(&self, filter: &IndexedFilter, id: usize) -> bool {
        filter.revision.includes(id)
            && self.session.packets.get(id).is_some_and(|packet| {
                self.with_indexed_filter(filter, |range| range.contains(packet.time, id))
            })
    }

    fn filtered_contains(&self, index: usize) -> bool {
        if let Some(filter) = &self.indexed_filter {
            self.indexed_filter_contains(filter, index)
        } else {
            self.filtered.contains(&index)
        }
    }
    fn indexed_scope(&self) -> Option<PageScope> {
        match &self.track_scope {
            TrackScope::Overall => Some(PageScope::Overall),
            TrackScope::App(key) => Some(PageScope::Application(key.clone())),
            TrackScope::RecordedName(id, _) => Some(PageScope::Custom(*id)),
            TrackScope::Custom(id) => self
                .custom_track(*id)
                .filter(|track| track.visible)
                .map(CustomTrack::scope),
        }
    }

    fn custom_track(&self, id: u64) -> Option<&CustomTrack> {
        self.custom_tracks.iter().find(|track| track.id == id)
    }

    fn has_active_packet_filters(&self) -> bool {
        !self.packet_filters.is_empty()
            || !parse_quick_search_filter(&self.packet_quick_search).is_empty()
    }

    fn effective_packet_filters(&self) -> PacketFilterSet {
        let quick = parse_quick_search_filter(&self.packet_quick_search);
        if quick.is_empty() {
            self.packet_filters.clone()
        } else if self.packet_filters.is_empty() {
            quick
        } else {
            self.packet_filters.intersect(&quick)
        }
    }

    fn frame_query(&self, scope: PageScope) -> FrameQuery {
        FrameQuery {
            section: self.session.active_section,
            scope,
            protocol: ProtocolQuery::All,
            text: String::new(),
            filter: self.effective_packet_filters(),
        }
    }

    fn custom_track_preparing(&self) -> bool {
        if self.viewport_provider.as_ref().is_some_and(|p|p.is_local()) {
            return false;
        }
        matches!(self.track_scope, TrackScope::Custom(id) | TrackScope::RecordedName(id, _) if !self.session.custom_track_ready(id))
    }

    fn packet_query_pending(&self) -> bool {
        self.pending_frame_query.is_some() || self.custom_track_preparing()
    }

    fn apply_packet_filters(&mut self, filters: PacketFilterSet) {
        if self.packet_filters != filters {
            self.pending_pinned_filter = None;
            self.packet_filters = filters;
            self.live_list_motion.paged_preview = None;
            self.rebuild_filter();
        }
    }

    fn cancel_pending_frame_query(&mut self) {
        self.pending_frame_query = None;
        self.session.cancel_frame_query();
    }

    fn defer_frame_query(&mut self, query: &FrameQuery, start: f64, end: f64) -> bool {
        self.session.cancel_frame_query_except(Some(query));
        if self.session.should_prepare_frame_query(query, start, end) {
            if self.pending_frame_query.as_ref() != Some(query) {
                self.pending_frame_query = Some(query.clone());
            }
            self.filtered.clear();
            true
        } else {
            // Stop scheduling work while the current range can be answered
            // inline. The session retains a compatible partial scan.
            self.pending_frame_query = None;
            false
        }
    }

    fn advance_custom_tracks(&mut self, ctx: &egui::Context) {
        if self.custom_tracks.iter().any(|track| track.visible)
            || matches!(self.track_scope, TrackScope::RecordedName(_, _))
            || self.custom_track_preparing()
        {
            // Keep the lane indexes moving during navigation on a smaller
            // budget. Packet-list preparation can wait for the gesture to end.
            let budget_ms = if self.timeline_navigation_busy(ctx) {
                1
            } else {
                4
            };
            let deadline = Instant::now() + std::time::Duration::from_millis(budget_ms);
            if !self.session.prepare_custom_tracks(deadline) {
                request_paced_repaint(ctx, 16);
            }
        }
    }

    fn advance_frame_query(&mut self) {
        let deadline = Instant::now() + std::time::Duration::from_millis(4);
        if !self.custom_track_preparing() && Instant::now() < deadline {
            if let Some(query) = self.pending_frame_query.as_ref() {
                if self.session.prepare_frame_query(query, deadline) {
                    self.pending_frame_query = None;
                    self.packet_list_request = None;
                    self.rebuild_filter();
                }
            }
        }
    }

    fn rebuild_filter(&mut self) {
        if self.custom_track_preparing() {
            self.packet_list_total = 0;
            let query = self.indexed_scope().map(|scope| self.frame_query(scope));
            self.session.cancel_frame_query_except(query.as_ref());
            self.pending_frame_query = None;
            self.packet_list_request = None;
            self.indexed_filter = None;
            self.filtered.clear();
            return;
        }
        let Some(scope) = self.indexed_scope() else {
            self.packet_list_total = 0;
            self.packet_list_request = None;
            self.indexed_filter = None;
            self.cancel_pending_frame_query();
            self.filtered.clear();
            return;
        };
        let selection = self.selection.is_some();
        let live_full_history = self.is_actively_streaming()
            && self.follow_live
            && !selection
            && !self.replay_active;
        let (start, end) = if live_full_history {
            let support = self.timeline_support_start();
            let max_t = self.session.duration().max(self.view.1);
            (support, (max_t + 1e-9).max(max_t.next_up()))
        } else {
            self.workbench_time_range()
        };
        let request = PacketListRequest {
            query: self.frame_query(scope),
            range: (start, end),
            selection,
            revision: self.session.data_revision(),
            replay: self.replay_active.then_some(IndexedReplay {
                playhead: self.playhead,
                cursor: self.replay_cursor,
            }),
        };
        if self.packet_list_request.as_ref() == Some(&request) {
            return;
        }
        if self.packet_list_request.as_ref().is_some_and(|previous| {
            previous.query != request.query
                || previous.selection != request.selection
                || previous.replay != request.replay
                || !previous.revision.is_prefix_of(request.revision)
        }) {
            self.live_list_motion.resume_live_following();
        }
        self.indexed_filter = None;
        if !self.defer_frame_query(&request.query, start, end) {
            let (count, rows) =
                self.session
                    .with_frame_range(&request.query, start, end, |range| {
                        let range = if let Some(replay) = request.replay {
                            range.through(replay.playhead, replay.cursor)
                        } else {
                            range
                        };
                        let count = range.count();
                        let rows = if count > INLINE_PACKET_LIST_ROWS {
                            None
                        } else {
                            Some(range.ids().collect())
                        };
                        (count, rows)
                    });
            if let Some(rows) = rows {
                self.filtered = rows;
            } else {
                self.filtered.clear();
                self.indexed_filter = Some(IndexedFilter {
                    query: request.query.clone(),
                    start,
                    end,
                    count,
                    revision: request.revision,
                    replay: request.replay,
                });
            }
        }
        self.packet_list_total = if request.query.filter.is_empty() {
            self.filtered_len()
        } else {
            let query = FrameQuery {
                filter: PacketFilterSet::default(),
                ..request.query.clone()
            };
            self.session
                .with_frame_range(&query, start, end, |range| match request.replay {
                    Some(replay) => range.through(replay.playhead, replay.cursor).count(),
                    None => range.count(),
                })
        };
        self.packet_list_request = Some(request);
        self.last_live_filter_refresh = Instant::now();
    }

    fn set_scope(&mut self, scope: TrackScope) {
        let transfer = matches!((&scope, &self.pending_pinned_filter),
            (TrackScope::Custom(id), Some((pinned, filters))) if id == pinned && *filters == self.effective_packet_filters());
        if transfer {
            self.packet_filters = PacketFilterSet::default();
            self.packet_quick_search.clear();
            self.pending_pinned_filter = None;
        }
        if self.track_scope != scope {
            self.track_scope = scope;
            self.selection = None;
            self.track_drag_start = None;
            self.track_drag_projection = None;
            self.live_list_motion.paged_preview = None;
            self.rebuild_filter();
            if !self.packet_query_pending()
                && self
                    .selected
                    .is_some_and(|selected| !self.filtered_contains(selected))
            {
                self.drawer_open = false;
            }
        } else if transfer {
            self.live_list_motion.paged_preview = None;
            self.rebuild_filter();
        }
    }
    fn activate_frame(&mut self, index: usize) {
        if self.replay_active {
            self.playback_list_follow = false;
        }
        self.open_inspector_frame(index, false);
    }

    fn open_inspector_frame(&mut self, index: usize, from_analysis: bool) {
        self.selected = Some(index);
        self.packet_from_analysis = from_analysis;
        self.selected_field = None;
        self.inspector_tab = InspectorTab::Packet;
        self.drawer_open = true;
        self.drawer_dismissal = DrawerDismissal {
            frame_activated: true,
            ..Default::default()
        };
        if let Some(provider) = self
            .viewport_provider
            .as_mut()
            .filter(|provider| provider.is_local())
        {
            let packet_id = index as u64 + 1;
            if !provider.is_packet_selected(packet_id) {
                self.detail_snapshot = None;
                let _ = provider.select_local_packet_id(packet_id);
            }
        }
    }

    fn use_embedded_inspector(&self) -> bool {
        self.inspector_embedded || self.inspector_auto_embedded
    }

    fn toggle_inspector_embedded(&mut self, ctx: &egui::Context) {
        if self.use_embedded_inspector() {
            if self.viewport_embedded_unsupported {
                return;
            }
            self.inspector_embedded = false;
            self.inspector_auto_embedded = false;
            self.inspector_prefer_independent = true;
        } else {
            self.drawer_presenter.shutdown();
            self.drawer_alive = false;
            self.drawer_ready = false;
            self.drawer_fallback = false;
            self.inspector_embedded = true;
            self.inspector_auto_embedded = false;
            self.inspector_prefer_independent = false;
        }
        ctx.request_repaint();
    }

    fn enter_embedded_inspector_fallback(&mut self, ctx: &egui::Context, status: String) {
        self.drawer_presenter.shutdown();
        self.drawer_alive = false;
        self.drawer_ready = false;
        self.drawer_fallback = false;
        self.inspector_auto_embedded = true;
        self.status = status;
        ctx.request_repaint();
    }

    pub(super) fn resolved_paged_cache_root(&self) -> Option<PathBuf> {
        #[cfg(test)]
        if let Some(override_root) = &self.local_cache_root_override {
            return override_root.clone();
        }
        crate::local_viewport::default_cache_root()
    }

    fn show_embedded_inspector(&mut self, ctx: &egui::Context) -> Option<Rect> {
        let embedded = self.use_embedded_inspector();
        let surface_id = egui::Id::new((
            "embedded-inspector",
            matches!(self.viewed_source, ViewedSource::Remote(_)),
        ));
        let progress = theme::animate_presence(
            ctx,
            surface_id.with("presence"),
            embedded && self.drawer_open,
            theme::MOTION_PANEL_SECS,
            !embedded || reduce_workbench_motion(ctx),
        );
        if !embedded || (!self.drawer_open && progress <= 0.01) {
            if let Some(ui_id) = ctx.data_mut(|data| {
                data.remove_temp::<Option<egui::Id>>(surface_id.with("content"))
                    .flatten()
            }) {
                inspector_ui::release_cache(ctx, ui_id);
            }
            if embedded {
                self.detail_snapshot = None;
            }
            return None;
        }
        if progress == 0.0 {
            return None;
        }

        let available = ctx.available_rect();
        let right = ctx.screen_rect().width() >= 960.0;
        let panel_id = egui::Id::new(if right {
            "embedded-packet-details-side"
        } else {
            "embedded-packet-details"
        });
        let settled = egui::panel::PanelState::load(ctx, panel_id);
        let viewport_width = available.width();
        let viewport_height = available.height();
        let (min, max, default) = if right {
            let min = 340.0_f32.min(viewport_width);
            let max = (viewport_width * 0.48).max(380.0).min(viewport_width);
            (min, max, 420.0_f32.clamp(min, max))
        } else {
            let max = (viewport_height - 180.0).max(72.0);
            let min = 160.0_f32.min(max);
            let default = (viewport_height * 0.46).clamp(240.0_f32.min(max), max.min(420.0));
            (min, max, default)
        };
        let extent_of = |rect: Rect| if right { rect.width() } else { rect.height() };
        let animating = progress < 1.0;
        let splitter_id = panel_id.with("splitter");
        let mut target = settled.map_or(default, |state| extent_of(state.rect));
        if self.drawer_open && !animating {
            let response = ctx.read_response(splitter_id);
            let focused = ctx.memory(|m| m.has_focus(splitter_id));
            let (reset, delta) = ctx.input_mut(|input| {
                let modifiers = input.modifiers;
                if !focused
                    || (modifiers != egui::Modifiers::NONE && modifiers != egui::Modifiers::SHIFT)
                {
                    return (false, 0.0);
                }
                let (grow, shrink) = if right {
                    (egui::Key::ArrowLeft, egui::Key::ArrowRight)
                } else {
                    (egui::Key::ArrowUp, egui::Key::ArrowDown)
                };
                let step = if modifiers.shift { 24.0 } else { 8.0 };
                let reset = input.consume_key(modifiers, egui::Key::Home);
                let steps = input.count_and_consume_key(modifiers, grow) as f32
                    - input.count_and_consume_key(modifiers, shrink) as f32;
                (reset, steps * step)
            });
            if reset
                || response
                    .as_ref()
                    .is_some_and(egui::Response::double_clicked)
            {
                target = default;
            } else if let Some(pointer) = response
                .filter(egui::Response::dragged)
                .and_then(|response| response.interact_pointer_pos())
            {
                target = if right {
                    available.right() - pointer.x
                } else {
                    available.bottom() - pointer.y
                };
            } else {
                target += delta;
            }
        }
        let target = target.clamp(min, max).min(extent_of(available));
        let extent = (target * progress).round();
        if animating && extent < 1.0 {
            return None;
        }
        let mut frame = theme::surfaces::canvas_panel_frame(0, 6);
        if right {
            frame.inner_margin.left = 0;
        }
        let render = |ui: &mut egui::Ui| {
            ui.set_min_size(ui.available_size_before_wrap());
            let mut body_rect = ui.max_rect();
            // Lay out at the final size throughout the slide. Only the
            // visible strip is reserved in the workspace.
            if animating {
                if right {
                    body_rect.max.x = body_rect.min.x + target.round();
                } else {
                    body_rect.max.y = body_rect.min.y + target.round();
                }
            }
            let mut builder = egui::UiBuilder::new()
                .id_salt("inspector-content")
                .max_rect(body_rect);
            if !self.drawer_open {
                builder = builder.disabled();
            }
            let mut body = ui.new_child(builder);
            body.set_clip_rect(ui.clip_rect().intersect(body_rect));
            body.multiply_opacity(progress);
            theme::surfaces::card_frame()
                .inner_margin(egui::Margin::symmetric(4, 4))
                .show(&mut body, |card| {
                    card.set_min_size(card.available_size());
                    let prior = ctx.data(|data| {
                        data.get_temp::<Option<egui::Id>>(surface_id.with("content"))
                            .flatten()
                    });
                    if prior != Some(card.id()) {
                        if let Some(prior) = prior {
                            inspector_ui::release_cache(ctx, prior);
                        }
                        ctx.data_mut(|data| {
                            data.insert_temp(surface_id.with("content"), Some(card.id()))
                        });
                    }
                    self.inspector_contents(card);
                });
            if !animating && self.drawer_open {
                let area = ui.max_rect();
                let mut grab = area;
                if right {
                    grab.max.x = grab.min.x + 9.0;
                } else {
                    grab.max.y = grab.min.y + 9.0;
                }
                let response = ui.interact(grab, splitter_id, Sense::click_and_drag());
                if response.clicked() {
                    response.request_focus();
                }
                if response.has_focus() {
                    ui.memory_mut(|memory| {
                        memory.set_focus_lock_filter(
                            splitter_id,
                            egui::EventFilter {
                                horizontal_arrows: right,
                                vertical_arrows: !right,
                                ..Default::default()
                            },
                        )
                    });
                }
                if response.has_focus() || response.hovered() || response.dragged() {
                    let indicator = if right {
                        let pad = (grab.height() * 0.15).min(16.0);
                        Rect::from_center_size(
                            grab.center(),
                            Vec2::new(3.0, (grab.height() - pad * 2.0).max(24.0)),
                        )
                    } else {
                        let pad = (grab.width() * 0.15).min(16.0);
                        Rect::from_center_size(
                            grab.center(),
                            Vec2::new((grab.width() - pad * 2.0).max(24.0), 3.0),
                        )
                    };
                    ui.painter().rect_filled(indicator, 1.5, theme::ACCENT);
                }
                response
                    .on_hover_and_drag_cursor(if right {
                        egui::CursorIcon::ResizeHorizontal
                    } else {
                        egui::CursorIcon::ResizeVertical
                    })
                    .on_hover_text(crate::i18n::tr(
                        ui.ctx(),
                        "Drag or use arrow keys to resize; double-click or press Home to reset",
                        "拖动或用方向键调整，双击或 Home 恢复默认大小",
                    ));
            }
        };
        let rect = if right {
            egui::SidePanel::right(panel_id)
                .show_separator_line(false)
                .resizable(false)
                .exact_width(extent)
                .frame(frame)
                .show(ctx, render)
                .response
                .rect
        } else {
            egui::TopBottomPanel::bottom(panel_id)
                .show_separator_line(false)
                .resizable(false)
                .exact_height(extent)
                .frame(frame)
                .show(ctx, render)
                .response
                .rect
        };
        if animating {
            // egui saves the panel size it just laid out. Retain the user's
            // settled size across every transitional frame.
            ctx.data_mut(|data| {
                if let Some(settled) = settled {
                    data.insert_persisted(panel_id, settled);
                } else {
                    data.remove::<egui::panel::PanelState>(panel_id);
                }
            });
        }
        Some(rect)
    }

    fn endpoint_filter_conditions(
        endpoint: &str,
        direction: source::AddressDirection,
    ) -> Vec<FilterCondition> {
        let trimmed = endpoint.trim();
        if trimmed.is_empty() || trimmed == "—" || trimmed == "未知" {
            return Vec::new();
        }
        if let Ok(socket) = trimmed.parse::<std::net::SocketAddr>() {
            return vec![
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Address {
                        direction,
                        matcher: source::AddressMatcher::Exact(source::Address::Ip(socket.ip())),
                    },
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Port {
                        direction,
                        range: socket.port()..=socket.port(),
                    },
                },
            ];
        }
        if let Ok(matcher) = trimmed.parse::<source::AddressMatcher>() {
            return vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Address { direction, matcher },
            }];
        }
        vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::TextContains(trimmed.to_owned()),
        }]
    }

    fn packet_transport_flow_key(
        &self,
        index: usize,
    ) -> Option<protocol_analyzer_core::TransportFlowKey> {
        if let Some(packet) = self.session.packets.get(index) {
            let linktype = self.session.packet_linktype(index)?;
            let interface = self.session.packet_interface(index)?;
            let raw = self.session.raw(index).ok()?;
            let fields = self.session.fields(index).ok()?;
            let layers = protocol_analyzer_core::inspect_frame_layers(linktype, &raw, &fields);
            let transport = protocol_analyzer_core::inspect_transport_layers(&raw, &layers)?;
            return Some(transport.flow_key(packet.section, interface));
        }
        let packet_id = u64::try_from(index).ok()?.checked_add(1)?;
        let interface = self
            .viewport_provider
            .as_ref()
            .and_then(|provider| provider.detail.as_ref())
            .filter(|d| d.row.packet_id == packet_id)
            .and_then(|d| d.local_clock.map(|c| c.interface))
            .unwrap_or(0);
        if let Some(detail) = self
            .detail_snapshot
            .as_ref()
            .filter(|d| d.index == index && d.generation == self.session_generation)
        {
            if let Ok(raw) = &detail.raw {
                let computed_layers;
                let layers: &[protocol_analyzer_core::ProtocolLayer] = if !detail.layers.is_empty()
                {
                    &detail.layers
                } else if let Some(linktype) = detail.linktype {
                    computed_layers = protocol_analyzer_core::inspect_frame_layers(
                        linktype,
                        raw,
                        detail.fields.as_deref().unwrap_or(&[]),
                    );
                    &computed_layers
                } else {
                    &[]
                };
                if !layers.is_empty() {
                    if let Some(transport) =
                        protocol_analyzer_core::inspect_transport_layers(raw, layers)
                    {
                        return Some(transport.flow_key(detail.section, interface));
                    }
                }
            }
        }
        if let Some(provider) = self.viewport_provider.as_ref() {
            if let Some(detail) = provider
                .detail
                .as_ref()
                .filter(|d| d.row.packet_id == packet_id)
            {
                let layers = protocol_analyzer_core::inspect_frame_layers(
                    detail.row.linktype,
                    &detail.raw,
                    &[],
                );
                let transport =
                    protocol_analyzer_core::inspect_transport_layers(&detail.raw, &layers)?;
                let section = detail
                    .local_clock
                    .map(|c| c.section)
                    .or(detail.row.local_section)
                    .unwrap_or(0);
                return Some(transport.flow_key(section, interface));
            }
        }
        None
    }

    fn selected_packet_endpoints(&self, index: usize) -> Option<(String, String, String)> {
        if let Some(packet) = self.session.packets.get(index) {
            let (source, destination) = self.session.packet_endpoints(index);
            return Some((packet.protocol.clone(), source, destination));
        }
        if let Some(detail) = self
            .detail_snapshot
            .as_ref()
            .filter(|d| d.index == index && d.generation == self.session_generation)
        {
            return Some((
                detail.protocol.clone(),
                detail.source.clone(),
                detail.destination.clone(),
            ));
        }
        let provider = self.viewport_provider.as_ref()?;
        let packet_id = u64::try_from(index).ok()?.checked_add(1)?;
        if let Some(detail) = provider
            .detail
            .as_ref()
            .filter(|d| d.row.packet_id == packet_id)
        {
            if let Ok(packet) = provider.bounds.packet_row(&detail.row) {
                return Some((packet.protocol, packet.source, packet.destination));
            }
        }
        if let Some(row) = self
            .live_list_motion
            .paged_rows(provider)
            .iter()
            .find(|r| r.packet_id == packet_id)
        {
            if let Ok(packet) = provider.bounds.packet_row(row) {
                return Some((packet.protocol, packet.source, packet.destination));
            }
        }
        if let Some(tail) = provider.live_tail_row(packet_id) {
            let row = PagedRow::from(tail);
            if let Ok(packet) = provider.bounds.packet_row(&row) {
                return Some((packet.protocol, packet.source, packet.destination));
            }
        }
        None
    }

    fn can_follow_stream(&self) -> bool {
        let Some(idx) = self.selected else {
            return false;
        };
        if let Some(packet) = self.session.packets.get(idx) {
            return packet_list::is_stream_protocol(&packet.protocol);
        }
        if let Some(detail) = self
            .detail_snapshot
            .as_ref()
            .filter(|d| d.index == idx && d.generation == self.session_generation)
        {
            if packet_list::is_stream_protocol(&detail.protocol) {
                return true;
            }
            if let Ok(raw) = &detail.raw {
                let computed_layers;
                let layers: &[protocol_analyzer_core::ProtocolLayer] = if !detail.layers.is_empty()
                {
                    &detail.layers
                } else if let Some(linktype) = detail.linktype {
                    computed_layers = protocol_analyzer_core::inspect_frame_layers(
                        linktype,
                        raw,
                        detail.fields.as_deref().unwrap_or(&[]),
                    );
                    &computed_layers
                } else {
                    &[]
                };
                if !layers.is_empty()
                    && protocol_analyzer_core::inspect_transport_layers(raw, layers).is_some()
                {
                    return true;
                }
            }
        }
        if let Some(provider) = self.viewport_provider.as_ref() {
            let Some(packet_id) = u64::try_from(idx).ok().and_then(|n| n.checked_add(1)) else {
                return false;
            };
            if let Some(detail) = provider
                .detail
                .as_ref()
                .filter(|d| d.row.packet_id == packet_id)
            {
                return packet_list::is_stream_protocol(&detail.row.protocol);
            }
            if let Some(row) = self
                .live_list_motion
                .paged_rows(provider)
                .iter()
                .find(|r| r.packet_id == packet_id)
            {
                return packet_list::is_stream_protocol(&row.protocol);
            }
            if let Some(tail) = provider.live_tail_row(packet_id) {
                return packet_list::is_stream_protocol(&tail.protocol);
            }
        }
        false
    }

    fn bidirectional_endpoints_filter(protocol: &str, a: &str, b: &str) -> Option<PacketFilterSet> {
        let proto_cond = {
            let trimmed = protocol.trim();
            (!trimmed.is_empty() && trimmed != "—").then(|| FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol(trimmed.to_owned()),
            })
        };
        let a_src = Self::endpoint_filter_conditions(a, source::AddressDirection::Source);
        let b_dst = Self::endpoint_filter_conditions(b, source::AddressDirection::Destination);
        let b_src = Self::endpoint_filter_conditions(b, source::AddressDirection::Source);
        let a_dst = Self::endpoint_filter_conditions(a, source::AddressDirection::Destination);
        if a_src.is_empty() || b_dst.is_empty() {
            return None;
        }
        let mut forward = Vec::with_capacity(a_src.len() + b_dst.len() + 1);
        if let Some(p) = proto_cond.clone() {
            forward.push(p);
        }
        forward.extend(a_src);
        forward.extend(b_dst);

        let mut reverse = Vec::with_capacity(b_src.len() + a_dst.len() + 1);
        if let Some(p) = proto_cond {
            reverse.push(p);
        }
        reverse.extend(b_src);
        reverse.extend(a_dst);

        PacketFilterSet::from_rows(vec![forward, reverse])
            .ok()
            .filter(|set| !set.is_empty())
    }

    fn exit_all_packets_mode(&self, ctx: &egui::Context) {
        ctx.data_mut(|data| {
            data.remove_temp::<bool>(egui::Id::new(("show-all-packets", self.session_generation)));
        });
    }

    fn switch_main_view(&mut self, ctx: &egui::Context, view: MainView) {
        self.main_view = view;
        if view != MainView::Packets {
            if let Some(provider) = self.viewport_provider.as_mut() {
                provider.packet_area = None;
            }
        }
        self.exit_all_packets_mode(ctx);
        self.sync_packets_view(ctx);
        ctx.request_repaint();
    }

    fn sync_packets_view(&self, ctx: &egui::Context) {
        let generation = self.session_generation;
        let packets = self.main_view == MainView::Packets;
        if workbench_integration::packets(ctx, generation) != packets {
            workbench_integration::set_packets(ctx, generation, packets);
        }
    }

    fn switch_to_packets(&mut self, ctx: &egui::Context) {
        self.switch_main_view(ctx, MainView::Packets);
    }

    fn switch_analysis(&mut self, ctx: &egui::Context, mode: inspector_ui::AnalysisMode) {
        use inspector_ui::AnalysisMode::*;
        self.clear_analysis_origin(ctx);
        let view = match mode {
            Topology => MainView::Topology,
            Packets => MainView::Packets,
            Connections | Transactions | Diagnostics => {
                self.diagnostics_mode = mode;
                MainView::Diagnostics
            }
            Processes => MainView::Topology,
        };
        self.switch_main_view(ctx, view);
    }

    fn drain_inspector_actions(&mut self, ctx: &egui::Context) {
        for action in inspector_ui::take_inspector_actions(ctx) {
            match action {
                inspector_ui::InspectorUiAction::FilterCondition(cond) => {
                    if let Ok(added) = PacketFilterSet::new(FilterMode::All, vec![cond]) {
                        if !added.is_empty() {
                            let merged = self.packet_filters.intersect(&added);
                            self.apply_packet_filters(merged);
                            self.exit_all_packets_mode(ctx);
                            workbench_integration::invalidate(ctx, self.session_generation);
                            ctx.request_repaint();
                        }
                    }
                }
                inspector_ui::InspectorUiAction::FilterFlow(key) => {
                    self.apply_packet_filters(PacketFilterSet::for_transport_flow(key));
                    self.switch_to_packets(ctx);
                }
                inspector_ui::InspectorUiAction::FilterEndpoints { protocol, a, b } => {
                    if let Some(filter) = Self::bidirectional_endpoints_filter(&protocol, &a, &b) {
                        self.apply_packet_filters(filter);
                        self.switch_to_packets(ctx);
                    }
                }
                inspector_ui::InspectorUiAction::SwitchToPackets => {
                    self.switch_to_packets(ctx);
                }
            }
        }
    }

    fn handle_packet_row_action(
        &mut self,
        ctx: &egui::Context,
        action: packet_list::RowAction,
        index: usize,
        source_endpoint: &str,
        destination_endpoint: &str,
        protocol: &str,
    ) {
        match action {
            packet_list::RowAction::Inspect | packet_list::RowAction::InspectFocus => {
                self.activate_frame(index);
                if action == packet_list::RowAction::InspectFocus && !self.use_embedded_inspector()
                {
                    ctx.send_viewport_cmd_to(
                        egui::ViewportId::from_hash_of("packet-details"),
                        egui::ViewportCommand::Focus,
                    );
                }
                ctx.request_repaint();
            }
            packet_list::RowAction::FollowStream => {
                self.activate_frame(index);
                self.pending_open_stream_disclosure = true;
                ctx.request_repaint();
            }
            packet_list::RowAction::FilterFlow => {
                let flow_filter = self
                    .packet_transport_flow_key(index)
                    .map(PacketFilterSet::for_transport_flow)
                    .or_else(|| {
                        Self::bidirectional_endpoints_filter(
                            protocol,
                            source_endpoint,
                            destination_endpoint,
                        )
                    });
                if let Some(filter) = flow_filter {
                    self.apply_packet_filters(filter);
                    self.switch_to_packets(ctx);
                }
            }
            packet_list::RowAction::FilterSource
            | packet_list::RowAction::FilterDestination
            | packet_list::RowAction::FilterProtocol => {
                let conditions = match action {
                    packet_list::RowAction::FilterSource => Self::endpoint_filter_conditions(
                        source_endpoint,
                        source::AddressDirection::Source,
                    ),
                    packet_list::RowAction::FilterDestination => Self::endpoint_filter_conditions(
                        destination_endpoint,
                        source::AddressDirection::Destination,
                    ),
                    packet_list::RowAction::FilterProtocol => {
                        let proto = protocol.trim();
                        if proto.is_empty() || proto == "—" {
                            Vec::new()
                        } else {
                            vec![FilterCondition {
                                relation: FilterRelation::Is,
                                predicate: FilterPredicate::Protocol(proto.to_owned()),
                            }]
                        }
                    }
                    packet_list::RowAction::Inspect
                    | packet_list::RowAction::InspectFocus
                    | packet_list::RowAction::FollowStream
                    | packet_list::RowAction::FilterFlow => {
                        unreachable!()
                    }
                };
                if let Ok(added) = PacketFilterSet::new(FilterMode::All, conditions) {
                    if !added.is_empty() {
                        let merged = self.packet_filters.intersect(&added);
                        self.apply_packet_filters(merged);
                        self.switch_to_packets(ctx);
                    }
                }
            }
        }
    }

    fn allow_topology_escape(&self, ctx: &egui::Context) -> bool {
        !self.command_palette.open
            && !self.show_settings
            && !self.show_custom_tracks
            && self.open_rx.is_none()
            && !workspace_text_had_focus(ctx)
            && !self.workspace_transient_open(ctx)
            && !topology_ui::popup_was_open_before_panel(ctx)
            && !self.filter_panel_open
            && !self.drawer_open
            && !self.replay_active
            && self.selection.is_none()
    }

    fn workspace_modal_or_popup_open(&self, ctx: &egui::Context) -> bool {
        self.command_palette.open
            || self.show_settings
            || self.show_custom_tracks
            || self.workspace_transient_open(ctx)
    }

    fn workspace_transient_open(&self, ctx: &egui::Context) -> bool {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let storage_confirm_open = self.show_settings
            && (self.storage_reviewed_release.is_some()
                || self.storage_draft.automatic_confirmation_pending);
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let storage_confirm_open = false;
        self.pending.is_some()
            || self.pending_selection_export.is_some()
            || storage_confirm_open
            || ctx.data(|d| {
                d.get_temp::<bool>(egui::Id::new("structured-filter-popup-open"))
                    .unwrap_or(false)
            })
            || workspace_popup_open(ctx)
    }

    fn clear_pending_storage_confirmations(&mut self) {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.storage_reviewed_release = None;
            if self.storage_draft.automatic_confirmation_pending {
                self.storage_auto_pending_config = None;
                self.storage_draft.automatic_confirmation_pending = false;
                self.storage_draft.automatic_retention = self
                    .managed_config
                    .as_ref()
                    .is_some_and(|config| config.automatic_retention);
            }
        }
    }

    fn workspace_keyboard_blocked(&self, ctx: &egui::Context) -> bool {
        self.workspace_modal_or_popup_open(ctx)
            || workspace_text_focus(ctx).is_some()
            || ctx.input(|input| {
                input.events.iter().any(|event| {
                    let egui::Event::Key {
                        key,
                        pressed,
                        modifiers,
                        ..
                    } = event
                    else {
                        return false;
                    };
                    *pressed
                        && modifiers.alt
                        && matches!(key, egui::Key::Num1 | egui::Key::Num2 | egui::Key::Num3)
                })
            })
    }

    fn handle_stream_find_escape(ctx: &egui::Context) -> bool {
        let viewport = ctx.viewport_id();
        if !Self::stream_find_is_open(ctx, viewport) {
            return false;
        }
        // A preedit can span passes. Escape belongs to the IME through its final event.
        let find_id = egui::Id::new(("stream-view-state", viewport)).with("find-input");
        let ime_active = crate::theme::ime_composition_active(ctx, find_id);
        let escape =
            ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        if escape && !ime_active {
            Self::close_stream_find(ctx, viewport);
        }
        escape
    }

    fn handle_workspace_escape(&mut self, ctx: &egui::Context) {
        let escape =
            |i: &mut egui::InputState| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape);
        if ctx.viewport_id() != egui::ViewportId::ROOT
            || self.command_palette.open
            || !ctx.input(|i| {
                i.key_pressed(egui::Key::Escape)
                    || i.events
                        .iter()
                        .any(|event| matches!(event, egui::Event::Ime(_)))
            })
            || self.workspace_transient_open(ctx)
            || (!self.show_settings
                && !self.show_custom_tracks
                && Self::handle_stream_find_escape(ctx))
        {
            return;
        }
        if workspace_text_had_focus(ctx) {
            if self.show_settings {
                // Egui has already released the text focus for this key event.
                ctx.input_mut(escape);
            }
            return;
        }
        if ctx.wants_keyboard_input() || !ctx.input_mut(escape) {
            return;
        }
        if self.show_settings {
            self.show_settings = false;
            self.clear_pending_storage_confirmations();
        } else if self.show_custom_tracks {
            self.show_custom_tracks = false;
            self.renaming_custom_track = None;
        } else if self.open_rx.is_some() {
            self.opening.progress.cancel();
        } else if self.filter_panel_open {
            self.filter_panel_open = false;
        } else if self.drawer_open {
            self.drawer_open = false;
        } else if self.replay_active {
            self.dismiss_timeline_replay();
        } else if self.selection.take().is_some() {
            self.focused_selection = None;
            self.rebuild_filter();
        } else if !self.packet_filters.is_empty() || !self.packet_quick_search.is_empty() {
            self.clear_packet_filters(ctx);
        } else if self.track_scope != TrackScope::Overall {
            self.set_scope(TrackScope::Overall);
            self.rebuild_filter();
            workbench_integration::invalidate(ctx, self.session_generation);
        } else {
            return;
        }
        ctx.request_repaint();
    }

    fn focus_packet_search(&mut self, ctx: &egui::Context) {
        if self
            .viewport_provider
            .as_ref()
            .is_none_or(|provider| provider.is_local())
        {
            self.switch_to_packets(ctx);
            self.packet_quick_search_focus = true;
        } else if self.show_all_packets(ctx) {
            self.exit_all_packets_mode(ctx);
            self.filter_panel_open = true;
        } else {
            self.filter_panel_open = !self.filter_panel_open;
        }
        ctx.request_repaint();
    }

    fn handle_global_shortcuts(&mut self, ctx: &egui::Context) {
        if self.command_palette.open
            || self.show_settings
            || self.show_custom_tracks
            || self.workspace_transient_open(ctx)
        {
            return;
        }
        let consume = |key| ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, key));
        if consume(egui::Key::K) {
            self.command_palette.open_fresh();
            ctx.request_repaint();
        } else if !self.awaiting_input() && consume(egui::Key::F) {
            self.focus_packet_search(ctx);
        }
    }

    fn first_visible_frame_index(&self) -> Option<usize> {
        if let Some(provider) = self.viewport_provider.as_ref() {
            provider
                .rows
                .first()
                .and_then(|r| usize::try_from(r.packet_id.saturating_sub(1)).ok())
        } else {
            self.displayed_packet_page(0, 1, !self.replay_active)
                .into_iter()
                .next()
        }
    }

    fn jump_to_frame(&mut self, ctx: &egui::Context, index: usize, center_timeline: bool) {
        let local_paged = self
            .viewport_provider
            .as_ref()
            .is_some_and(viewport_provider::ViewportProvider::is_local);
        if !local_paged && index >= self.session.packets.len() {
            return;
        }
        self.switch_to_packets(ctx);
        self.pending_scroll_to_selected = Some(index);
        self.jump_flash_target = Some((index, Instant::now()));
        if center_timeline {
            if let Some(packet) = self.session.packets.get(index) {
                if packet.time.is_finite()
                    && (packet.time < self.view.0 || packet.time > self.view.1)
                {
                    let span = (self.view.1 - self.view.0).max(navigation::MIN_SPAN);
                    let min_bound = self.timeline_support_start();
                    let max_bound = self.timeline_duration().max(min_bound + span);
                    let mut start = packet.time - span * 0.5;
                    let mut end = start + span;
                    if start < min_bound {
                        start = min_bound;
                        end = (start + span).min(max_bound);
                    } else if end > max_bound {
                        end = max_bound;
                        start = (end - span).max(min_bound);
                    }
                    self.view = (start, end);
                    self.follow_live = false;
                    self.live_frame = None;
                    self.magnetic_live_ready = false;
                    self.magnetic_pan_overscroll = 0.0;
                }
            }
        }
        self.activate_frame(index);
        if let Some(provider)=self.viewport_provider.as_mut() {
            provider.reveal_selected_on_ready(index as u64+1);
        }
        ctx.request_repaint();
    }

    fn reset_timeline_zoom(&mut self) {
        if self.follow_live && self.session.format() == "live" && self.view_is_appending() {
            let detail_span = self.live_window_seconds.max(navigation::LIVE_MIN_SPAN);
            let overview = self.overview_range();
            let overview_span = (overview.1 - overview.0).max(detail_span);
            let anchor = self
                .live_horizon_endpoint()
                .or_else(|| self.captured_latest_endpoint())
                .unwrap_or(0.0);
            self.view = navigation::latest(anchor, detail_span, LIVE_TAIL_FRACTION);
            if let Some(frame) = self.live_frame.as_mut() {
                frame.detail_span = detail_span;
                frame.overview_span = overview_span;
                frame.overview = (0.0, anchor.max(frame.overview_span));
            }
            return;
        }
        let start = self.timeline_support_start();
        let end = self.timeline_duration().max(start + navigation::MIN_SPAN);
        self.view = (start, end);
        self.previous_view = None;
        self.focused_selection = None;
        self.magnetic_live_ready = false;
        self.magnetic_pan_overscroll = 0.0;
    }

    fn toggle_follow_live(&mut self) {
        if self.follow_live && self.overview_context.is_none() {
            self.follow_live = false;
            self.live_frame = None;
            self.magnetic_live_ready = false;
            self.magnetic_pan_overscroll = 0.0;
        } else {
            self.return_to_latest();
        }
    }

    fn toggle_raw_bytes_drawer(&mut self, ctx: &egui::Context) {
        if self.selected.is_none() {
            theme::push_toast(
                ctx,
                theme::ToastKind::Info,
                crate::i18n::tr(ctx, "Select a packet first", "请先选择一条报文"),
            );
            return;
        }
        let raw_id = egui::Id::new(inspector_ui::RAW_BYTES_DRAWER_ID_KEY);
        ctx.data_mut(|data| {
            let open = data.get_temp::<bool>(raw_id).unwrap_or(false);
            data.insert_temp(raw_id, !open);
        });
        if !self.drawer_open {
            self.drawer_open = true;
        }
        ctx.request_repaint();
    }

    fn clear_packet_filters(&mut self, ctx: &egui::Context) {
        self.exit_all_packets_mode(ctx);
        self.packet_quick_search.clear();
        self.apply_packet_filters(PacketFilterSet::default());
        self.rebuild_filter();
        workbench_integration::invalidate(ctx, self.session_generation);
        ctx.request_repaint();
    }

    fn execute_palette_command(&mut self, ctx: &egui::Context, command: command_palette::Command) {
        use command_palette::Command;
        match command {
            Command::JumpToFrame(index) => {
                self.jump_to_frame(ctx, index, true);
            }
            Command::QuickFilter(query) => {
                self.packet_quick_search = query;
                self.rebuild_filter();
                workbench_integration::invalidate(ctx, self.session_generation);
                self.switch_to_packets(ctx);
            }
            Command::StartCapture => {
                if !self.remote.open && !self.capture.capabilities().active {
                    self.request_action(Action::Start, ctx);
                }
            }
            Command::StopCapture => {
                if !self.remote.open && self.capture.capabilities().active {
                    self.capture.stop();
                }
            }
            Command::FollowStream => {
                if let Some(index) = self.selected {
                    self.activate_frame(index);
                    self.pending_open_stream_disclosure = true;
                    ctx.request_repaint();
                }
            }
            Command::FilterFlow => {
                if let Some(index) = self.selected {
                    let flow_filter = self
                        .packet_transport_flow_key(index)
                        .map(PacketFilterSet::for_transport_flow)
                        .or_else(|| {
                            let (protocol, source, destination) =
                                self.selected_packet_endpoints(index)?;
                            Self::bidirectional_endpoints_filter(&protocol, &source, &destination)
                        });
                    if let Some(filter) = flow_filter {
                        self.apply_packet_filters(filter);
                        workbench_integration::sync_packet_filter(
                            ctx,
                            self.session_generation,
                            &self.packet_filters,
                        );
                        self.switch_to_packets(ctx);
                    }
                }
            }
            Command::CopyMarkdown => {
                self.handle_analysis_report_action(
                    ctx,
                    inspector_ui::ReportAction::CopyReportMarkdown,
                );
            }
            Command::ExportMarkdown => {
                self.handle_analysis_report_action(
                    ctx,
                    inspector_ui::ReportAction::ExportReportMarkdown,
                );
            }
            Command::SaveCapture => {
                let _ = self.save_dialog(ctx, None);
            }
            Command::ExportSelection => match self.prepare_selection_export() {
                Ok(request) => self.pending_selection_export = Some(request),
                Err(reason) => {
                    self.status = reason.clone();
                    theme::push_toast(ctx, theme::ToastKind::Warning, reason);
                }
            },
            Command::ClearAllFilters => {
                self.exit_all_packets_mode(ctx);
                self.selection = None;
                self.focused_selection = None;
                self.set_scope(TrackScope::Overall);
                self.clear_packet_filters(ctx);
                theme::push_toast(
                    ctx,
                    theme::ToastKind::Info,
                    crate::i18n::tr(ctx, "Cleared all filters", "已清空所有过滤条件"),
                );
            }
            Command::ToggleRemote => {
                self.show_settings = false;
                self.clear_pending_storage_confirmations();
                if !self.remote.open {
                    self.drawer_open = false;
                    self.remote.open = true;
                } else {
                    self.remote.open = false;
                }
                ctx.request_repaint();
            }
            Command::OpenSettings => {
                self.show_settings = true;
                ctx.request_repaint();
            }
            Command::ToggleRawBytes => {
                self.toggle_raw_bytes_drawer(ctx);
            }
            Command::ToggleInspectorEmbedded => {
                self.toggle_inspector_embedded(ctx);
            }
            Command::ResetZoom => {
                self.reset_timeline_zoom();
                self.rebuild_filter();
                ctx.request_repaint();
            }
            Command::ToggleFollowLive => {
                if self.follow_live
                    || self.live_frame.is_some()
                    || (self.session.format() == "live" && self.view_is_appending())
                {
                    self.toggle_follow_live();
                    ctx.request_repaint();
                }
            }
            Command::ShowTopology => {
                self.execute_palette_command(
                    ctx,
                    Command::SwitchAnalysis(inspector_ui::AnalysisMode::Topology),
                );
            }
            Command::SwitchAnalysis(mode) => self.switch_analysis(ctx, mode),
            Command::SwitchToFilter => {
                self.exit_all_packets_mode(ctx);
                self.filter_panel_open = true;
                ctx.request_repaint();
            }
            Command::ToggleFilterPanel => {
                if self.show_all_packets(ctx) {
                    self.exit_all_packets_mode(ctx);
                    self.filter_panel_open = true;
                } else {
                    self.filter_panel_open = !self.filter_panel_open;
                }
                ctx.request_repaint();
            }
            Command::ToggleTimelineTracks => {
                self.timeline_tracks_expanded = !self.timeline_tracks_expanded;
                ctx.request_repaint();
            }
            Command::SwitchToPackets => {
                self.switch_to_packets(ctx);
            }
        }
    }

    #[cfg(test)]
    fn step_packet_selection(&mut self, ctx: &egui::Context, delta: isize) -> bool {
        self.move_packet_selection(ctx, PacketSelectionMove::Step(delta))
    }

    fn move_packet_selection(
        &mut self,
        ctx: &egui::Context,
        movement: PacketSelectionMove,
    ) -> bool {
        if self.viewport_provider.is_none() && self.show_all_packets(ctx) {
            let section_index = self.all_packet_section_index(ctx);
            let section_index = section_index
                .as_ref()
                .map(|index| index.lock().expect("all packet index lock"));
            let rows = self.arrival_rows(section_index.as_deref());
            if rows.len == 0 {
                return false;
            }
            let current = self.selected.and_then(|id| rows.ordinal_of(id));
            let next = movement.resolve(current, rows.len);
            let selected = rows.frame_at(next);
            if self.selected == selected {
                return false;
            }
            self.selected = selected;
            self.pending_scroll_to_selected = selected;
            self.selected_field = None;
            return true;
        }
        if let Some(provider) = self.viewport_provider.as_mut() {
            let rows = self.live_list_motion.paged_rows(provider);
            if rows.is_empty() {
                return false;
            }
            let current = self.selected.and_then(|sel| {
                rows.iter()
                    .position(|row| usize::try_from(row.packet_id - 1).ok() == Some(sel))
            });
            let next_pos = movement.resolve(current, rows.len());
            let row = rows[next_pos].clone();
            let index = usize::try_from(row.packet_id - 1).unwrap();
            if self.selected == Some(index) {
                return false;
            }
            if self.replay_active {
                self.playback_list_follow = false;
            }
            self.selected = Some(index);
            self.pending_scroll_to_selected = self.selected;
            self.selected_field = None;
            self.detail_snapshot = None;
            if self.drawer_open {
                let _ = self.live_list_motion.select_paged_row(provider, &row);
            }
            return true;
        }
        let count = self.packet_list_len();
        if count == 0 {
            return false;
        }
        let newest_first = !self.replay_active;
        let current_filtered = self.selected.and_then(|sel| self.packet_list_ordinal(sel));
        let current_visual = current_filtered.map(|f| if newest_first { count - 1 - f } else { f });
        let next_visual = movement.resolve(current_visual, count);
        let Some(next_id) = self
            .displayed_packet_page(next_visual, 1, newest_first)
            .into_iter()
            .next()
        else {
            return false;
        };
        if self.selected == Some(next_id) {
            return false;
        }
        if self.replay_active {
            self.playback_list_follow = false;
        }
        self.selected = Some(next_id);
        self.pending_scroll_to_selected = self.selected;
        self.selected_field = None;
        true
    }

    fn handle_workspace_keyboard(&mut self, ctx: &egui::Context) {
        if ctx.wants_keyboard_input() || self.workspace_keyboard_blocked(ctx) {
            return;
        }
        if self.main_view == MainView::Packets {
            let page_step = ctx
                .data(|d| {
                    d.get_temp::<usize>(egui::Id::new((
                        "packet-list-page-rows",
                        self.workspace_remote,
                    )))
                })
                .filter(|&rows| rows > 0)
                .unwrap_or(20) as isize;
            let movement = ctx.input_mut(|i| {
                if i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown)
                    || i.consume_key(egui::Modifiers::NONE, egui::Key::J)
                {
                    Some(PacketSelectionMove::Step(1))
                } else if i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp)
                    || i.consume_key(egui::Modifiers::NONE, egui::Key::K)
                {
                    Some(PacketSelectionMove::Step(-1))
                } else if i.consume_key(egui::Modifiers::NONE, egui::Key::PageDown) {
                    Some(PacketSelectionMove::Step(page_step))
                } else if i.consume_key(egui::Modifiers::NONE, egui::Key::PageUp) {
                    Some(PacketSelectionMove::Step(-page_step))
                } else if i.consume_key(egui::Modifiers::NONE, egui::Key::Home) {
                    Some(PacketSelectionMove::First)
                } else if i.consume_key(egui::Modifiers::NONE, egui::Key::End) {
                    Some(PacketSelectionMove::Last)
                } else {
                    None
                }
            });
            if let Some(movement) = movement {
                if self.move_packet_selection(ctx, movement) {
                    ctx.request_repaint();
                }
                return;
            }
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Slash)) {
            self.focus_packet_search(ctx);
            return;
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::G)) {
            self.command_palette.open_fresh();
            self.command_palette.query = "#".to_owned();
            ctx.request_repaint();
            return;
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::I)) {
            if self.drawer_open {
                self.drawer_open = false;
            } else if let Some(index) = self.selected.or_else(|| self.first_visible_frame_index()) {
                self.activate_frame(index);
            } else {
                self.drawer_open = true;
            }
            ctx.request_repaint();
            return;
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::X)) {
            self.toggle_raw_bytes_drawer(ctx);
            return;
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::L)) {
            if self.follow_live
                || self.live_frame.is_some()
                || self.session.format() == "live"
                || self.view_is_appending()
            {
                self.toggle_follow_live();
                ctx.request_repaint();
            }
            return;
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::M)) {
            self.add_bookmark_at_current(ctx);
            return;
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Num0)) {
            self.reset_timeline_zoom();
            self.rebuild_filter();
            ctx.request_repaint();
            return;
        }
        if self.main_view == MainView::Packets
            && !self.drawer_dismissal.frame_activated
            && ctx.memory(|m| m.focused().is_none())
            && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter))
        {
            let target = if self.viewport_provider.is_none() && self.show_all_packets(ctx) {
                let section_index = self.all_packet_section_index(ctx);
                let section_index = section_index
                    .as_ref()
                    .map(|index| index.lock().expect("all packet index lock"));
                let rows = self.arrival_rows(section_index.as_deref());
                self.selected
                    .filter(|&id| rows.ordinal_of(id).is_some())
                    .or_else(|| rows.frame_at(0))
            } else {
                self.selected.or_else(|| self.first_visible_frame_index())
            };
            if let Some(index) = target {
                if let Some(provider) = self.viewport_provider.as_mut() {
                    if let Some(row) = provider
                        .rows
                        .iter()
                        .find(|r| usize::try_from(r.packet_id - 1).ok() == Some(index))
                        .cloned()
                    {
                        let _ = provider.select(&row);
                        self.detail_snapshot = None;
                    }
                }
                self.activate_frame(index);
                if !self.use_embedded_inspector() && self.drawer_alive {
                    ctx.send_viewport_cmd_to(
                        egui::ViewportId::from_hash_of("packet-details"),
                        egui::ViewportCommand::Focus,
                    );
                }
                ctx.request_repaint();
            }
        }
    }

    fn is_capture_drop_path(path: &Path) -> bool {
        path.extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| {
                ext.eq_ignore_ascii_case("pcap")
                    || ext.eq_ignore_ascii_case("pcapng")
                    || ext.eq_ignore_ascii_case("cap")
            })
    }

    fn show_drag_drop_overlay(&self, ctx: &egui::Context) {
        if !ctx.input(|i| !i.raw.hovered_files.is_empty()) {
            return;
        }
        let screen = ctx.screen_rect();
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::new("file-drop-overlay"),
        ));
        painter.rect_filled(screen, 0.0, with_alpha(theme::INK, 40));
        let lang = crate::i18n::current(ctx);
        let banner_text = if self.remote.open {
            crate::i18n::t(
                lang,
                "Switch to Local before dropping a capture file (.pcap / .pcapng)",
                "请先切换到「本机」标签页，再拖放抓包文件 (.pcap / .pcapng)",
            )
        } else {
            crate::i18n::t(
                lang,
                "Drop to open capture file (.pcap / .pcapng)",
                "释放以打开抓包文件 (.pcap / .pcapng)",
            )
        };
        let font = egui::FontId::proportional(15.0);
        let galley = painter.layout_no_wrap(banner_text.to_owned(), font, theme::INK);
        let card_size = galley.size() + Vec2::new(40.0, 26.0);
        let card = Rect::from_center_size(screen.center(), card_size);
        painter.rect(
            card,
            10.0,
            with_alpha(theme::PAPER, 245),
            Stroke::new(2.0_f32, theme::ACCENT),
            egui::StrokeKind::Inside,
        );
        painter.galley(
            Pos2::new(
                card.center().x - galley.size().x * 0.5,
                card.center().y - galley.size().y * 0.5,
            ),
            galley,
            theme::INK,
        );
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        self.show_drag_drop_overlay(ctx);
        let mut dropped: Vec<PathBuf> = ctx
            .input(|i| i.raw.dropped_files.clone())
            .into_iter()
            .filter_map(|file| file.path)
            .collect();
        dropped.extend(crate::platform_window::take_dropped_files());
        if dropped.is_empty() {
            return;
        }
        if self.remote.open {
            self.status = "请先切换到「本机」标签页，再拖放打开抓包文件。".into();
            return;
        }
        if self.capture_busy() {
            self.status = "请先停止采集并等待数据处理完成，再拖放打开抓包文件。".into();
            return;
        }
        if self.open_rx.is_some() || self.indexed_save_rx.is_some() || self.capture_save.is_some() {
            self.status = "正在处理当前文件任务，请稍候。".into();
            return;
        }
        let Some(path) = dropped.into_iter().next() else {
            return;
        };
        if !Self::is_capture_drop_path(&path) {
            self.status = "仅支持拖放打开 .pcap / .pcapng / .cap 抓包文件。".into();
            return;
        }
        if self.pending.is_some() {
            return;
        }
        self.pending_dropped_open = Some(path);
        self.request_action(Action::OpenDropped, ctx);
        if !matches!(self.pending, Some(Action::OpenDropped)) {
            self.pending_dropped_open = None;
        }
    }

    fn drawer_dismissal_blocked(&self, ctx: &egui::Context) -> bool {
        self.pending.is_some()
            || self.pending_selection_export.is_some()
            || self.show_settings
            || self.capture.phase() == platform::CapturePhase::Starting
            || ctx.memory(|memory| memory.top_modal_layer().is_some() || memory.any_popup_open())
    }

    fn dismiss_drawer_from_workspace(
        &mut self,
        ctx: &egui::Context,
        blocked_at_start: bool,
        timeline: Rect,
        packet_list: Rect,
        embedded_inspector: Option<Rect>,
    ) {
        if self.use_embedded_inspector() {
            self.drawer_dismissal.press_outside = false;
            return;
        }
        if !self.drawer_open
            || self.drawer_dismissal.frame_activated
            || blocked_at_start
            || self.drawer_dismissal_blocked(ctx)
            || ctx.viewport_id() != egui::ViewportId::ROOT
        {
            self.drawer_dismissal.press_outside = false;
            return;
        }

        let (focused, press, release, clicked, interrupted) = ctx.input(|input| {
            let mut press = None;
            let mut release = None;
            let mut interrupted = input.raw_scroll_delta != Vec2::ZERO;
            for event in &input.events {
                match event {
                    egui::Event::PointerButton {
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        pos,
                        ..
                    } => {
                        press = Some(*pos);
                        release = None;
                    }
                    egui::Event::PointerButton {
                        button: egui::PointerButton::Primary,
                        pressed: false,
                        pos,
                        ..
                    } => release = Some(*pos),
                    egui::Event::PointerGone if release.is_none() => interrupted = true,
                    egui::Event::Zoom(_) | egui::Event::WindowFocused(false) => interrupted = true,
                    _ => {}
                }
            }
            (
                input.focused,
                press,
                release,
                input.pointer.button_clicked(egui::PointerButton::Primary),
                interrupted,
            )
        });
        if !focused || interrupted {
            self.drawer_dismissal.press_outside = false;
            return;
        }

        let outside = |pos: Pos2| {
            ctx.screen_rect().contains(pos)
                && !timeline.contains(pos)
                && !packet_list.contains(pos)
                && embedded_inspector.is_none_or(|rect| !rect.contains(pos))
                && ctx
                    .layer_id_at(pos)
                    .is_none_or(|layer| layer.order == egui::Order::Background)
        };
        if let Some(pos) = press {
            self.drawer_dismissal.press_outside = outside(pos);
        }
        if let Some(pos) = release {
            let started_outside = std::mem::take(&mut self.drawer_dismissal.press_outside);
            if started_outside && clicked && outside(pos) {
                self.drawer_open = false;
                // The existing presenter starts its closing animation next pass.
                ctx.request_repaint();
            }
        }
    }

    fn overview_end(&self) -> f64 {
        let end = self.timeline_duration().max(0.001);
        if self.session.format() == "live" {
            self.navigation_end()
                .max(self.view.1)
                .max(self.view.1 - self.view.0)
                .max(end)
        } else {
            end.max(self.view.1)
        }
    }
    fn navigation_end(&self) -> f64 {
        if let Some(provider) = self
            .viewport_provider
            .as_ref()
            .filter(|provider| provider.is_local())
        {
            return provider.bounds.duration_seconds().max(navigation::MIN_SPAN);
        }
        self.session
            .time_bounds(self.session.active_section)
            .map_or(navigation::MIN_SPAN, |(_, end)| end)
    }
    fn captured_latest_endpoint(&self) -> Option<f64> {
        if let Some(provider) = self
            .viewport_provider
            .as_ref()
            .filter(|provider| provider.is_local())
        {
            return (provider.is_active_recording() || provider.is_remote_indexed())
                .then(|| provider.bounds.duration_seconds());
        }
        if self.session.format() != "live" {
            return None;
        }
        self.session
            .time_bounds(self.session.active_section)
            .map(|(_, end)| end)
    }

    fn live_follow_endpoint(&self) -> Option<f64> {
        if self.follow_live {
            self.overview_latest_endpoint()
        } else {
            None
        }
    }

    fn overview_latest_endpoint(&self) -> Option<f64> {
        self.live_frame
            .map_or_else(|| self.captured_latest_endpoint(), |frame| frame.end)
    }

    fn live_horizon_endpoint(&self) -> Option<f64> {
        self.live_frame.map_or_else(
            || self.captured_latest_endpoint(),
            |frame| frame.horizon.or(frame.end),
        )
    }

    fn navigation_live_now(&self, data_end: f64) -> Option<f64> {
        (self.is_actively_streaming() || self.live_frame.is_some()).then(|| {
            self.live_frame
                .and_then(|frame| frame.horizon.or(frame.end))
                .unwrap_or(data_end)
        })
    }

    fn live_overview_range(horizon: f64, overview_span: f64) -> navigation::Range {
        let span = overview_span.max(navigation::LIVE_MIN_SPAN);
        navigation::latest(horizon, span, LIVE_TAIL_FRACTION)
    }

    fn detail_navigation_bounds(
        view: navigation::Range,
        support_start: f64,
        data_end: f64,
        live_now: Option<f64>,
    ) -> navigation::Range {
        let right_limit = live_now.map_or(data_end, |now| {
            navigation::live_right_limit(now, view.1 - view.0, LIVE_TAIL_FRACTION)
        });
        navigation::non_jumping_bounds(view, support_start, right_limit)
    }

    fn detail_bounds(&self, view: navigation::Range) -> navigation::Range {
        let data_end = self.navigation_end();
        Self::detail_navigation_bounds(
            view,
            self.timeline_support_start(),
            data_end,
            self.navigation_live_now(data_end),
        )
    }

    fn overview_range(&self) -> navigation::Range {
        self.overview_context
            .or(self.live_frame.map(|frame| frame.overview))
            .unwrap_or_else(|| (0.0, self.overview_end()))
    }

    fn return_to_latest(&mut self) {
        self.magnetic_live_ready = false;
        self.magnetic_pan_overscroll = 0.0;
        self.selection = None;
        self.focused_selection = None;
        self.live_list_motion.resume_live_following();
        if let Some(provider) = self.viewport_provider.as_mut().filter(|p| p.is_local()) {
            provider.set_detached_browsing(false);
        }
        let overview = self.overview_range();
        let detail_span = (self.view.1 - self.view.0).max(navigation::LIVE_MIN_SPAN);
        let overview_span = (overview.1 - overview.0).max(navigation::LIVE_MIN_SPAN);
        if self.follow_live || (self.is_actively_streaming() && self.live_frame.is_some()) {
            self.follow_live = true;
            let horizon = self.live_horizon_endpoint();
            let end = self.captured_latest_endpoint();
            let anchor = horizon.or(end).unwrap_or(0.0);
            self.overview_context = None;
            self.view = navigation::latest(anchor, detail_span, LIVE_TAIL_FRACTION);
            self.live_frame = Some(LiveFrame {
                end,
                horizon: horizon.or(end),
                detail_span,
                overview_span,
                overview: Self::live_overview_range(anchor, overview_span),
            });
            self.rebuild_filter();
            return;
        }
        self.begin_live_follow(detail_span, overview_span);
        self.rebuild_filter();
    }

    fn begin_live_follow(&mut self, detail_span: f64, overview_span: f64) {
        self.magnetic_live_ready = false;
        self.magnetic_pan_overscroll = 0.0;
        let detail_span = detail_span.max(navigation::LIVE_MIN_SPAN);
        let overview_span = overview_span.max(detail_span);
        let end = self.captured_latest_endpoint();
        self.follow_live = true;
        self.overview_context = None;
        self.live_wall_anchor = end.map(|e| (Instant::now(), e));
        self.view = navigation::latest(end.unwrap_or(0.0), detail_span, LIVE_TAIL_FRACTION);
        self.live_frame = Some(LiveFrame {
            end,
            horizon: end,
            detail_span,
            overview_span,
            overview: Self::live_overview_range(end.unwrap_or(0.0), overview_span),
        });
    }

    fn publish_live_frame_in_section(&mut self) {
        if let Some(frame) = self.live_frame {
            self.begin_live_follow(frame.detail_span, frame.overview_span);
        } else {
            self.follow_latest();
        }
    }

    fn publish_live_frame(&mut self) {
        self.publish_live_frame_at(
            self.captured_latest_endpoint(),
            self.live_clock_moving(),
            Instant::now(),
        );
    }

    fn publish_live_frame_at(&mut self, end: Option<f64>, active: bool, now: Instant) {
        let Some(mut frame) = self.live_frame else {
            return;
        };
        let horizon = if active {
            end.map(|data_end| {
                let horizon = coast_live_horizon(self.live_wall_anchor, data_end, now);
                self.live_wall_anchor = Some((now, horizon));
                horizon
            })
        } else {
            self.live_wall_anchor = None;
            end
        };
        if end.is_none() {
            self.live_wall_anchor = None;
        }
        if frame.end != end || frame.horizon != horizon {
            frame.end = end;
            frame.horizon = horizon;
            if self.follow_live {
                let horizon = horizon.unwrap_or(0.0);
                self.view = navigation::latest(horizon, frame.detail_span, LIVE_TAIL_FRACTION);
                frame.overview = Self::live_overview_range(horizon, frame.overview_span);
            }
            self.live_frame = Some(frame);
        }
    }

    fn clock_origin(&self) -> Option<i128> {
        if let Some(provider) = self
            .viewport_provider
            .as_ref()
            .filter(|provider| provider.is_local())
        {
            return Some(i128::from(provider.bounds.first_ns));
        }
        self.session.section_origin_ns(self.session.active_section)
    }

    fn clock_span(
        &self,
        range: (f64, f64),
        decimals: u8,
        show_date: bool,
        separator: &str,
    ) -> String {
        capture_clock::range_labels(self.clock_origin(), range, decimals, show_date).map_or_else(
            || "采集时间未知".to_owned(),
            |(a, b)| format!("{a}{separator}{b}"),
        )
    }

    fn timeline_support_start(&self) -> f64 {
        if self
            .viewport_provider
            .as_ref()
            .is_some_and(viewport_provider::ViewportProvider::is_local)
        {
            return 0.0;
        }
        self.session
            .time_bounds(self.session.active_section)
            .map_or(0.0, |(start, _)| start.min(0.0))
    }

    fn follow_latest(&mut self) {
        self.begin_live_follow(self.live_window_seconds, self.live_window_seconds * 2.0);
    }
    fn zoom_max_span(&self) -> f64 {
        let extent =
            (self.navigation_end() - self.timeline_support_start()).max(navigation::MIN_SPAN);
        if self.session.format() == "live" || self.follow_live {
            extent
                .max(navigation::MAX_SPAN)
                .max(self.live_window_seconds)
        } else {
            extent
        }
    }

    fn set_view_span(&mut self, target_span: f64, anchor: ZoomAnchor) {
        if !target_span.is_finite() || target_span <= 0.0 {
            return;
        }
        let old = self.view;
        let old_span = (old.1 - old.0).max(navigation::MIN_SPAN);
        match anchor {
            ZoomAnchor::CenterOrLive => {
                if self.follow_live {
                    let max_span = self.zoom_max_span().max(target_span.min(86_400.0));
                    let new_span = target_span.clamp(navigation::LIVE_MIN_SPAN, max_span);
                    if let Some(frame) = &mut self.live_frame {
                        frame.detail_span = new_span;
                        if frame.overview_span < new_span * 1.25 {
                            frame.overview_span = (new_span * 2.0).max(60.0);
                        }
                        let horizon = frame.horizon.or(frame.end).unwrap_or(0.0);
                        frame.overview = Self::live_overview_range(horizon, frame.overview_span);
                    }
                    let horizon = self.live_horizon_endpoint().unwrap_or(0.0);
                    self.view = navigation::latest(horizon, new_span, LIVE_TAIL_FRACTION);
                } else {
                    let bounds = self.detail_bounds(old);
                    let extent = (bounds.1 - bounds.0).max(navigation::MIN_SPAN);
                    let min_span = navigation::INTERACTIVE_MIN_SPAN.min(extent);
                    let new_span = target_span.clamp(min_span, extent);
                    let factor = new_span / old_span;
                    let center = (old.0 + old.1) * 0.5;
                    let center = if old.0 < 0.0 {
                        center.max(self.timeline_support_start())
                    } else {
                        center
                    };
                    self.view = navigation::zoom(old, center, factor, bounds);
                }
            }
            ZoomAnchor::CursorFraction(fraction) => {
                let bounds = self.detail_bounds(old);
                let extent = (bounds.1 - bounds.0).max(navigation::MIN_SPAN);
                let new_span = target_span.clamp(navigation::MIN_SPAN, extent);
                let factor = new_span / old_span;
                let anchor_t = old.0 + fraction.clamp(0.0, 1.0) * (old.1 - old.0);
                let anchor_t = if old.0 < 0.0 {
                    anchor_t.max(self.timeline_support_start())
                } else {
                    anchor_t
                };
                self.view = navigation::zoom(old, anchor_t, factor, bounds);
                self.follow_live = false;
                self.live_frame = None;
            }
        }
    }

    fn timeline_navigation_deadline_id(&self) -> egui::Id {
        egui::Id::new(("timeline-navigation-settle", self.session_generation))
    }

    fn note_timeline_navigation(&self, ctx: &egui::Context) {
        const QUIET_SECONDS: f64 = 0.100;
        let now = ctx.input(|input| input.time);
        ctx.data_mut(|data| {
            data.insert_temp(self.timeline_navigation_deadline_id(), now + QUIET_SECONDS);
        });
        request_paced_repaint(ctx, 16);
    }

    fn timeline_navigation_busy(&self, ctx: &egui::Context) -> bool {
        let now = ctx.input(|input| input.time);
        let remaining = ctx.data(|data| {
            data.get_temp::<f64>(self.timeline_navigation_deadline_id())
                .map_or(0.0, |deadline| deadline - now)
        });
        if remaining > 0.0 {
            request_paced_repaint(ctx, (remaining * 1000.0).ceil() as u64);
        }
        remaining > 0.0
    }

    fn apply_detail_gesture(&mut self, gesture: DetailGesture) -> bool {
        self.apply_detail_gesture_in(
            gesture,
            self.timeline_support_start(),
            self.navigation_end(),
        )
    }

    fn apply_detail_gesture_in(
        &mut self,
        gesture: DetailGesture,
        support_start: f64,
        data_end: f64,
    ) -> bool {
        let old = self.view;
        if self.timeline_press.is_some() || self.track_drag_start.is_some() {
            return false;
        }
        let live_now = self.navigation_live_now(data_end);
        let bounds = |view| Self::detail_navigation_bounds(view, support_start, data_end, live_now);
        let live_right_limit = bounds(old).1;
        let mut magnetic_reengaged = false;
        let mut magnetic_overscroll_consumed = false;
        match gesture {
            DetailGesture::Zoom { fraction, factor } if self.pan_origin.is_none() => {
                self.magnetic_live_ready = false;
                self.magnetic_pan_overscroll = 0.0;
                let anchor = old.0 + fraction.clamp(0.0, 1.0) * (old.1 - old.0);
                let anchor = if old.0 < 0.0 && self.viewport_provider.is_none() {
                    anchor.max(support_start)
                } else {
                    anchor
                };
                self.view = navigation::zoom(old, anchor, factor, bounds(old));
            }
            DetailGesture::Pan { fraction } if fraction != 0.0 && self.pan_origin.is_none() => {
                let span = (old.1 - old.0).max(navigation::MIN_SPAN);
                let delta = fraction * span;
                let requested_end = old.1 + delta;
                self.view = navigation::pan_in(old, delta, bounds(old));
                if live_now.is_some() && !self.follow_live {
                    if fraction > 0.0 && self.view.1 >= live_right_limit - span * 0.01 {
                        self.magnetic_live_ready = true;
                        let single_overscroll = (requested_end - live_right_limit).max(0.0);
                        if self.view == old {
                            self.magnetic_pan_overscroll += delta.max(0.0);
                            magnetic_overscroll_consumed = true;
                        } else if single_overscroll >= 0.08 * span {
                            self.magnetic_pan_overscroll = single_overscroll;
                        }
                        if self.magnetic_pan_overscroll >= 0.08 * span {
                            self.return_to_latest();
                            self.pending_toast =
                                Some((theme::ToastKind::Info, "已恢复实时跟随".into()));
                            magnetic_reengaged = true;
                        }
                    } else if fraction < 0.0 || self.view.1 < live_right_limit - span * 0.01 {
                        self.magnetic_live_ready = false;
                        self.magnetic_pan_overscroll = 0.0;
                    }
                } else {
                    self.magnetic_live_ready = false;
                    self.magnetic_pan_overscroll = 0.0;
                }
            }
            DetailGesture::Drag {
                owner,
                start_x,
                x,
                width,
                released,
            } => {
                if let Some(start_x) = start_x {
                    self.pan_origin = Some(DetailPan {
                        owner,
                        start_x,
                        view: old,
                        moved: false,
                    });
                }
                if let Some(pan) = self.pan_origin.as_mut().filter(|pan| pan.owner == owner) {
                    if let Some(x) = x.filter(|_| width.is_finite() && width > 0.0) {
                        let pan_span = (pan.view.1 - pan.view.0).max(navigation::MIN_SPAN);
                        let delta = -f64::from(x - pan.start_x) / f64::from(width) * pan_span;
                        if delta != 0.0 {
                            pan.moved = true;
                        }
                        if pan.moved {
                            let drag_limit = bounds(pan.view).1;
                            self.view = navigation::pan_in(pan.view, delta, bounds(pan.view));
                            if live_now.is_some() && !self.follow_live {
                                if delta > 0.0 && self.view.1 >= drag_limit - pan_span * 0.01 {
                                    self.magnetic_live_ready = true;
                                } else {
                                    self.magnetic_live_ready = false;
                                }
                            } else {
                                self.magnetic_live_ready = false;
                            }
                        } else {
                            // Keep the press anchor aligned with live-follow motion until the
                            // pointer actually drags, preventing press-and-hold snap-back.
                            pan.view = old;
                        }
                    }
                    if released {
                        self.pan_origin = None;
                        if live_now.is_some() && !self.follow_live && self.magnetic_live_ready {
                            self.return_to_latest();
                            self.pending_toast =
                                Some((theme::ToastKind::Info, "已恢复实时跟随".into()));
                            magnetic_reengaged = true;
                        }
                    }
                }
            }
            _ => {}
        }
        if magnetic_reengaged || magnetic_overscroll_consumed {
            return true;
        }
        if self.view != old {
            self.follow_live = false;
            self.live_frame = None;
            true
        } else {
            false
        }
    }

    fn focus_selection(&mut self) {
        let bounds = (self.timeline_support_start(), self.timeline_duration());
        if let Some(target) = self.selection.and_then(|s| navigation::focus(s, bounds)) {
            if self.focused_selection == self.selection
                && self.previous_view.is_some()
                && self.view == target
            {
                return;
            }
            self.follow_live = false;
            self.live_frame = None;
            self.previous_view = Some(self.view);
            self.focused_selection = self.selection;
            self.view = target;
        }
    }
    fn previous_view(&mut self) {
        if let Some(view) = self.previous_view.take() {
            self.focused_selection.take();
            self.follow_live = false;
            self.live_frame = None;
            self.view = view;
        }
    }
    fn x_time(rect: Rect, x: f32, range: (f64, f64)) -> f64 {
        range.0 + ((x - rect.left()) / rect.width()).clamp(0.0, 1.0) as f64 * (range.1 - range.0)
    }
    #[cfg(test)]
    fn ensure_tracks(&mut self) {
        let stale = self.track_cache.as_ref().is_none_or(|cache| {
            cache.section != self.session.active_section
                || (cache.range != self.view && cache.updated.elapsed().as_millis() >= 80)
                || cache.derived.len() != self.custom_tracks.len()
                || (cache.count != self.session.packets.len()
                    && cache.updated.elapsed().as_millis() >= 300)
        });
        if !stale {
            return;
        }
        // A pan across an overlapping interval only changes the two edge
        // slices. Keep the existing groups and their allocations instead of
        // recreating every point in the visible window on each wheel tick.
        let can_slide = self.track_cache.as_ref().is_some_and(|cache| {
            cache.section == self.session.active_section
                && cache.count == self.session.packets.len()
                && cache.derived.len() == self.custom_tracks.len()
                && cache.range.0 < self.view.1
                && self.view.0 < cache.range.1
                && cache.range != self.view
        });
        if can_slide {
            let cache = self.track_cache.as_mut().expect("checked above");
            let old = cache.range;
            let mut ranges = Vec::with_capacity(2);
            if self.view.0 < old.0 {
                ranges.push((self.view.0, old.0));
            }
            if self.view.1 > old.1 {
                ranges.push((old.1 + 1e-9, self.view.1 + 1e-9));
            }
            for group in cache.groups.iter_mut().chain(cache.derived.iter_mut()) {
                let first = group.entries.partition_point(|entry| entry.1 < self.view.0);
                let last = group
                    .entries
                    .partition_point(|entry| entry.1 <= self.view.1);
                group.entries.truncate(last);
                group.entries.drain(..first);
                group.density_cache.get_mut().take();
                group.geometry_cache.get_mut().take();
            }
            for &(start, end) in &ranges {
                for index in self
                    .session
                    .time_indices(self.session.active_section, start, end)
                {
                    let packet = &self.session.packets[index];
                    let name = packet_app_name(&self.session, index);
                    let position = cache
                        .groups
                        .binary_search_by(|group| group.label.cmp(&name));
                    let position = match position {
                        Ok(i) => i,
                        Err(i) => {
                            cache.groups.insert(
                                i,
                                TrackGroup {
                                    label: name,
                                    entries: Vec::new(),
                                    density_cache: Default::default(),
                                    geometry_cache: Default::default(),
                                },
                            );
                            i
                        }
                    };
                    let entries = &mut cache.groups[position].entries;
                    let position =
                        entries.partition_point(|entry| (entry.1, entry.0) < (packet.time, index));
                    entries.insert(position, (index, packet.time, packet.protocol.clone()));
                }
                for (track, group) in self.custom_tracks.iter().zip(cache.derived.iter_mut()) {
                    let query = track.query(self.session.active_section);
                    self.session.with_frame_range(&query, start, end, |range| {
                        for index in range.ids() {
                            let packet = &self.session.packets[index];
                            let position = group
                                .entries
                                .partition_point(|entry| (entry.1, entry.0) < (packet.time, index));
                            group
                                .entries
                                .insert(position, (index, packet.time, packet.protocol.clone()));
                        }
                    });
                }
            }
            cache.groups.retain(|group| !group.entries.is_empty());
            cache.range = self.view;
            cache.updated = Instant::now();
            return;
        }
        // In live follow, the right edge advances with the newest packet and
        // cannot expose an older packet that was outside the previous view.
        // Trim departed entries and add only the appended tail instead of
        // rebuilding every group from the whole live window.
        let can_advance = self.follow_live
            && self.custom_tracks.is_empty()
            && self.track_cache.as_ref().is_some_and(|cache| {
                cache.section == self.session.active_section
                    && cache.derived.is_empty()
                    && cache.count <= self.session.packets.len()
                    // If cached from a historical view, packets already in
                    // the session may lie beyond the cached right edge.
                    && cache.range.1 + 1e-9 >= cache.data_end
                    && cache.range.0 <= self.view.0
                    && cache.range.1 <= self.view.1
            });
        if can_advance {
            let cache = self.track_cache.as_mut().expect("checked above");
            for group in &mut cache.groups {
                let first = group.entries.partition_point(|entry| entry.1 < self.view.0);
                group.entries.drain(..first);
                group.density_cache.get_mut().take();
                group.geometry_cache.get_mut().take();
            }
            cache.groups.retain(|group| !group.entries.is_empty());
            for index in cache.count..self.session.packets.len() {
                let packet = &self.session.packets[index];
                if packet.section != self.session.active_section
                    || !packet.time.is_finite()
                    || packet.time < self.view.0
                    || packet.time > self.view.1
                {
                    continue;
                }
                let name = packet_app_name(&self.session, index);
                let position = cache
                    .groups
                    .binary_search_by(|group| group.label.cmp(&name));
                let position = match position {
                    Ok(i) => i,
                    Err(i) => {
                        cache.groups.insert(
                            i,
                            TrackGroup {
                                label: name,
                                entries: Vec::new(),
                                density_cache: Default::default(),
                                geometry_cache: Default::default(),
                            },
                        );
                        i
                    }
                };
                let entries = &mut cache.groups[position].entries;
                let position = entries.partition_point(|entry| entry.1 <= packet.time);
                entries.insert(position, (index, packet.time, packet.protocol.clone()));
            }
            cache.range = self.view;
            cache.count = self.session.packets.len();
            cache.data_end = self.session.duration();
            cache.updated = Instant::now();
            return;
        }
        let mut groups = std::collections::BTreeMap::<String, Vec<(usize, f64, String)>>::new();
        let derived = self
            .custom_tracks
            .iter()
            .map(|track| {
                let query = track.query(self.session.active_section);
                let entries = self.session.with_frame_range(
                    &query,
                    self.view.0,
                    self.view.1 + 1e-9,
                    |range| {
                        range
                            .ids()
                            .map(|index| {
                                let p = &self.session.packets[index];
                                (index, p.time, p.protocol.clone())
                            })
                            .collect()
                    },
                );
                TrackGroup {
                    label: track.lane_label(),
                    entries,
                    density_cache: Default::default(),
                    geometry_cache: Default::default(),
                }
            })
            .collect::<Vec<_>>();
        for index in
            self.session
                .time_indices(self.session.active_section, self.view.0, self.view.1 + 1e-9)
        {
            let packet = &self.session.packets[index];
            let name = packet_app_name(&self.session, index);
            groups
                .entry(name)
                .or_default()
                .push((index, packet.time, packet.protocol.clone()));
        }
        self.track_cache = Some(TrackCache {
            section: self.session.active_section,
            range: self.view,
            count: self.session.packets.len(),
            data_end: self.session.duration(),
            updated: Instant::now(),
            groups: groups
                .into_iter()
                .map(|(label, entries)| TrackGroup {
                    label,
                    entries,
                    density_cache: Default::default(),
                    geometry_cache: Default::default(),
                })
                .collect(),
            derived,
        });
    }
    /// Fix the active scope and applied rule as a new, independent lane.
    fn pin_applied_filter(&mut self) -> Option<(String, bool, bool)> {
        let applied = self.effective_packet_filters();
        if applied.is_empty() {
            return None;
        }
        self.timeline_tracks_expanded = true;
        let filter = match self.track_scope {
            TrackScope::Custom(id) => self
                .custom_track(id)
                .map(|track| track.filter.intersect(&applied))
                .unwrap_or_else(|| applied.clone()),
            TrackScope::App(ref key) => PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Application(key.clone()),
                }],
            )
            .expect("application scope is valid")
            .intersect(&applied),
            TrackScope::RecordedName(_, ref name) => PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::ProcessName(name.clone()),
                }],
            )
            .expect("recorded process name is valid")
            .intersect(&applied),
            _ => applied.clone(),
        };
        if let Some((id, name, hidden)) = self
            .custom_tracks
            .iter()
            .find(|track| track.filter == filter)
            .map(|track| (track.id, track.display_name(), !track.visible))
        {
            self.pending_pinned_filter = Some((id, applied));
            if hidden {
                self.set_custom_track_visible(id, true);
            }
            self.set_custom_track_status_bar(id, true);
            self.reveal_custom_track = Some(id);
            return Some((name, true, hidden));
        }
        let id = self.add_custom_track(String::new(), filter);
        let name = self
            .custom_track(id)
            .map(CustomTrack::display_name)
            .unwrap_or_else(|| {
                crate::i18n::t(
                    crate::theme::thread_language(),
                    "Unfiltered Track",
                    "未筛选轨道",
                )
                .to_owned()
            });
        self.pending_pinned_filter = Some((id, applied));
        self.reveal_custom_track = Some(id);
        Some((name, false, false))
    }

    fn load_saved_rules(&mut self, rules: &[workbench_preferences::SavedRule]) {
        for rule in rules.iter().filter(|rule| rule.applies_to(None)) {
            let auto_named = rule.auto_named == Some(true)
                || rule.name.trim().is_empty()
                || workbench_preferences::looks_like_filter_name(&rule.name, &rule.filter)
                || (rule.auto_named.is_none() && is_legacy_auto_name(&rule.name, &rule.filter));
            let name = if auto_named {
                String::new()
            } else {
                rule.name.clone()
            };
            let id = self.add_custom_track(name, rule.filter.clone());
            if !rule.visible {
                self.set_custom_track_visible(id, false);
            }
            if !rule.pin_to_status_bar {
                self.set_custom_track_status_bar(id, false);
            }
        }
    }

    fn add_custom_track(&mut self, name: String, filter: PacketFilterSet) -> u64 {
        let custom_name = normalize_custom_name(&name);
        let id = self.next_custom_track;
        self.next_custom_track += 1;
        self.session.set_custom_track(id, filter.clone());
        self.custom_tracks.push(CustomTrack {
            id,
            custom_name,
            filter,
            visible: true,
            pin_to_status_bar: true,
            flow_key: None,
        });
        #[cfg(test)]
        {
            self.track_cache = None;
        }
        id
    }

    fn pin_connection_track(&mut self, mut key: protocol_analyzer_core::TransportFlowKey) -> u64 {
        self.timeline_tracks_expanded = true;
        if key.a > key.b {
            std::mem::swap(&mut key.a, &mut key.b);
        }
        if let Some(id) = self
            .custom_tracks
            .iter()
            .find(|track| track.flow_key == Some(key))
            .map(|track| track.id)
        {
            self.choose_custom_track(id);
            return id;
        }
        let id = self.add_custom_track(String::new(), PacketFilterSet::for_transport_flow(key));
        if let Some(track) = self.custom_tracks.iter_mut().find(|track| track.id == id) {
            track.flow_key = Some(key);
        }
        self.choose_custom_track(id);
        id
    }

    fn rename_custom_track(&mut self, id: u64, name: &str) {
        if let Some(track) = self.custom_tracks.iter_mut().find(|track| track.id == id) {
            let next = normalize_custom_name(name);
            if track.custom_name != next {
                track.custom_name = next;
                #[cfg(test)]
                {
                    self.track_cache = None;
                }
            }
        }
    }

    fn update_custom_track(&mut self, id: u64, name: String, filter: PacketFilterSet) {
        let Some(track) = self.custom_tracks.iter_mut().find(|track| track.id == id) else {
            return;
        };
        let filter_changed = track.filter != filter;
        let trimmed = name.trim();
        let next_custom_name = if trimmed.is_empty() {
            None
        } else if track.custom_name.is_none()
            && (trimmed == track.display_name()
                || is_legacy_auto_name(trimmed, &filter)
                || workbench_preferences::looks_like_filter_name(trimmed, &filter))
        {
            None
        } else {
            Some(trimmed.to_owned())
        };
        let name_changed = track.custom_name != next_custom_name;
        track.custom_name = next_custom_name;
        if name_changed {
            #[cfg(test)]
            {
                self.track_cache = None;
            }
        }
        if filter_changed {
            track.filter = filter;
            if track.visible {
                self.session.set_custom_track(id, track.filter.clone());
                self.invalidate_custom_track(id);
            }
        }
    }

    fn invalidate_custom_track(&mut self, id: u64) {
        self.indexed_lanes
            .retain(|lane| lane.scope != PageScope::Custom(id));
        #[cfg(test)]
        {
            self.track_cache = None;
        }
        if self.track_scope == TrackScope::Custom(id) {
            self.cancel_pending_frame_query();
            self.packet_list_request = None;
            self.rebuild_filter();
        }
    }

    fn set_custom_track_visible(&mut self, id: u64, visible: bool) {
        let Some(track) = self.custom_tracks.iter_mut().find(|track| track.id == id) else {
            return;
        };
        if track.visible == visible {
            return;
        }
        track.visible = visible;
        if visible {
            self.session.set_custom_track(id, track.filter.clone());
        } else {
            self.session.remove_custom_track(id);
            if self.track_scope == TrackScope::Custom(id) {
                self.set_scope(TrackScope::Overall);
            }
        }
        self.invalidate_custom_track(id);
    }

    fn set_custom_track_status_bar(&mut self, id: u64, pinned: bool) {
        if let Some(track) = self.custom_tracks.iter_mut().find(|track| track.id == id) {
            track.pin_to_status_bar = pinned;
        }
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    fn compiled_status_watches(&self) -> Vec<crate::live_telemetry::WatchRule> {
        self.custom_tracks
            .iter()
            .enumerate()
            .filter(|(_, track)| track.pin_to_status_bar)
            .filter_map(|(idx, track)| {
                crate::live_telemetry::compile_watch_rule(
                    track.display_name(),
                    (idx % 6) as u8,
                    &track.filter,
                )
            })
            .take(crate::live_telemetry::MAX_STATUS_WATCHES)
            .collect()
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    fn apply_unpinned_watch_ids(&mut self, ids: &[String]) -> bool {
        if ids.is_empty() {
            return false;
        }
        let mut changed = false;
        for (idx, track) in self.custom_tracks.iter_mut().enumerate() {
            if !track.pin_to_status_bar {
                continue;
            }
            let compiled_id = crate::live_telemetry::compile_watch_rule(
                track.display_name(),
                (idx % 6) as u8,
                &track.filter,
            )
            .map(|rule| rule.id);
            let encoded_id =
                serde_json::to_string(&source::packet_filter::codec::encode(&track.filter)).ok();
            let matched = ids.iter().any(|unpinned| {
                compiled_id.as_deref() == Some(unpinned.as_str())
                    || encoded_id.as_deref() == Some(unpinned.as_str())
            });
            if matched {
                track.pin_to_status_bar = false;
                changed = true;
            }
        }
        changed
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    fn apply_menu_pinned_rules(&mut self, rules: &[crate::live_telemetry::WatchRule]) -> bool {
        if rules.is_empty() {
            return false;
        }
        let mut changed = false;
        for watch in rules {
            let Ok(filter) = source::packet_filter::codec::decode(&watch.rule_json) else {
                continue;
            };
            if filter.is_empty() {
                continue;
            }
            if let Some((id, was_visible, was_pinned)) = self
                .custom_tracks
                .iter()
                .find(|track| track.filter == filter)
                .map(|track| (track.id, track.visible, track.pin_to_status_bar))
            {
                if !was_visible {
                    self.set_custom_track_visible(id, true);
                    changed = true;
                }
                if !was_pinned {
                    self.set_custom_track_status_bar(id, true);
                    changed = true;
                }
            } else {
                let auto_named = watch.name.trim().is_empty()
                    || workbench_preferences::looks_like_filter_name(&watch.name, &filter);
                let name = if auto_named {
                    String::new()
                } else {
                    watch.name.clone()
                };
                self.add_custom_track(name, filter);
                changed = true;
            }
        }
        changed
    }

    fn delete_custom_track(&mut self, id: u64) {
        self.set_custom_track_visible(id, false);
        self.custom_tracks.retain(|track| track.id != id);
        #[cfg(test)]
        {
            self.track_cache = None;
        }
    }

    fn move_custom_track(&mut self, id: u64, offset: isize) {
        let Some(index) = self.custom_tracks.iter().position(|track| track.id == id) else {
            return;
        };
        if let Some(other) = index
            .checked_add_signed(offset)
            .filter(|&n| n < self.custom_tracks.len())
        {
            self.custom_tracks.swap(index, other);
        }
    }

    fn choose_custom_track(&mut self, id: u64) {
        self.set_custom_track_visible(id, true);
        self.set_scope(TrackScope::Custom(id));
        if !self
            .indexed_lanes
            .iter()
            .any(|lane| lane.scope == PageScope::Custom(id))
        {
            self.reveal_custom_track = Some(id);
        }
    }

    #[cfg(test)]
    fn quick_custom_tracks(&self) -> Vec<(&'static str, String, PacketFilterSet)> {
        let Some(index) = self.selected.filter(|&id| {
            self.session
                .packets
                .get(id)
                .is_some_and(|packet| packet.section == self.session.active_section)
        }) else {
            return Vec::new();
        };
        let address = |text: &str| {
            text.parse::<source::Address>().ok().or_else(|| {
                text.parse::<std::net::SocketAddr>()
                    .ok()
                    .map(|socket| source::Address::Ip(socket.ip()))
            })
        };
        let label = |address: &source::Address| match address {
            source::Address::Ip(ip) => ip.to_string(),
            source::Address::Mac(bytes) => bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":"),
        };
        let condition = |direction, address| FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Address {
                direction,
                matcher: source::AddressMatcher::Exact(address),
            },
        };
        let rules = |row| PacketFilterSet::from_rows(vec![row]).expect("parsed source address");
        let (source_endpoint, destination_endpoint) = self.session.packet_endpoints(index);
        let source = address(&source_endpoint);
        let destination = address(&destination_endpoint);
        let mut choices = Vec::with_capacity(3);
        if let Some(source) = &source {
            choices.push((
                "当前报文的源地址",
                format!("源 {}", label(source)),
                rules(vec![condition(
                    source::AddressDirection::Source,
                    source.clone(),
                )]),
            ));
        }
        if let Some(destination) = &destination {
            choices.push((
                "当前报文的目的地址",
                format!("目的 {}", label(destination)),
                rules(vec![condition(
                    source::AddressDirection::Destination,
                    destination.clone(),
                )]),
            ));
        }
        if let (Some(source), Some(destination)) = (source, destination) {
            choices.push((
                "当前报文的源和目的",
                format!("{} → {}", label(&source), label(&destination)),
                rules(vec![
                    condition(source::AddressDirection::Source, source),
                    condition(source::AddressDirection::Destination, destination),
                ]),
            ));
        }
        choices
    }

    fn show_custom_track_manager(&mut self, ctx: &egui::Context, anchor: Pos2) {
        if !self.show_custom_tracks {
            return;
        }
        fn status_bar_toggle_pill(ui: &mut egui::Ui, pinned: bool) -> egui::Response {
            let size = theme::metrics::Size::for_row(ui);
            let ink = if pinned { theme::ACTIVE } else { theme::MUTED };
            let dot = if pinned { theme::ACTIVE } else { theme::MUTED };
            let mut job = egui::text::LayoutJob::default();
            job.append(
                crate::i18n::tr(ui.ctx(), "Status Bar", "状态栏"),
                12.0,
                egui::TextFormat::simple(egui::FontId::proportional(theme::CAPTION_TEXT_SIZE), ink),
            );
            let response = ui
                .scope(|ui| {
                    let widgets = &mut ui.visuals_mut().widgets;
                    if pinned {
                        let fill = theme::with_alpha(theme::ACTIVE, 26);
                        let hover = theme::with_alpha(theme::ACTIVE, 40);
                        widgets.inactive.weak_bg_fill = fill;
                        widgets.inactive.bg_fill = fill;
                        widgets.inactive.bg_stroke =
                            Stroke::new(1.0_f32, theme::with_alpha(theme::ACTIVE, 110));
                        widgets.hovered.weak_bg_fill = hover;
                        widgets.hovered.bg_fill = hover;
                        widgets.hovered.bg_stroke = Stroke::new(1.0_f32, theme::ACTIVE);
                        widgets.active.weak_bg_fill = theme::with_alpha(theme::ACTIVE, 52);
                        widgets.active.bg_fill = theme::with_alpha(theme::ACTIVE, 52);
                        widgets.active.bg_stroke = Stroke::new(1.0_f32, theme::ACTIVE);
                    } else {
                        widgets.inactive.weak_bg_fill = theme::CANVAS;
                        widgets.inactive.bg_fill = theme::CANVAS;
                        widgets.inactive.bg_stroke = Stroke::new(1.0_f32, theme::HAIRLINE);
                        widgets.hovered.weak_bg_fill = theme::ROLL_OVER;
                        widgets.hovered.bg_fill = theme::ROLL_OVER;
                        widgets.hovered.bg_stroke =
                            Stroke::new(1.0_f32, theme::with_alpha(theme::ACTIVE, 120));
                        widgets.active.weak_bg_fill = theme::with_alpha(theme::ACTIVE, 26);
                        widgets.active.bg_fill = theme::with_alpha(theme::ACTIVE, 26);
                        widgets.active.bg_stroke = Stroke::new(1.0_f32, theme::ACTIVE);
                    }
                    ui.add(size.button(job).corner_radius(theme::metrics::RADIUS))
                })
                .inner
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            let dot_pos =
                response.rect.left_center() + egui::vec2(ui.spacing().button_padding.x + 4.0, 0.0);
            ui.painter().circle_filled(dot_pos, 3.2, dot);
            if response.has_focus() {
                theme::focus(ui.painter(), response.rect);
            }
            response
        }

        fn quiet_track_action(
            ui: &mut egui::Ui,
            label: &str,
            enabled: bool,
            destructive: bool,
        ) -> egui::Response {
            ui.scope(|ui| {
                let widgets = &mut ui.visuals_mut().widgets;
                widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
                widgets.inactive.bg_stroke = Stroke::NONE;
                widgets.hovered.weak_bg_fill = if destructive {
                    theme::ERROR_SURFACE
                } else {
                    theme::ROLL_OVER
                };
                widgets.hovered.bg_stroke = Stroke::NONE;
                widgets.active.weak_bg_fill = if destructive {
                    theme::with_alpha(theme::ERROR, 32)
                } else {
                    theme::SELECTION
                };
                widgets.active.bg_stroke = Stroke::NONE;
                let color = if !enabled {
                    theme::with_alpha(theme::MUTED, 110)
                } else if destructive {
                    theme::ERROR
                } else {
                    theme::MUTED
                };
                ui.add_enabled(
                    enabled,
                    theme::compact_button(
                        egui::RichText::new(label)
                            .size(theme::CAPTION_TEXT_SIZE)
                            .color(color),
                    ),
                )
            })
            .inner
        }

        let lang = crate::i18n::current(ctx);
        let focus_id = egui::Id::new(("custom-track-rename-focus", self.session_generation));
        let focus_rename = ctx.data_mut(|d| d.remove_temp::<u64>(focus_id));
        let screen = ctx.screen_rect();
        let manager_w = 352.0_f32.min((screen.width() - 16.0).max(220.0));
        let clamped_pos = Pos2::new(
            (anchor.x - manager_w)
                .clamp(screen.left() + 8.0, (screen.right() - manager_w - 8.0).max(screen.left() + 8.0)),
            anchor
                .y
                .clamp(screen.top() + 8.0, (screen.bottom() - 120.0).max(screen.top() + 8.0)),
        );
        let mut open = true;
        theme::surfaces::window(ctx, crate::i18n::t(lang, "Custom Tracks", "自定义轨道"))
            .open(&mut open)
            .resizable(false)
            .default_pos(clamped_pos)
            .default_width(manager_w)
            .show(ctx, |ui| {
                if self.custom_tracks.is_empty() {
                    egui::Frame::new()
                        .fill(theme::CANVAS)
                        .stroke(Stroke::new(1.0_f32, theme::HAIRLINE))
                        .corner_radius(8.0)
                        .inner_margin(egui::Margin::symmetric(12, 12))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width().max(1.0));
                            ui.label(
                                egui::RichText::new(crate::i18n::t(
                                    lang,
                                    "No custom tracks yet",
                                    "还没有自定义轨道",
                                ))
                                .size(theme::CAPTION_TEXT_SIZE)
                                .color(theme::MUTED),
                            );
                        });
                } else if self.track_scope != TrackScope::Overall {
                    egui::Frame::new()
                        .fill(theme::SELECTION)
                        .stroke(Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 90)))
                        .corner_radius(8.0)
                        .inner_margin(egui::Margin::symmetric(10, 5))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width().max(1.0));
                            ui.horizontal(|ui| {
                                theme::controls::compact_row(ui);
                                let focused = if lang.is_en() {
                                    format!("Focused: {}", self.track_scope_label())
                                } else {
                                    format!("当前聚焦：{}", self.track_scope_label())
                                };
                                ui.label(
                                    egui::RichText::new(focused)
                                        .size(theme::CAPTION_TEXT_SIZE)
                                        .color(theme::ACCENT_STRONG),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add(
                                                theme::compact_button(
                                                    egui::RichText::new(crate::i18n::t(
                                                        lang,
                                                        "Back to All",
                                                        "返回总体",
                                                    ))
                                                    .size(theme::CAPTION_TEXT_SIZE)
                                                    .color(theme::ACCENT_STRONG),
                                                )
                                                .frame(false),
                                            )
                                            .on_hover_text(crate::i18n::t(
                                                lang,
                                                "Clear track focus and return to overall view",
                                                "取消轨道聚焦，返回总体视图",
                                            ))
                                            .clicked()
                                        {
                                            self.set_scope(TrackScope::Overall);
                                            workbench_integration::invalidate(
                                                ui.ctx(),
                                                self.session_generation,
                                            );
                                            ui.ctx().request_repaint();
                                        }
                                    },
                                );
                            });
                        });
                    ui.add_space(6.0);
                }
                egui::ScrollArea::vertical()
                    .max_height(320.0)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        let tracks = self.custom_tracks.clone();
                        for (index, track) in tracks.iter().enumerate() {
                            ui.push_id((self.session_generation, track.id), |ui| {
                                let selected = self.track_scope == TrackScope::Custom(track.id);
                                let display_name = track.display_name();
                                let label = if track.visible {
                                    display_name.clone()
                                } else if lang.is_en() {
                                    format!("(Hidden) {display_name}")
                                } else {
                                    format!("（已隐藏）{display_name}")
                                };
                                let detail = packet_filter_ui::filter_label(&track.filter);
                                let hover = if detail.is_empty() || detail == display_name {
                                    display_name.clone()
                                } else {
                                    format!("{display_name}\n{detail}")
                                };
                                let hover = if selected {
                                    format!(
                                        "{hover}\n{}",
                                        crate::i18n::t(
                                            lang,
                                            "Click again to return to overall view",
                                            "再次点击返回总体视图",
                                        )
                                    )
                                } else {
                                    hover
                                };
                                let row_fill = if selected {
                                    theme::SELECTION
                                } else {
                                    theme::CANVAS
                                };
                                let row_stroke = if selected {
                                    Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 120))
                                } else {
                                    Stroke::new(1.0_f32, theme::HAIRLINE)
                                };
                                egui::Frame::new()
                                    .fill(row_fill)
                                    .stroke(row_stroke)
                                    .corner_radius(8.0)
                                    .inner_margin(egui::Margin::symmetric(10, 7))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width().max(1.0));
                                        let title_color = if selected {
                                            theme::ACCENT_STRONG
                                        } else if track.visible {
                                            theme::INK
                                        } else {
                                            theme::MUTED
                                        };
                                        let mut title_text = egui::RichText::new(&label)
                                            .size(theme::CONTROL_TEXT_SIZE)
                                            .color(title_color);
                                        if selected {
                                            title_text = title_text.strong();
                                        }
                                        let title_resp = ui
                                            .scope(|ui| {
                                                let widgets = &mut ui.visuals_mut().widgets;
                                                widgets.inactive.weak_bg_fill =
                                                    Color32::TRANSPARENT;
                                                widgets.inactive.bg_stroke = Stroke::NONE;
                                                widgets.hovered.weak_bg_fill = if selected {
                                                    theme::with_alpha(theme::ACCENT, 24)
                                                } else {
                                                    theme::PAPER
                                                };
                                                widgets.hovered.bg_stroke = Stroke::NONE;
                                                widgets.active.weak_bg_fill = theme::SELECTION;
                                                widgets.active.bg_stroke = Stroke::NONE;
                                                ui.add(
                                                    egui::Button::new(title_text)
                                                        .frame(true)
                                                        .corner_radius(6.0)
                                                        .truncate(),
                                                )
                                            })
                                            .inner
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .on_hover_text(hover);
                                        if title_resp.clicked() {
                                            if selected {
                                                self.set_scope(TrackScope::Overall);
                                                workbench_integration::invalidate(
                                                    ui.ctx(),
                                                    self.session_generation,
                                                );
                                            } else {
                                                self.choose_custom_track(track.id);
                                            }
                                            ui.ctx().request_repaint();
                                        }
                                        ui.add_space(4.0);
                                        ui.horizontal_wrapped(|ui| {
                                            ui.style_mut().wrap_mode =
                                                Some(egui::TextWrapMode::Extend);
                                            theme::controls::compact_row(ui);
                                            if theme::toggle_pill(
                                                ui,
                                                crate::i18n::t(lang, "Track", "轨道"),
                                                track.visible,
                                                Some(if track.visible {
                                                    theme::ACCENT
                                                } else {
                                                    theme::MUTED
                                                }),
                                                None,
                                            )
                                            .on_hover_text(crate::i18n::t(
                                                lang,
                                                "Show or hide this track in the timeline drawer",
                                                "在工作台时间轴显示或隐藏此对比轨道",
                                            ))
                                            .clicked()
                                            {
                                                self.set_custom_track_visible(
                                                    track.id,
                                                    !track.visible,
                                                );
                                            }
                                            if status_bar_toggle_pill(ui, track.pin_to_status_bar)
                                                .on_hover_text(crate::i18n::t(
                                                    lang,
                                                    "Monitor this rule live in the top menu bar",
                                                    "在顶部状态栏独立盯盘区实时监控此规则",
                                                ))
                                                .clicked()
                                            {
                                                self.set_custom_track_status_bar(
                                                    track.id,
                                                    !track.pin_to_status_bar,
                                                );
                                            }
                                            if quiet_track_action(ui, "↑", index > 0, false)
                                                .on_hover_text(crate::i18n::t(lang, "Move up", "上移"))
                                                .clicked()
                                            {
                                                self.move_custom_track(track.id, -1);
                                            }
                                            if quiet_track_action(
                                                ui,
                                                "↓",
                                                index + 1 < tracks.len(),
                                                false,
                                            )
                                            .on_hover_text(crate::i18n::t(lang, "Move down", "下移"))
                                            .clicked()
                                            {
                                                self.move_custom_track(track.id, 1);
                                            }
                                            if track.flow_key.is_none() {
                                                if let Some((name, filter)) =
                                                    packet_filter_ui::show_named(
                                                        ui,
                                                        crate::i18n::t(lang, "Edit", "编辑"),
                                                        track.custom_name.as_deref().unwrap_or(""),
                                                        &track.filter,
                                                    )
                                                {
                                                    self.update_custom_track(
                                                        track.id, name, filter,
                                                    );
                                                }
                                            }
                                            if quiet_track_action(
                                                ui,
                                                crate::i18n::t(lang, "Delete", "删除"),
                                                true,
                                                true,
                                            )
                                            .clicked()
                                            {
                                                self.delete_custom_track(track.id);
                                            }
                                        });
                                        if self.renaming_custom_track == Some(track.id) {
                                            ui.add_space(4.0);
                                            let draft_id = egui::Id::new((
                                                "custom-track-rename-draft",
                                                self.session_generation,
                                                track.id,
                                            ));
                                            let source_alias =
                                                track.custom_name.clone().unwrap_or_default();
                                            let mut draft = ui
                                                .ctx()
                                                .data(|d| {
                                                    d.get_temp::<(String, String)>(draft_id)
                                                })
                                                .filter(|(source, _)| *source == source_alias)
                                                .map(|(_, value)| value)
                                                .unwrap_or_else(|| source_alias.clone());
                                            let mut save_rename = false;
                                            let mut cancel_rename = false;
                                            ui.horizontal(|ui| {
                                                let edit = ui.add(
                                                    crate::theme::metrics::Size::Compact
                                                        .field(&mut draft)
                                                        .desired_width(172.0)
                                                        .hint_text(crate::i18n::t(
                                                            lang,
                                                            "Leave blank to name from filter",
                                                            "留空则按筛选条件自动命名",
                                                        )),
                                                );
                                                if focus_rename == Some(track.id) {
                                                    edit.request_focus();
                                                }
                                                let ime_active =
                                                    crate::theme::ime_composition_active(
                                                        ui.ctx(),
                                                        edit.id,
                                                    );
                                                if ime_active
                                                    && edit.lost_focus()
                                                    && ui.input(|i| {
                                                        i.key_pressed(egui::Key::Enter)
                                                            || i.key_pressed(egui::Key::Escape)
                                                    })
                                                {
                                                    edit.request_focus();
                                                }
                                                if !ime_active
                                                    && ui.memory(|m| m.had_focus_last_frame(edit.id))
                                                    && ui.input_mut(|i| {
                                                        i.consume_key(
                                                            egui::Modifiers::NONE,
                                                            egui::Key::Escape,
                                                        )
                                                    })
                                                {
                                                    cancel_rename = true;
                                                }
                                                if !ime_active
                                                    && edit.lost_focus()
                                                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                                {
                                                    save_rename = true;
                                                }
                                                if ui
                                                    .add(theme::compact_button(crate::i18n::t(
                                                        lang, "OK", "确定",
                                                    )))
                                                    .clicked()
                                                {
                                                    save_rename = true;
                                                }
                                            });
                                            if save_rename {
                                                self.rename_custom_track(track.id, &draft);
                                                self.renaming_custom_track = None;
                                                ui.ctx().data_mut(|d| {
                                                    d.remove_temp::<(String, String)>(draft_id);
                                                });
                                            } else if cancel_rename {
                                                self.renaming_custom_track = None;
                                                ui.ctx().data_mut(|d| {
                                                    d.remove_temp::<(String, String)>(draft_id);
                                                });
                                            } else {
                                                ui.ctx().data_mut(|d| {
                                                    d.insert_temp(draft_id, (source_alias, draft))
                                                });
                                            }
                                        }
                                        if let Some(key) = track.flow_key {
                                            ui.add_space(2.0);
                                            let readonly_caption = if lang.is_en() {
                                                format!(
                                                    "Connection rules read-only · Sec {} · Iface {} · {} · {} ↔ {}",
                                                    key.section,
                                                    key.interface,
                                                    key.protocol.label(),
                                                    key.a,
                                                    key.b
                                                )
                                            } else {
                                                format!(
                                                    "连接条件只读 · 段 {} · 接口 {} · {} · {} ↔ {}",
                                                    key.section,
                                                    key.interface,
                                                    key.protocol.label(),
                                                    key.a,
                                                    key.b
                                                )
                                            };
                                            theme::caption(ui, &readonly_caption);
                                        }
                                    });
                            });
                        }
                    });
            });
        self.show_custom_tracks = open;
        if !open {
            self.renaming_custom_track = None;
        }
    }

    fn session_track_visibility(&self, ctx: &egui::Context) -> (bool, bool) {
        let id = egui::Id::new(("session-track-visibility", self.session_generation));
        ctx.data_mut(|data| {
            if let Some(pair) = data.get_temp::<(bool, bool)>(id) {
                return pair;
            }
            let pair = data
                .get_temp::<WorkbenchPreferenceState>(egui::Id::new("workbench-preferences"))
                .map_or((true, true), |p| {
                    (p.value.auto_apps, p.value.auto_processes)
                });
            data.insert_temp(id, pair);
            pair
        })
    }

    #[cfg(test)]
    fn timeline_tracks(&mut self, ui: &mut egui::Ui) {
        self.timeline_tracks_with_height(ui, ui.available_height());
    }

    fn timeline_tracks_with_height(&mut self, ui: &mut egui::Ui, height: f32) {
        let lang = crate::i18n::current(ui.ctx());
        let (apps_enabled, processes_enabled) = self.session_track_visibility(ui.ctx());
        // Crisp hairline partition separating the primary timeline canvas from the Tier-2 multi-track drawer.
        ui.add_space(4.0);
        let (sep_rect, _) =
            ui.allocate_exact_size(egui::vec2(ui.available_width().max(0.0), 1.0), egui::Sense::hover());
        ui.painter().hline(
            sep_rect.x_range(),
            sep_rect.center().y,
            Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
        );
        ui.add_space(4.0);

        let supports_paged_tracks = self
            .viewport_provider
            .as_ref()
            .is_some_and(|v| v.supports_tracks())
            && (apps_enabled || processes_enabled);
        let custom_count = self.custom_tracks.len();
        let manage_label = crate::i18n::t(lang, "Tracks", "轨道管理");
        let create_label = crate::i18n::t(lang, "+ New Track", "＋ 新建轨道");
        let idle_label = crate::i18n::t(lang, "Show Idle", "显示空轨");
        let mut manager_anchor = ui.next_widget_position();

        let render_right_actions = |analyzer: &mut Self, ui: &mut egui::Ui, rtl: bool| -> Pos2 {
            let mut anchor = ui.next_widget_position();
            let draw_manage = |analyzer: &mut Self, ui: &mut egui::Ui, anchor: &mut Pos2| {
                let manager = ui
                    .add(theme::compact_button(manage_label))
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Manage custom tracks, ordering, visibility, and menu-bar pinning",
                        "管理自定义轨道、显示顺序与状态栏盯盘",
                    ));
                if custom_count > 0 {
                    ui.painter().circle_filled(
                        manager.rect.right_top() + egui::vec2(-3.5, 4.0),
                        2.3,
                        theme::ACCENT,
                    );
                }
                *anchor = manager.rect.right_bottom();
                if manager.clicked() {
                    analyzer.show_custom_tracks = true;
                }
            };
            let draw_create = |analyzer: &mut Self, ui: &mut egui::Ui| {
                if let Some((name, filter)) = ui
                    .push_id(("left-new-custom-track", analyzer.session_generation), |ui| {
                        packet_filter_ui::show_named(
                            ui,
                            create_label,
                            "",
                            &PacketFilterSet::default(),
                        )
                    })
                    .inner
                {
                    let id = analyzer.add_custom_track(name, filter);
                    analyzer.choose_custom_track(id);
                    ui.ctx().request_repaint();
                }
            };
            let draw_idle = |analyzer: &mut Self, ui: &mut egui::Ui| {
                if theme::toggle_pill(
                    ui,
                    idle_label,
                    analyzer.show_idle_tracks,
                    None,
                    None,
                )
                .on_hover_text(crate::i18n::t(
                    lang,
                    "Show or hide tracks with no traffic in the current time window",
                    "显示或隐藏当前视窗内暂无流量的空闲轨道",
                ))
                .clicked()
                {
                    analyzer.show_idle_tracks = !analyzer.show_idle_tracks;
                    analyzer.timeline_tracks_memo.filtered_key = None;
                    ui.ctx().request_repaint();
                }
            };
            if rtl {
                draw_manage(analyzer, ui, &mut anchor);
                draw_create(analyzer, ui);
                draw_idle(analyzer, ui);
            } else {
                draw_idle(analyzer, ui);
                draw_create(analyzer, ui);
                draw_manage(analyzer, ui, &mut anchor);
            }
            anchor
        };

        let single_row_budget = ui.available_width() >= 480.0;
        if single_row_budget {
            ui.allocate_ui_with_layout(
                egui::vec2(ui.available_width(), theme::COMPACT_HEIGHT),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    theme::controls::compact_row(ui);
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.label(
                        egui::RichText::new(crate::i18n::t(lang, "Lanes", "对比轨道"))
                            .size(12.0)
                            .color(theme::MUTED)
                            .strong(),
                    );
                    if supports_paged_tracks {
                        self.paged_lane_switch(ui, apps_enabled, processes_enabled);
                    } else if self.track_scope != TrackScope::Overall {
                        self.paged_scope_controls(ui);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        theme::controls::compact_row(ui);
                        ui.spacing_mut().item_spacing.x = 6.0;
                        manager_anchor = render_right_actions(self, ui, true);
                    });
                },
            );
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                theme::controls::compact_row(ui);
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(
                    egui::RichText::new(crate::i18n::t(lang, "Lanes", "对比轨道"))
                        .size(12.0)
                        .color(theme::MUTED)
                        .strong(),
                );
                if supports_paged_tracks {
                    self.paged_lane_switch(ui, apps_enabled, processes_enabled);
                } else if self.track_scope != TrackScope::Overall {
                    self.paged_scope_controls(ui);
                }
                manager_anchor = render_right_actions(self, ui, false);
            });
        }
        ui.add_space(2.0);
        self.show_custom_track_manager(ui.ctx(), manager_anchor);
        if self.viewport_provider.as_ref().is_some_and(|p| p.is_local()) {
            self.paged_timeline_tracks(ui,height,apps_enabled,processes_enabled);
            return;
        }
        let collapsing = !self.timeline_tracks_expanded && self.timeline_tracks_memo.animating;
        let pixel_bins = density_bins(
            (ui.available_width() - timeline_ui::track_gutter(ui.available_width())).max(1.0),
            ui.ctx().pixels_per_point(),
        );
        let grid = plot_ui::stable_grid(self.view, pixel_bins);
        let data_range = grid.range();
        let activity_range = track_activity_range(
            self.view,
            self.session.time_bounds(self.session.active_section),
        );
        if !collapsing || self.indexed_catalog.is_none() {
            IndexedCatalog::refresh(&mut self.indexed_catalog, &self.session);
        }
        let (catalog_section, catalog_revision) = {
            let catalog = self.indexed_catalog.as_ref().expect("catalog initialized");
            (catalog.section, catalog.revision)
        };
        if self.timeline_tracks_memo.generation != self.session_generation {
            self.timeline_tracks_memo.clear();
            self.timeline_tracks_memo.generation = self.session_generation;
        }
        let catalog_changed = !collapsing
            && (self.timeline_tracks_memo.section != catalog_section
                || self.timeline_tracks_memo.catalog_revision != catalog_revision
                || (apps_enabled && !self.timeline_tracks_memo.apps_registered));
        if catalog_changed {
            let keys = &self
                .indexed_catalog
                .as_ref()
                .expect("catalog initialized")
                .keys;
            let names_here = self.indexed_catalog.as_ref().unwrap().process_names.clone();
            if apps_enabled {
                for name in names_here.iter() {
                    if !self.timeline_tracks_memo.registry.contains_key(name) {
                        let id = u64::MAX - self.timeline_tracks_memo.registry.len() as u64;
                        let filter = PacketFilterSet::new(
                            FilterMode::All,
                            vec![FilterCondition {
                                relation: FilterRelation::Is,
                                predicate: FilterPredicate::ProcessName(name.clone()),
                            }],
                        )
                        .expect("nonempty process name");
                        self.session.set_custom_track(id, filter);
                        self.timeline_tracks_memo.registry.insert(name.clone(), id);
                    }
                }
            }
            let mut memberships =
                std::collections::BTreeMap::<String, Vec<Option<source::AppKey>>>::new();
            if apps_enabled {
                for key in keys
                    .iter()
                    .filter_map(Option::as_ref)
                    .filter(|key| !key.effective)
                {
                    if let Some(name) = key.name.as_ref().filter(|name| !name.trim().is_empty()) {
                        memberships
                            .entry(name.clone())
                            .or_default()
                            .push(Some(key.clone()));
                    }
                }
            }
            self.timeline_tracks_memo.section = catalog_section;
            self.timeline_tracks_memo.catalog_revision = catalog_revision;
            self.timeline_tracks_memo.apps_registered = apps_enabled;
            self.timeline_tracks_memo.names_here = names_here;
            self.timeline_tracks_memo.memberships = memberships;
            self.timeline_tracks_memo.filtered_key = None;
            self.timeline_tracks_memo.last_activity_refresh = None;
        }
        let selected_custom = match self.track_scope {
            TrackScope::Custom(id) => Some(id),
            _ => None,
        };
        let custom: Vec<_> = self
            .custom_tracks
            .iter()
            .filter(|track| track.visible)
            .filter(|track| {
                if collapsing {
                    return self.show_idle_tracks
                        || selected_custom == Some(track.id)
                        || self
                            .indexed_lanes
                            .iter()
                            .any(|lane| lane.scope == track.scope());
                }
                let ready = self.session.custom_track_ready(track.id);
                let activity = if ready {
                    activity_range.map(|range| {
                        self.session.track_view_count(
                            self.session.active_section,
                            &PageScope::Custom(track.id),
                            range.0,
                            range.1,
                        )
                    })
                } else {
                    None
                };
                show_track_for_view(
                    self.show_idle_tracks,
                    selected_custom == Some(track.id),
                    true,
                    activity,
                )
            })
            .collect();
        let raw_activity_bits = activity_range.map(|(a, b)| (a.to_bits(), b.to_bits()));
        let live_following = self.is_actively_streaming() && self.follow_live;
        let reuse_live_activity = live_following
            && self
                .timeline_tracks_memo
                .last_activity_refresh
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(180));
        let effective_activity_bits = if reuse_live_activity {
            self.timeline_tracks_memo
                .filtered_key
                .as_ref()
                .map_or(raw_activity_bits, |prev| prev.activity_range_bits)
        } else {
            raw_activity_bits
        };
        let filter_key = TimelineTracksFilterKey {
            activity_range_bits: effective_activity_bits,
            apps_enabled,
            processes_enabled,
            show_idle_tracks: self.show_idle_tracks,
            track_scope: self.track_scope.clone(),
        };
        if !collapsing && self.timeline_tracks_memo.filtered_key.as_ref() != Some(&filter_key) {
            let keys = &self
                .indexed_catalog
                .as_ref()
                .expect("catalog initialized")
                .keys;
            let selected_app = match &self.track_scope {
                TrackScope::App(key) => Some(key),
                _ => None,
            };
            let application_keys: Vec<_> = keys
                .iter()
                .filter(|_| processes_enabled)
                .filter(|key| {
                    key.as_ref()
                        .is_some_and(|key| !key.effective && key.pid.is_some())
                })
                .filter(|key| {
                    show_track_for_view(
                        self.show_idle_tracks,
                        selected_app.is_some_and(|selected| selected == *key),
                        false,
                        Some(activity_range.map_or(0, |range| {
                            self.session.track_view_count(
                                self.session.active_section,
                                &PageScope::Application((*key).clone()),
                                range.0,
                                range.1,
                            )
                        })),
                    )
                })
                .cloned()
                .collect();
            let name_groups: Vec<_> = if apps_enabled {
                self.timeline_tracks_memo
                    .registry
                    .iter()
                    .filter(|(name, _)| self.timeline_tracks_memo.names_here.contains(*name))
                    .filter_map(|(name, &id)| {
                        let active = matches!(&self.track_scope, TrackScope::RecordedName(selected, _) if *selected == id)
                            || matches!(&self.track_scope, TrackScope::App(Some(key)) if key.name.as_deref() == Some(name.as_str()));
                        let members = self
                            .timeline_tracks_memo
                            .memberships
                            .get(name)
                            .cloned()
                            .unwrap_or_default();
                        let count = Some(activity_range.map_or(0, |range| {
                            members
                                .iter()
                                .map(|key| {
                                    self.session.track_view_count(
                                        self.session.active_section,
                                        &PageScope::Application(key.clone()),
                                        range.0,
                                        range.1,
                                    )
                                })
                                .sum()
                        }));
                        show_track_for_view(self.show_idle_tracks, active, false, count)
                            .then_some((name.clone(), id, members))
                    })
                    .collect()
            } else {
                Vec::new()
            };
            let displayed_processes: std::collections::BTreeSet<_> =
                application_keys.iter().cloned().collect();
            self.timeline_tracks_memo.application_keys = application_keys;
            self.timeline_tracks_memo.name_groups = name_groups;
            self.timeline_tracks_memo.displayed_processes = displayed_processes;
            self.timeline_tracks_memo.filtered_key = Some(TimelineTracksFilterKey {
                activity_range_bits: raw_activity_bits,
                ..filter_key
            });
            self.timeline_tracks_memo.last_activity_refresh = Some(Instant::now());
        }
        let keys = &self
            .indexed_catalog
            .as_ref()
            .expect("catalog initialized")
            .keys;
        let registry = &self.timeline_tracks_memo.registry;
        let application_keys = &self.timeline_tracks_memo.application_keys;
        let name_groups = &self.timeline_tracks_memo.name_groups;
        let displayed_processes = &self.timeline_tracks_memo.displayed_processes;
        let reveal_track = self.reveal_custom_track.take();
        let mut layout_rows = Vec::new();
        layout_rows.extend(custom.iter().map(|track| TimelineTrackRow::Custom(track)));
        if apps_enabled {
            for (name, id, members) in name_groups {
                layout_rows.push(TimelineTrackRow::NameSummary(*id, name, members));
                let expanded = ui.ctx().data(|data| data.get_temp::<bool>(egui::Id::new(("recorded-name-expanded", self.session_generation, name)))).unwrap_or_else(|| matches!(&self.track_scope, TrackScope::App(Some(key)) if key.name.as_deref() == Some(name.as_str())));
                if expanded {
                    layout_rows.extend(
                        members
                            .iter()
                            .filter(|key| displayed_processes.contains(*key))
                            .map(TimelineTrackRow::Application),
                    );
                }
            }
        } else {
            layout_rows.extend(application_keys.iter().map(TimelineTrackRow::Application));
        }
        let mut track_action = None;
        let mut visible = Vec::new();
        let range = self.view;
        let nearest_range = (range.0, (range.1 + 1e-9).max(range.1.next_up()));
        let overlays = LaneOverlays {
            guides: self.selection.filter(|_| self.show_comparison_guides),
            follow_end: self.live_follow_endpoint(),
            support_start: self.timeline_support_start(),
            clock_origin: self.clock_origin(),
            preparing: false,
            has_expander: false,
            pinned_status_bar: false,
            tooltip: None,
        };
        let session = &self.session;
        let lanes = &mut self.indexed_lanes;
        let reveal_row = reveal_track.and_then(|id| {
            layout_rows.iter().position(|row| match row {
                TimelineTrackRow::Custom(track) => track.id == id,
                _ => false,
            })
        });
        ui.scope(|ui| {
            let scroll = &mut ui.style_mut().spacing.scroll;
            scroll.floating = true;
            scroll.floating_allocated_width = 0.0;
            let mut area = egui::ScrollArea::vertical()
                .id_salt(("timeline-tracks", self.session_generation))
                .max_height((height - 32.0).max(0.0))
                .min_scrolled_height(0.0)
                .auto_shrink([false, true]);
            if let Some(row) = reveal_row {
                area = area.vertical_scroll_offset(
                    row as f32 * (TRACK_ROW_HEIGHT + ui.spacing().item_spacing.y),
                );
            }
            area.show_rows(
                ui,
                TRACK_ROW_HEIGHT,
                layout_rows.len(),
                |ui, visible_rows| {
                    for row in visible_rows {
                        match &layout_rows[row] {
                            TimelineTrackRow::NameSummary(id, name, members) => {
                                let children = members.iter().filter(|key| displayed_processes.contains(*key)).count();
                                let expansion_id = egui::Id::new(("recorded-name-expanded", self.session_generation, *name));
                                let expanded = ui.ctx().data(|data| data.get_temp::<bool>(expansion_id)).unwrap_or_else(|| matches!(&self.track_scope, TrackScope::App(Some(key)) if key.name.as_deref() == Some(*name)));
                                let row_start = ui.next_widget_position();
                                draw_recorded_name_row(
                                    ui,
                                    session,
                                    lanes,
                                    *id,
                                    name,
                                    members,
                                    range,
                                    data_range,
                                    grid,
                                    self.selection,
                                    &self.track_scope,
                                    self.chart_style,
                                    LaneOverlays {
                                        has_expander: children > 0,
                                        ..overlays
                                    },
                                    nearest_range,
                                    &mut visible,
                                    &mut track_action,
                                );
                                if children > 0 {
                                    let button = Rect::from_min_size(row_start + egui::vec2(2.0, (TRACK_ROW_HEIGHT - 20.0) * 0.5), egui::vec2(20.0, 20.0));
                                    let response = ui.interact(button, expansion_id.with("button"), egui::Sense::click())
                                        .on_hover_text(format!("{}进程详情（{children} 个可见进程）", if expanded { "折叠" } else { "展开" }));
                                    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), if expanded { "折叠进程详情" } else { "展开进程详情" }));
                                    let mut icon = response.clone();
                                    icon.rect = Rect::from_center_size(button.center(), egui::vec2(9.0, 9.0));
                                    egui::collapsing_header::paint_default_icon(ui, if expanded { 1.0 } else { 0.0 }, &icon);
                                    if response.clicked() { ui.ctx().data_mut(|data| data.insert_temp(expansion_id, !expanded)); }
                                }
                            }
                            TimelineTrackRow::Custom(track) => {
                                let rule_tooltip = packet_filter_ui::filter_label(&track.filter);
                                let pinned_hint = crate::i18n::t(
                                    lang,
                                    "Pinned to menu bar monitor",
                                    "已开启顶部状态栏独立盯盘",
                                );
                                let filter_tooltip = if track.pin_to_status_bar {
                                    if rule_tooltip.is_empty() {
                                        pinned_hint.to_owned()
                                    } else {
                                        format!("{rule_tooltip}\n{pinned_hint}")
                                    }
                                } else {
                                    rule_tooltip
                                };
                                let custom_overlays = LaneOverlays {
                                    pinned_status_bar: track.pin_to_status_bar,
                                    tooltip: (!filter_tooltip.is_empty())
                                        .then_some(filter_tooltip.as_str()),
                                    ..overlays
                                };
                                draw_track_row(
                                    ui,
                                    session,
                                    lanes,
                                    track.scope(),
                                    track.lane_label(),
                                    TrackScope::Custom(track.id),
                                    !session.custom_track_ready(track.id),
                                    range,
                                    data_range,
                                    grid,
                                    self.selection,
                                    &self.track_scope,
                                    self.chart_style,
                                    custom_overlays,
                                    nearest_range,
                                    &mut visible,
                                    &mut track_action,
                                );
                            }
                            TimelineTrackRow::Application(key) => {
                                draw_track_row(
                                    ui,
                                    session,
                                    lanes,
                                    PageScope::Application((*key).clone()),
                                    key.as_ref().map_or_else(|| "进程未知".into(), app_key_name),
                                    TrackScope::App((*key).clone()),
                                    false,
                                    range,
                                    data_range,
                                    grid,
                                    self.selection,
                                    &self.track_scope,
                                    self.chart_style,
                                    overlays,
                                    nearest_range,
                                    &mut visible,
                                    &mut track_action,
                                );
                            }
                        }
                    }
                },
            );
        });
        if keys.is_empty() && custom.is_empty() && !self.session.packets.is_empty() {
            ui.label(
                egui::RichText::new("当前会话没有已归属的应用报文")
                    .small()
                    .weak(),
            );
        } else if !keys.is_empty() && application_keys.is_empty() && custom.is_empty() {
            ui.label(egui::RichText::new("视窗内没有活动轨道").small().weak());
        }
        if collapsing {
            self.apply_lane_action(ui, range, track_action);
            return;
        }
        self.indexed_lanes
            .retain(|lane| visible.contains(&lane.scope));
        let retained_idle_custom = self
            .custom_tracks
            .iter()
            .filter(|track| track.visible)
            .filter(|track| !custom.iter().any(|shown| shown.id == track.id))
            .filter(|track| self.session.custom_track_ready(track.id))
            .map(|track| track.id)
            .collect::<Vec<_>>();
        let demanded_visible_custom: Vec<u64> = visible
            .iter()
            .filter_map(|scope| {
                if let PageScope::Custom(id) = scope {
                    (!registry.values().any(|registered| registered == id)).then_some(*id)
                } else {
                    None
                }
            })
            .chain(retained_idle_custom)
            .collect();
        self.apply_lane_action(ui, range, track_action);
        let selected = match self.track_scope {
            TrackScope::Custom(id) | TrackScope::RecordedName(id, _) => Some(id),
            _ => None,
        };
        self.session
            .set_custom_track_demand(demanded_visible_custom.into_iter().chain(selected));
    }

    fn apply_lane_action(&mut self,ui:&egui::Ui,range:(f64,f64),track_action:Option<TrackAction>) {
        let bounds = self.viewport_provider.as_ref().filter(|p|p.is_local())
            .map(|p| (0.0,p.bounds.duration_seconds()))
            .or_else(||self.session.time_bounds(self.session.active_section));
        if let Some(action) = track_action {
            if let Some(menu_action) = action.menu_action {
                match menu_action {
                    CustomTrackMenuAction::EditConditions(id) => {
                        self.choose_custom_track(id);
                        self.switch_main_view(ui.ctx(), MainView::Topology);
                        self.execute_palette_command(
                            ui.ctx(),
                            command_palette::Command::SwitchToFilter,
                        );
                        workbench_integration::invalidate(ui.ctx(), self.session_generation);
                    }
                    CustomTrackMenuAction::Rename(id) => {
                        self.show_custom_tracks = true;
                        self.renaming_custom_track = Some(id);
                        ui.ctx().data_mut(|data| {
                            data.insert_temp(
                                egui::Id::new((
                                    "custom-track-rename-focus",
                                    self.session_generation,
                                )),
                                id,
                            );
                        });
                    }
                    CustomTrackMenuAction::Hide(id) => {
                        self.set_custom_track_visible(id, false);
                    }
                    CustomTrackMenuAction::Delete(id) => {
                        self.delete_custom_track(id);
                    }
                }
                ui.ctx().request_repaint();
            }
            let previous_view = self.view;
            if let Some(gesture) = action.gesture {
                self.note_timeline_navigation(ui.ctx());
                self.apply_detail_gesture(gesture);
            }
            let prior_selection = self.selection;
            let prior_scope = self.track_scope.clone();
            if let Some(start) = action.drag_start {
                self.follow_live = false;
                self.live_frame = None;
                self.set_scope(action.scope);
                self.track_drag_start = bounds.map(|(first,last)|start.clamp(first,last));
                self.track_drag_projection = self.track_drag_start.map(|_| range);
            } else if action.clicked {
                let target_scope = if self.track_scope == action.scope
                    && self.track_scope != TrackScope::Overall
                {
                    TrackScope::Overall
                } else {
                    action.scope
                };
                self.set_scope(target_scope);
            }
            let scope_changed = self.track_scope != prior_scope;
            let pointer_moved = ui.input(|input| input.pointer.delta() != Vec2::ZERO);
            if let (Some(start), Some(end), true) = (
                self.track_drag_start,
                action.drag_time,
                action.drag_start.is_some() || pointer_moved,
            ) {
                if let Some((first, last)) = bounds {
                    let start = start.clamp(first, last);
                    let end = self.track_drag_projection.map_or(end, |projection| {
                        let fraction = (end - range.0) / (range.1 - range.0);
                        projection.0 + fraction * (projection.1 - projection.0)
                    });
                    let end = end.clamp(first, last);
                    self.selection = Some((start.min(end), start.max(end)));
                }
            }
            if action.drag_finished && self.track_drag_start.take().is_some() {
                self.track_drag_projection = None;
                self.rebuild_filter();
            }
            if let Some(click) = action.paged_hit {
                self.request_local_timeline_jump(ui.ctx(),click);
            }
            if let Some(index) = action.frame {
                self.activate_frame(index);
            }
            if scope_changed || self.selection != prior_selection || self.view != previous_view {
                // The main plot and other lanes may already have painted.
                ui.ctx().request_repaint();
            }
        }
        // A virtualized lane can leave the viewport before seeing the release.
        if !ui.input(|input| input.pointer.primary_down()) && self.track_drag_start.take().is_some()
        {
            self.track_drag_projection = None;
            self.rebuild_filter();
        }
    }
    fn open_evidence_bundle(&mut self, path: PathBuf) {
        if self.capture_save.is_some() {
            return;
        }
        match journey::open_bundle(&path) {
            Ok((session, journey)) => {
                self.load_source(session, "已打开证据包".into(), ViewedSource::Evidence(path));
                self.journey = Some(journey);
                self.link_cache = None;
                self.journey_finder.reset();
            }
            Err(error) => self.report_file_issue_with_guidance(
                "无法打开证据包",
                &path,
                error,
                Some("请检查文件是否可读，并选择完整的证据包重试。"),
            ),
        }
    }

    fn diagnostic_tools(&mut self, ui: &mut egui::Ui) {
        ui.label(
            egui::RichText::new("证据文件")
                .size(theme::CAPTION_TEXT_SIZE)
                .color(theme::MUTED)
                .strong(),
        );
        ui.horizontal_wrapped(|ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            if ui
                .add_enabled(
                    self.capture_save.is_none(),
                    theme::control_button("打开证据包…"),
                )
                .clicked()
            {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    self.open_evidence_bundle(path);
                }
            }
            if let Some(journey) = &self.journey {
                if ui
                    .add_enabled(
                        matches!(self.session.format(), "pcapng" | "live"),
                        theme::control_button("保存证据包…"),
                    )
                    .on_hover_text("保存 PCAPNG 与应用事件；不会覆盖已有文件")
                    .clicked()
                {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("journey.pab")
                        .save_file()
                    {
                        match journey::save_bundle_new(&self.session, journey, &path) {
                            Ok(()) => self.status = format!("已保存证据包 {}", path.display()),
                            Err(error) => self.report_file_issue("证据包保存失败", &path, error),
                        }
                    }
                }
            }
            if ui.add(theme::control_button("打开 Retis 报告…")).clicked() {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    match journey::load_retis_report(&path) {
                        Ok(report) => {
                            self.retis = Some(report);
                            self.inspector_tab = InspectorTab::Retis;
                            self.status = format!("已打开 Retis 报告 {}", path.display());
                        }
                        Err(error) => self.report_file_issue("报告打开失败", &path, error),
                    }
                }
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            if ui
                .add_enabled(self.journey_rx.is_none(), theme::control_button("运行本机演示"))
                .clicked()
            {
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                let wake = ui.ctx().clone();
                std::thread::spawn(move || {
                    let reply = WakeOnWorkerExit {
                        sender: Some(tx),
                        wake,
                    };
                    let _ = reply.sender.as_ref().unwrap().send(journey::run());
                });
                self.journey_rx = Some(rx);
                self.status = "正在运行本机链路演示…".into();
            }
            if ui.add(theme::control_button("打开应用事件…")).clicked() {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    match journey::Journey::open(&path) {
                        Ok(journey) => {
                            self.journey = Some(journey);
                            self.link_cache = None;
                            self.journey_finder.reset();
                            self.status = format!("已打开应用事件 {}", path.display());
                        }
                        Err(error) => self.report_file_issue("应用事件打开失败", &path, error),
                    }
                }
            }
            if let Some(journey) = &self.journey {
                if ui.add(theme::control_button("保存应用事件…")).clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("journey.paj")
                        .save_file()
                    {
                        match journey.save_new(&path) {
                            Ok(()) => self.status = format!("已保存应用事件 {}", path.display()),
                            Err(error) => self.report_file_issue("应用事件保存失败", &path, error),
                        }
                    }
                }
            }
        });
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new("采集诊断")
                .size(theme::CAPTION_TEXT_SIZE)
                .color(theme::MUTED)
                .strong(),
        );
        if ui
            .add(theme::control_button("复制采集诊断"))
            .on_hover_text("复制采集来源、时钟与报文统计")
            .clicked()
        {
            ui.ctx().copy_text(self.session.provenance());
            self.status = "已复制采集诊断".into();
        }
        if let Some(report) = &self.retis {
            ui.label(format!("报告标识 {}", report.nonce));
        }
        if let Some(meta) = self.session.capture_source() {
            ui.label(format!("采集后端 {}", meta.backend));
            if let Some(clock) = &meta.clock {
                ui.label(format!("采集时钟 {clock}"));
            }
        }
        if let Some(path) = self.session.indexed_cache_path() {
            ui.label(format!(
                "已写入索引的报文：{} 条",
                self.session.indexed_durable_frames()
            ));
            if ui
                .add(theme::control_button("复制索引缓存路径"))
                .on_hover_text("恢复已写入的报文时使用")
                .clicked()
            {
                ui.ctx().copy_text(path.to_string_lossy().into_owned());
                self.status = "已复制索引缓存路径".into();
            }
        }
    }

    fn observed_report(&self) -> Option<&journey::RetisReport> {
        self.retis.as_ref().filter(|r| {
            !r.cases.is_empty()
                || r.capture_reported_lost.is_some()
                || r.kernel_reported_lost.is_some()
        })
    }

    fn evidence_section(&mut self, ui: &mut egui::Ui) {
        let events = self.journey.as_ref().map_or(0, |j| j.events.len());
        let report = self.observed_report();
        let title = match (events, report) {
            (0, None) => return,
            (n, None) => format!("应用事件 · {n} 条"),
            (0, Some(r)) if r.cases.is_empty() => "内核报告 · 丢包统计".to_owned(),
            (0, Some(r)) => format!("内核报告 · {} 项", r.cases.len()),
            (n, Some(_)) => format!("应用事件 {n} 条 · 内核报告"),
        };
        theme::section(ui, title)
            .id_salt(("local-evidence", self.session_generation))
            .show(ui, |ui| {
                self.journey_lane(ui);
                if self.observed_report().is_some() {
                    self.retis_lane(ui);
                    if ui.link("查看内核报告").clicked() {
                        self.inspector_tab = InspectorTab::Retis;
                        self.drawer_open = true;
                        self.drawer_dismissal.frame_activated = true;
                    }
                }
                if let Some(journey) = &self.journey {
                    ui.label(
                        egui::RichText::new(
                            "应用事件来自本机进程；报文链接要求标记和端口唯一匹配。",
                        )
                        .small()
                        .weak(),
                    );
                    for event in &journey.events {
                        let time = i128::try_from(event.unix_ns)
                            .ok()
                            .and_then(|t| capture_clock::format_local(Some(t), 6, true))
                            .unwrap_or_else(|| "时间未知".into());
                        ui.label(format!("{} · PID {} · {time}", event.source, event.pid));
                    }
                    if ui
                        .add(theme::control_button("匹配抓包证据"))
                        .on_hover_text("按端口与唯一标记搜索原始报文；大型会话可能需要一些时间")
                        .clicked()
                    {
                        self.journey_finder.reset();
                        self.link_cache = Some((
                            self.session.packets.len(),
                            self.journey_finder.update(journey, &self.session),
                        ));
                    }
                    if let Some((count, links)) = &self.link_cache {
                        if *count != self.session.packets.len() {
                            ui.label("捕获数据已增加；请重新匹配。");
                        }
                        for (hop, link) in links.iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.label(if hop == 0 {
                                    "Worker → service A"
                                } else {
                                    "Service A → service B"
                                });
                                match link {
                                    journey::PacketLink::Unique(index) => {
                                        if ui
                                            .add_enabled(
                                                *count == self.session.packets.len(),
                                                egui::Link::new(format!("报文 {}", index + 1)),
                                            )
                                            .clicked()
                                        {
                                            self.selected = Some(*index);
                                            self.packet_from_analysis = false;
                                            self.selected_field = None;
                                            self.inspector_tab = InspectorTab::Packet;
                                            self.drawer_open = true;
                                            self.drawer_dismissal.frame_activated = true;
                                        }
                                    }
                                    journey::PacketLink::Missing => {
                                        ui.label("未找到匹配报文");
                                    }
                                    journey::PacketLink::Unavailable(reason) => {
                                        ui.label(format!("无法匹配：{reason}"));
                                    }
                                    journey::PacketLink::Ambiguous(n) => {
                                        ui.label(format!("{n} 条候选，无法唯一匹配"));
                                    }
                                }
                            });
                        }
                    }
                }
            });
    }

    fn journey_lane(&mut self, ui: &mut egui::Ui) {
        let Some(journey) = &self.journey else { return };
        if journey.events.is_empty() {
            return;
        }
        ui.label(
            egui::RichText::new("应用事件 · 独立系统时钟（未与抓包时间轴对齐）")
                .small()
                .weak(),
        );
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 48.0), Sense::click());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 4.0, TIMELINE_BG);
        let left = rect.left() + 96.0_f32.min(rect.width() * 0.2);
        let width = (rect.right() - left - 8.0).max(1.0);
        let min = journey.events.iter().map(|e| e.unix_ns).min().unwrap();
        let max = journey.events.iter().map(|e| e.unix_ns).max().unwrap();
        let span = (max - min).max(1);
        painter.line_segment(
            [
                Pos2::new(left, rect.center().y),
                Pos2::new(left + width, rect.center().y),
            ],
            Stroke::new(1.0_f32, Color32::LIGHT_GRAY),
        );
        for (i, event) in journey.events.iter().enumerate() {
            let x = left + (event.unix_ns.saturating_sub(min) as f64 / span as f64) as f32 * width;
            let y = rect.center().y + if i % 2 == 0 { -5.0 } else { 5.0 };
            let hit = Rect::from_center_size(Pos2::new(x, y), Vec2::splat(14.0));
            let r = ui.interact(hit, ui.id().with(("journey-event", i)), Sense::click());
            painter.circle_filled(
                Pos2::new(x, y),
                if self.selected_journey_event == Some(i) {
                    5.0
                } else {
                    3.5
                },
                if i < 3 { TEAL } else { OCHRE },
            );
            if r.clicked() {
                self.selected_journey_event = Some(i);
                self.inspector_tab = InspectorTab::Journey;
                self.drawer_open = true;
                self.drawer_dismissal.frame_activated = true;
            }
            r.on_hover_text(format!(
                "{} · PID {} · {} ns",
                event.source, event.pid, event.unix_ns
            ));
        }
        response.on_hover_text(format!(
            "从首个事件起经过 {:.3} ms；与抓包无时间关联",
            span as f64 / 1_000_000.0
        ));
    }
    fn retis_lane(&mut self, ui: &mut egui::Ui) {
        let Some(report) = &self.retis else { return };
        let timestamps: Vec<u64> = report
            .cases
            .iter()
            .flat_map(|case| case.events.iter().filter_map(|e| e.kernel_timestamp_ns))
            .collect();
        ui.label(
            egui::RichText::new(format!(
                "Retis 报告 · {}（来源自报） · 独立内核时钟",
                report.mode
            ))
            .small()
            .weak(),
        );
        if timestamps.is_empty() {
            ui.label("报告没有可用的内核时间。");
            return;
        }
        let min = *timestamps.iter().min().unwrap();
        let max = *timestamps.iter().max().unwrap();
        let duration = max.saturating_sub(min).max(1);
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::click());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 4.0, TIMELINE_BG);
        let left = rect.left() + 96.0_f32.min(rect.width() * 0.2);
        let width = (rect.right() - left - 8.0).max(1.0);
        painter.line_segment(
            [
                Pos2::new(left, rect.center().y),
                Pos2::new(left + width, rect.center().y),
            ],
            Stroke::new(1.0_f32, Color32::LIGHT_GRAY),
        );
        for timestamp in timestamps {
            let x = left + (timestamp.saturating_sub(min) as f64 / duration as f64) as f32 * width;
            painter.circle_filled(Pos2::new(x, rect.center().y), 2.5, GRAPHITE);
        }
        if response.clicked() {
            self.inspector_tab = InspectorTab::Retis;
            self.drawer_open = true;
            self.drawer_dismissal.frame_activated = true;
        }
        response.on_hover_text("报告内的内核时间；没有与抓包或应用事件对齐");
    }
}

// Quantize all adjacent edges from the same continuous coordinate system.
fn pixel_edge(value: f32, pixels_per_point: f32) -> f32 {
    (value * pixels_per_point).round() / pixels_per_point
}
fn pixel_floor(value: f32, pixels_per_point: f32) -> f32 {
    (value * pixels_per_point).floor() / pixels_per_point
}
fn density_bins(width: f32, pixels_per_point: f32) -> usize {
    ((width.max(0.0) * pixels_per_point / 6.0).floor() as usize).clamp(1, 440)
}

fn with_alpha(color: Color32, alpha: u8) -> Color32 {
    theme::with_alpha(color, alpha)
}
#[cfg(test)]
fn add_chart_band(
    mesh: &mut egui::epaint::Mesh,
    rect: Rect,
    color: Color32,
    pixels_per_point: f32,
) {
    if rect.width() <= 0.0 || rect.height() <= 0.0 {
        return;
    }
    let contour_bottom = (rect.top() + 1.0 / pixels_per_point).min(rect.bottom());
    mesh.add_colored_rect(
        Rect::from_min_max(rect.min, Pos2::new(rect.right(), contour_bottom)),
        with_alpha(color, 180),
    );
    if contour_bottom < rect.bottom() {
        mesh.add_colored_rect(
            Rect::from_min_max(Pos2::new(rect.left(), contour_bottom), rect.max),
            with_alpha(color, 70),
        );
    }
}

fn span_to_zoom_t(span: f64, min_span: f64, max_span: f64) -> f64 {
    let min_span = min_span.max(navigation::MIN_SPAN);
    let max_span = max_span.max(min_span);
    if max_span <= min_span * (1.0 + 1e-9) {
        return 0.0;
    }
    let clamped = span.clamp(min_span, max_span);
    let log_min = min_span.ln();
    let log_max = max_span.ln();
    ((log_max - clamped.ln()) / (log_max - log_min)).clamp(0.0, 1.0)
}

fn zoom_t_to_span(t: f64, min_span: f64, max_span: f64) -> f64 {
    let min_span = min_span.max(navigation::MIN_SPAN);
    let max_span = max_span.max(min_span);
    if max_span <= min_span * (1.0 + 1e-9) {
        return max_span;
    }
    let t = t.clamp(0.0, 1.0);
    let log_min = min_span.ln();
    let log_max = max_span.ln();
    (log_max - t * (log_max - log_min))
        .exp()
        .clamp(min_span, max_span)
}

fn parse_duration_seconds(input: &str) -> Option<f64> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut num_end = 0;
    let mut dot_seen = false;
    for (idx, ch) in trimmed.char_indices() {
        if ch.is_ascii_digit() {
            num_end = idx + ch.len_utf8();
        } else if ch == '.' && !dot_seen {
            dot_seen = true;
            num_end = idx + 1;
        } else {
            break;
        }
    }
    if num_end == 0 {
        return None;
    }
    let value: f64 = trimmed[..num_end].parse().ok()?;
    if !value.is_finite() || value <= 0.0 {
        return None;
    }
    let unit = trimmed[num_end..].trim().to_ascii_lowercase();
    let scale = match unit.as_str() {
        "" | "s" | "sec" | "secs" | "second" | "seconds" | "秒" => 1.0,
        "ms" | "msec" | "millis" | "毫秒" => 1e-3,
        "us" | "µs" | "μs" | "usec" | "微秒" => 1e-6,
        "m" | "min" | "mins" | "minute" | "minutes" | "分" | "分钟" => 60.0,
        "h" | "hr" | "hrs" | "hour" | "hours" | "时" | "小时" => 3600.0,
        _ => return None,
    };
    let seconds = value * scale;
    (seconds.is_finite() && seconds > 0.0).then_some(seconds)
}

fn format_duration_editable(seconds: f64) -> String {
    if seconds < 1.0 {
        format!("{:.0}ms", seconds * 1000.0)
    } else if seconds < 60.0 {
        format!("{seconds:.1}s")
    } else if seconds < 3600.0 {
        format!("{:.1}m", seconds / 60.0)
    } else {
        format!("{:.1}h", seconds / 3600.0)
    }
}

fn format_duration(seconds: f64) -> String {
    format_duration_localized(crate::i18n::Language::ZhCn, seconds)
}

fn format_duration_localized(lang: crate::i18n::Language, seconds: f64) -> String {
    if lang.is_en() {
        if seconds < 1.0 {
            format!("{:.0} ms", seconds * 1000.0)
        } else if seconds < 60.0 {
            format!("{seconds:.1} s")
        } else if seconds < 3600.0 {
            format!("{:.1} m", seconds / 60.0)
        } else {
            format!("{:.1} h", seconds / 3600.0)
        }
    } else if seconds < 1.0 {
        format!("{:.0} 毫秒", seconds * 1000.0)
    } else if seconds < 60.0 {
        format!("{seconds:.1} 秒")
    } else if seconds < 3600.0 {
        format!("{:.1} 分", seconds / 60.0)
    } else {
        format!("{:.1} 小时", seconds / 3600.0)
    }
}

fn condition_or_bucket(predicate: &FilterPredicate) -> Option<u8> {
    use protocol_analyzer_paged_history::membership::Group;
    use source::AddressDirection;
    match predicate {
        FilterPredicate::ProcessName(_) => Some(1),
        FilterPredicate::ProcessId(_) => Some(2),
        FilterPredicate::Protocol(_) => Some(3),
        FilterPredicate::Direction(_) => Some(4),
        FilterPredicate::CapturedLength(_) => Some(5),
        FilterPredicate::Interface { .. } => Some(6),
        FilterPredicate::LinkType(_) => Some(7),
        FilterPredicate::Truncated(_) => Some(8),
        FilterPredicate::Address {
            direction: AddressDirection::Source,
            ..
        } => Some(10),
        FilterPredicate::Address {
            direction: AddressDirection::Destination,
            ..
        } => Some(11),
        FilterPredicate::Address {
            direction: AddressDirection::Either,
            ..
        } => Some(12),
        FilterPredicate::Port {
            direction: AddressDirection::Source,
            ..
        } => Some(20),
        FilterPredicate::Port {
            direction: AddressDirection::Destination,
            ..
        } => Some(21),
        FilterPredicate::Port {
            direction: AddressDirection::Either,
            ..
        } => Some(22),
        FilterPredicate::Projected(group) => match group {
            Group::Application(_) | Group::First(_) | Group::MissingFirst => Some(30),
            Group::Second(_) | Group::Pair(..) | Group::MissingSecond => Some(31),
            Group::Protocol(_) => Some(32),
        },
        _ => None,
    }
}

fn flip_condition_to_positive(condition: FilterCondition) -> FilterCondition {
    if let Some(excl) = source::packet_filter::TopologyExclusion::from_condition(&condition) {
        return match excl {
            source::packet_filter::TopologyExclusion::Process(Some(name)) => FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::ProcessName(name.to_owned()),
            },
            source::packet_filter::TopologyExclusion::Process(None) => FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Application(None),
            },
            source::packet_filter::TopologyExclusion::Host(ip) => FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Address {
                    direction: source::AddressDirection::Either,
                    matcher: source::AddressMatcher::Exact(source::Address::Ip(ip)),
                },
            },
            pair @ source::packet_filter::TopologyExclusion::Pair(..) => pair.selected(),
        };
    }
    FilterCondition {
        relation: FilterRelation::Is,
        predicate: condition.predicate,
    }
}

fn invert_packet_filter_selection(filter: &PacketFilterSet) -> PacketFilterSet {
    let mut positives: Vec<FilterCondition> = Vec::new();
    let mut negatives: Vec<FilterCondition> = Vec::new();
    for condition in filter.groups().flatten().flatten() {
        match condition.relation {
            FilterRelation::Is => {
                if !positives.contains(&condition) {
                    positives.push(condition);
                }
            }
            FilterRelation::IsNot => {
                if !negatives.contains(&condition) {
                    negatives.push(condition);
                }
            }
        }
    }
    let mut result = PacketFilterSet::default();
    if !positives.is_empty() {
        // De Morgan's Law: excluding positive selections (e.g. A OR B) intersects
        // each as `!=` (NOT A AND NOT B), while preserving any existing exclusions.
        for existing in negatives {
            if let Ok(term) = PacketFilterSet::new(FilterMode::All, vec![existing]) {
                result = result.intersect(&term);
            }
        }
        for positive in positives {
            let negated = FilterCondition {
                relation: FilterRelation::IsNot,
                predicate: positive.predicate,
            };
            if !result
                .groups()
                .flatten()
                .flatten()
                .any(|existing| existing == negated)
            {
                if let Ok(term) = PacketFilterSet::new(FilterMode::All, vec![negated]) {
                    result = result.intersect(&term);
                }
            }
        }
        return result;
    }
    // All active terms are already exclusions (`!=`): flip back to positive (`=`),
    // reuniting same-axis terms with OR so `App != A AND App != B` restores `App == A OR App == B`.
    let mut buckets: Vec<(Option<u8>, Vec<FilterCondition>)> = Vec::new();
    for negative in negatives {
        let positive = flip_condition_to_positive(negative);
        let bucket = condition_or_bucket(&positive.predicate);
        if let Some(key) = bucket {
            if let Some((_, list)) = buckets.iter_mut().find(|(k, _)| *k == Some(key)) {
                if !list.contains(&positive) {
                    list.push(positive);
                }
                continue;
            }
        }
        buckets.push((bucket, vec![positive]));
    }
    for (_, conditions) in buckets {
        let mode = if conditions.len() > 1 {
            FilterMode::Any
        } else {
            FilterMode::All
        };
        if let Ok(group) = PacketFilterSet::new(mode, conditions) {
            result = result.intersect(&group);
        }
    }
    result
}

fn parse_quick_search_filter(input: &str) -> PacketFilterSet {
    let any_port = |port: u16| FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Port {
            direction: source::AddressDirection::Either,
            range: port..=port,
        },
    };
    let proto_cond = |name: &str| FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol(name.to_owned()),
    };
    let mut conditions = Vec::new();
    let mut extra_groups: Vec<PacketFilterSet> = Vec::new();
    for token in input.split_whitespace() {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Some(rest) = token.strip_prefix(':') {
            if let Some((a, b)) = rest.split_once('-') {
                if let (Ok(start), Ok(end)) = (a.parse::<u16>(), b.parse::<u16>()) {
                    if start <= end {
                        conditions.push(FilterCondition {
                            relation: FilterRelation::Is,
                            predicate: FilterPredicate::Port {
                                direction: source::AddressDirection::Either,
                                range: start..=end,
                            },
                        });
                        continue;
                    }
                }
            } else if let Ok(port) = rest.parse::<u16>() {
                conditions.push(any_port(port));
                continue;
            }
        }
        let lower = token.to_ascii_lowercase();
        match lower.as_str() {
            "tcp" => {
                conditions.push(proto_cond("TCP"));
                continue;
            }
            "udp" => {
                conditions.push(proto_cond("UDP"));
                continue;
            }
            "icmp" => {
                conditions.push(proto_cond("ICMP"));
                continue;
            }
            "icmpv6" => {
                conditions.push(proto_cond("ICMPv6"));
                continue;
            }
            "arp" => {
                conditions.push(proto_cond("ARP"));
                continue;
            }
            "dns" => {
                if let Ok(group) = PacketFilterSet::from_rows(vec![
                    vec![any_port(53)],
                    vec![any_port(5353)],
                    vec![proto_cond("DNS")],
                ]) {
                    extra_groups.push(group);
                }
                continue;
            }
            "http" => {
                if let Ok(group) = PacketFilterSet::from_rows(vec![
                    vec![any_port(80)],
                    vec![any_port(8080)],
                    vec![proto_cond("HTTP")],
                ]) {
                    extra_groups.push(group);
                }
                continue;
            }
            "tls" | "https" => {
                if let Ok(group) =
                    PacketFilterSet::from_rows(vec![vec![any_port(443)], vec![proto_cond("TLS")]])
                {
                    extra_groups.push(group);
                }
                continue;
            }
            "quic" => {
                if let Ok(group) = PacketFilterSet::from_rows(vec![
                    vec![proto_cond("UDP"), any_port(443)],
                    vec![proto_cond("UDP"), any_port(8443)],
                    vec![proto_cond("QUIC")],
                ]) {
                    extra_groups.push(group);
                }
                continue;
            }
            "dhcp" => {
                if let Ok(group) = PacketFilterSet::from_rows(vec![
                    vec![proto_cond("UDP"), any_port(67)],
                    vec![proto_cond("UDP"), any_port(68)],
                    vec![proto_cond("DHCP")],
                ]) {
                    extra_groups.push(group);
                }
                continue;
            }
            _ => {}
        }
        if let Ok(socket) = token.parse::<std::net::SocketAddr>() {
            conditions.push(FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Address {
                    direction: source::AddressDirection::Either,
                    matcher: source::AddressMatcher::Exact(source::Address::Ip(socket.ip())),
                },
            });
            conditions.push(any_port(socket.port()));
            continue;
        }
        if let Ok(matcher) = token.parse::<source::AddressMatcher>() {
            conditions.push(FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Address {
                    direction: source::AddressDirection::Either,
                    matcher,
                },
            });
            continue;
        }
        conditions.push(FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::TextContains(token.to_owned()),
        });
    }
    let mut filter = PacketFilterSet::new(FilterMode::All, conditions).unwrap_or_default();
    for group in extra_groups {
        filter = filter.intersect(&group);
    }
    filter
}

fn byte_in_field(index: usize, field: Option<(usize, usize)>) -> bool {
    field.is_some_and(|(start, len)| index >= start && index < start.saturating_add(len))
}
fn printable_ascii(byte: u8) -> char {
    if (0x20..=0x7e).contains(&byte) {
        byte as char
    } else {
        '.'
    }
}
/// Draw the matching rate on the same clock and logarithmic scale as the
/// existing density chart. A pending indexed query is never shown as zero.
#[cfg(test)]
fn paint_filter_overlay(
    ui: &egui::Ui,
    session: &Session,
    query: &FrameQuery,
    row: Rect,
    range: (f64, f64),
    selection: Option<(f64, f64)>,
    ruler: f32,
    replay: Option<IndexedReplay>,
) {
    if query.filter.is_empty() {
        return;
    }
    let left = row.left() + timeline_ui::track_gutter(row.width());
    let chart = Rect::from_min_max(Pos2::new(left, row.top() + ruler), row.max);
    if chart.width() <= 1.0 || chart.height() <= 1.0 {
        return;
    }
    let start = selection.map_or(range.0, |(a, b)| range.0.max(a.min(b)));
    let end = selection.map_or(range.1.next_up(), |(a, b)| range.1.next_up().min(a.max(b)));
    if end <= start || session.should_prepare_frame_query(query, start, end) {
        return;
    }
    let grid = plot_ui::stable_grid(
        range,
        density_bins(chart.width(), ui.ctx().pixels_per_point()),
    );
    let counts = session.with_frame_range(query, start, end, |items| {
        let items = if let Some(replay) = replay {
            items.through(replay.playhead, replay.cursor)
        } else {
            items
        };
        (0..grid.bins)
            .map(|i| items.lower_bound(grid.edge(i + 1)) - items.lower_bound(grid.edge(i)))
            .collect::<Vec<_>>()
    });
    let span = (range.1 - range.0).max(1e-9);
    let points: Vec<_> = counts
        .iter()
        .enumerate()
        .map(|(i, &count)| {
            let time = (grid.edge(i) + grid.edge(i + 1)) * 0.5;
            let x = chart.left() + ((time - range.0) / span) as f32 * chart.width();
            let y = chart.bottom() - plot_ui::rate_height(count as f64 / grid.step, chart.height());
            Pos2::new(x, y)
        })
        .collect();
    let painter = ui.painter().with_clip_rect(ui.clip_rect().intersect(chart));
    if points.len() > 1 {
        painter.add(egui::Shape::line(
            points,
            Stroke::new(1.5_f32, Color32::from_rgb(177, 48, 109)),
        ));
    }
    painter.text(
        chart.right_top() + egui::vec2(-4.0, 2.0),
        egui::Align2::RIGHT_TOP,
        "筛选匹配",
        egui::FontId::proportional(10.0),
        Color32::from_rgb(150, 36, 90),
    );
}
#[cfg(test)]
fn packet_app_key(session: &Session, index: usize) -> Option<source::AppKey> {
    session
        .attribution(index)
        .and_then(|a| a.process)
        .map(|p| source::AppKey {
            effective: false,
            name: p.name,
            pid: p.pid,
        })
}
#[allow(clippy::too_many_arguments)]
fn draw_track_row(
    ui: &mut egui::Ui,
    session: &Session,
    lanes: &mut Vec<IndexedLane>,
    scope: PageScope,
    label: String,
    track_scope: TrackScope,
    preparing: bool,
    range: (f64, f64),
    data_range: (f64, f64),
    grid: plot_ui::StableGrid,
    selection: Option<(f64, f64)>,
    selected_scope: &TrackScope,
    chart_style: ChartStyle,
    overlays: LaneOverlays<'_>,
    nearest_range: (f64, f64),
    visible: &mut Vec<PageScope>,
    track_action: &mut Option<TrackAction>,
) {
    let row_id = egui::Id::new((session.active_section, &track_scope));
    visible.push(scope.clone());
    let lane = indexed_lane(lanes, session, scope.clone(), data_range, grid.bins);
    ui.push_id(row_id, |ui| {
        let active = *selected_scope == track_scope;
        let action = draw_indexed_traffic_row(
            ui,
            &label,
            &lane.view,
            range,
            selection,
            active,
            track_scope,
            grid,
            chart_style,
            LaneOverlays {
                preparing,
                ..overlays
            },
            &mut lane.geometry,
            |target, tolerance| {
                if matches!(scope, PageScope::Custom(id) if !session.custom_track_ready(id)) {
                    None
                } else {
                    nearest_indexed_frame(session, &scope, nearest_range, target, tolerance)
                }
            },
        );
        if action.is_some() {
            *track_action = action;
        }
    });
}

/// A recorded process has one PID identity per frame, so summing these
/// existing per-process indexes yields the exact name-scoped time series.
#[cfg_attr(not(test), allow(dead_code))]
fn recorded_name_view(
    session: &Session,
    members: &[Option<source::AppKey>],
    data_range: (f64, f64),
    bins: usize,
) -> Option<source::session_worker::TrackView> {
    let views: Vec<_> = members
        .iter()
        .map(|key| {
            session.track_view(
                session.active_section,
                &PageScope::Application(key.clone()),
                data_range.0,
                data_range.1,
                bins,
                1024,
            )
        })
        .collect();
    combine_recorded_name_views(views, bins, session.data_revision())
}

fn combine_recorded_name_views(
    mut views: Vec<source::session_worker::TrackView>,
    bins: usize,
    revision: source::DataRevision,
) -> Option<source::session_worker::TrackView> {
    if views.is_empty() {
        return None;
    }
    if views.len() == 1 {
        let mut only = views.remove(0);
        only.revision = revision;
        return Some(only);
    }
    let mut combined = views.remove(0);
    let mut totals = std::collections::BTreeMap::<String, usize>::new();
    let mut per_protocol = std::collections::BTreeMap::<String, Vec<usize>>::new();
    let mut total = 0usize;
    let mut last: Option<f64> = None;
    let mut points = Some(Vec::new());
    for view in std::iter::once(&combined).chain(views.iter()) {
        total = total.saturating_add(view.total);
        last = match (last, view.last_time) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        for (protocol, count) in view.protocol_totals.iter() {
            *totals.entry(protocol.clone()).or_default() += count;
        }
        for (protocol, counts) in view.protocol_bins.iter() {
            let result = per_protocol
                .entry(protocol.clone())
                .or_insert_with(|| vec![0; bins]);
            for (out, count) in result.iter_mut().zip(counts) {
                *out += count;
            }
        }
        match (&mut points, &view.points) {
            (Some(all), Some(add)) if all.len().saturating_add(add.len()) <= 1024 => {
                all.extend(add.iter().cloned())
            }
            _ => points = None,
        }
    }
    if let Some(points) = &mut points {
        points.sort_by(|a, b| a.time.total_cmp(&b.time).then(a.id.cmp(&b.id)));
    }
    combined.revision = revision;
    combined.total = total;
    combined.protocol_totals = totals.into_iter().collect::<Vec<_>>().into();
    combined.protocol_bins = per_protocol.into_iter().collect::<Vec<_>>().into();
    combined.points = points.map(Into::into);
    combined.last_time = last;
    Some(combined)
}

#[allow(clippy::too_many_arguments)]
fn draw_recorded_name_row(
    ui: &mut egui::Ui,
    session: &Session,
    lanes: &mut Vec<IndexedLane>,
    id: u64,
    name: &str,
    members: &[Option<source::AppKey>],
    range: (f64, f64),
    data_range: (f64, f64),
    grid: plot_ui::StableGrid,
    selection: Option<(f64, f64)>,
    selected_scope: &TrackScope,
    chart_style: ChartStyle,
    overlays: LaneOverlays<'_>,
    nearest_range: (f64, f64),
    visible: &mut Vec<PageScope>,
    track_action: &mut Option<TrackAction>,
) {
    if members.is_empty() {
        return;
    }
    let session_revision = session.data_revision();
    let cache_key = RecordedNameCacheKey {
        name: name.to_owned(),
        section: session.active_section,
        range_bits: (data_range.0.to_bits(), data_range.1.to_bits()),
        bins: grid.bins,
        session_revision,
        members: members.to_vec(),
    };
    let scope = PageScope::Custom(id);
    let track = TrackScope::RecordedName(id, name.to_owned());
    let active = *selected_scope == track;
    visible.push(scope.clone());
    let compute_view = || {
        let views: Vec<_> = members
            .iter()
            .map(|key| {
                session.track_view(
                    session.active_section,
                    &PageScope::Application(key.clone()),
                    data_range.0,
                    data_range.1,
                    grid.bins,
                    1024,
                )
            })
            .collect();
        combine_recorded_name_views(views, grid.bins, session_revision)
    };
    let pos = if let Some(pos) = lanes.iter().position(|lane| lane.scope == scope) {
        let lane = &mut lanes[pos];
        if lane.section != session.active_section {
            lane.section = session.active_section;
            lane.geometry = Default::default();
            lane.recorded_name_cache = None;
        }
        if lane.recorded_name_cache.as_ref() != Some(&cache_key) {
            let Some(view) = compute_view() else {
                return;
            };
            lane.view = view;
            lane.recorded_name_cache = Some(cache_key);
        }
        pos
    } else {
        let Some(view) = compute_view() else {
            return;
        };
        lanes.push(IndexedLane {
            section: session.active_section,
            scope: scope.clone(),
            view,
            geometry: Default::default(),
            recorded_name_cache: Some(cache_key),
        });
        lanes.len() - 1
    };
    let lane = &mut lanes[pos];
    ui.push_id(("recorded-name", id), |ui| {
        let action = draw_indexed_traffic_row(
            ui,
            name,
            &lane.view,
            range,
            selection,
            active,
            track,
            grid,
            chart_style,
            overlays,
            &mut lane.geometry,
            |target, tolerance| {
                if session.custom_track_ready(id) {
                    nearest_indexed_frame(session, &scope, nearest_range, target, tolerance)
                } else {
                    None
                }
            },
        );
        if action.is_some() {
            *track_action = action;
        }
    });
}

fn indexed_lane<'a>(
    lanes: &'a mut Vec<IndexedLane>,
    session: &Session,
    scope: source::session_worker::PageScope,
    range: (f64, f64),
    bins: usize,
) -> &'a mut IndexedLane {
    let position = lanes.iter().position(|lane| lane.scope == scope);
    let position = match position {
        Some(position) => position,
        None => {
            lanes.push(IndexedLane {
                view: session.track_view(
                    session.active_section,
                    &scope,
                    range.0,
                    range.1,
                    bins,
                    1024,
                ),
                scope,
                section: session.active_section,
                geometry: IndexedTrackGeometry::default(),
                recorded_name_cache: None,
            });
            lanes.len() - 1
        }
    };
    let lane = &mut lanes[position];
    if lane.section != session.active_section {
        lane.geometry = IndexedTrackGeometry::default();
        lane.view = session.track_view(
            session.active_section,
            &lane.scope,
            range.0,
            range.1,
            bins,
            1024,
        );
        lane.section = session.active_section;
    } else {
        lane.view.refresh(session, range, bins);
    }
    lane
}

fn nearest_indexed_frame(
    session: &Session,
    scope: &source::session_worker::PageScope,
    range: (f64, f64),
    target: f64,
    tolerance: f64,
) -> Option<usize> {
    let query = FrameQuery {
        section: session.active_section,
        scope: scope.clone(),
        protocol: ProtocolQuery::All,
        text: String::new(),
        filter: PacketFilterSet::default(),
    };
    session.with_frame_range(&query, range.0, range.1, |slice| {
        slice.nearest(target, tolerance)
    })
}
#[cfg(test)]
fn packet_app_name(session: &Session, index: usize) -> String {
    packet_app_key(session, index)
        .as_ref()
        .map_or_else(|| "进程未知".into(), app_key_name)
}

fn app_key_name(key: &source::AppKey) -> String {
    format!(
        "{}{}",
        key.name.as_deref().unwrap_or("未命名进程"),
        key.pid.map_or(String::new(), |pid| format!(" · {pid}"))
    )
}

#[cfg(test)]
fn nearest_track_frame(
    entries: &[(usize, f64, String)],
    target: f64,
    tolerance: f64,
) -> Option<usize> {
    if !target.is_finite() || !tolerance.is_finite() || tolerance < 0.0 {
        return None;
    }
    let i = entries.partition_point(|entry| entry.1 < target);
    let after = entries.get(i);
    let before = i.checked_sub(1).and_then(|j| entries.get(j)).map(|entry| {
        let first = entries.partition_point(|candidate| candidate.1 < entry.1);
        &entries[first]
    });
    let nearest = match (before, after) {
        (Some(a), Some(b)) if target - a.1 <= b.1 - target => Some(a),
        (Some(_), Some(b)) => Some(b),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    nearest
        .filter(|entry| (entry.1 - target).abs() <= tolerance)
        .map(|entry| entry.0)
}

fn protocol_bucket(name: &str) -> usize {
    match name {
        "TCP" => 0,
        "UDP" => 1,
        "ARP" => 2,
        "ICMP" | "ICMPv6" => 3,
        "DNS" => 4,
        "HTTP" | "HTTPS" | "TLS" => 5,
        _ => 6,
    }
}
fn bucket_color(bucket: usize) -> Color32 {
    [
        BLUE,
        PURPLE,
        OCHRE,
        Color32::from_rgb(46, 125, 50),
        TEAL,
        OCHRE,
        GRAPHITE,
    ][bucket.min(6)]
}
fn protocol_color(name: &str) -> Color32 {
    match name {
        "TCP" => BLUE,
        "UDP" => PURPLE,
        "DNS" => TEAL,
        "HTTP" | "HTTPS" | "TLS" => OCHRE,
        "ARP" => OCHRE,
        "ICMP" | "ICMPv6" => Color32::from_rgb(46, 125, 50),
        _ => GRAPHITE,
    }
}

#[cfg(test)]
fn matching_indices(
    session: &Session,
    query: &str,
    selection: Option<(f64, f64)>,
    replay: Option<f64>,
) -> Vec<usize> {
    matching_indices_from(session, query, selection, replay, 0)
}
#[cfg(test)]
fn matching_indices_from(
    session: &Session,
    query: &str,
    selection: Option<(f64, f64)>,
    replay: Option<f64>,
    start: usize,
) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    session
        .packets
        .iter()
        .enumerate()
        .skip(start)
        .filter_map(|(i, p)| {
            let in_range = selection.is_none_or(|(a, b)| p.time >= a.min(b) && p.time < a.max(b));
            let text = q.is_empty()
                || format!("{} {} {} {}", p.protocol, p.source, p.destination, p.info)
                    .to_lowercase()
                    .contains(&q);
            (p.section == session.active_section
                && in_range
                && text
                && replay.is_none_or(|end| p.time.is_finite() && p.time <= end))
            .then_some(i)
        })
        .collect()
}

#[cfg(test)]
impl eframe::App for Analyzer {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.update_workspace(ctx, frame, false);
    }
}

impl Analyzer {
    fn update_workspace(
        &mut self,
        ctx: &egui::Context,
        frame: &mut eframe::Frame,
        other_capture_saving: bool,
    ) {
        crate::theme::sync_thread_language(ctx);
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if !self.workspace_remote
            && ctx
                .data_mut(|d| d.remove_temp::<bool>(egui::Id::new("pa-refresh-storage-lang")))
                .unwrap_or(false)
        {
            self.refresh_storage_inventory(ctx);
        }
        self.drawer_dismissal.frame_activated = false;
        let drawer_was_open = self.drawer_open;
        let popup_open_at_frame_start = ctx.memory(|m| m.any_popup_open());
        let dismissal_blocked = self.drawer_dismissal_blocked(ctx);
        let capture_phase = self.capture.phase();
        self.poll_open(ctx);
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some(receiver) = self.storage_release_review_rx.take() {
            match receiver.try_recv() {
                Ok(Ok(reviewed)) => {
                    self.storage_reviewed_release = Some(reviewed);
                    self.storage_release_notice = None;
                }
                Ok(Err(error)) => {
                    self.storage_reviewed_release = None;
                    self.storage_release_notice = Some(format!(
                        "未能复核这条录制，未释放空间：{error}。已重新盘点。"
                    ));
                    self.refresh_storage_inventory(ctx);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.storage_release_review_rx = Some(receiver);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.storage_release_notice =
                        Some("复核任务意外结束，未执行释放。已重新盘点。".into());
                    self.refresh_storage_inventory(ctx);
                }
            }
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some(receiver) = self.storage_release_exec_rx.take() {
            match receiver.try_recv() {
                Ok(Ok(crate::recording_library::release::ReleaseOutcome::Released { .. })) => {
                    self.storage_release_notice =
                        Some("已释放所选的一条录制。记录列表正在更新。".into());
                    self.refresh_storage_inventory(ctx);
                }
                Ok(Ok(crate::recording_library::release::ReleaseOutcome::Incomplete {
                    quarantine,
                    record_moved,
                    quarantine_present,
                    record_present,
                    removed,
                    error,
                })) => {
                    self.storage_release_notice = Some(format!(
                        "释放未完整完成：{error}。已移入隔离目录：{record_moved}；隔离目录仍在：{quarantine_present}；记录仍在：{record_present}；已移除 {} 项。检查并保留恢复位置：{}。记录列表将重新盘点。",
                        removed.len(), quarantine.display()
                    ));
                    self.refresh_storage_inventory(ctx);
                }
                Ok(Err(error)) => {
                    self.storage_release_notice = Some(format!(
                        "释放未执行：{error}。记录仍可能存在或已改变；请检查列表与保存位置。已重新盘点。"
                    ));
                    self.refresh_storage_inventory(ctx);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.storage_release_exec_rx = Some(receiver);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.storage_release_notice =
                        Some("释放任务意外结束；请检查保存位置。已重新盘点。".into());
                    self.refresh_storage_inventory(ctx);
                }
            }
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some(receiver) = self.storage_keep_rx.take() {
            match receiver.try_recv() {
                Ok(Ok(())) => {
                    let notice = match self.storage_keep_target.as_ref() {
                        Some((_, _, true)) => "已保留这条录制。记录列表正在更新。",
                        Some((_, _, false)) => "已取消保留。记录列表正在更新。",
                        None => "保留状态已更新。记录列表正在更新。",
                    };
                    self.storage_release_notice = Some(notice.into());
                    self.storage_keep_target = None;
                    self.refresh_storage_inventory(ctx);
                }
                Ok(Err(error)) => {
                    self.storage_release_notice = Some(format!(
                        "保留状态未能更新：{error}。记录可能已变化；已重新盘点。"
                    ));
                    self.storage_keep_target = None;
                    self.refresh_storage_inventory(ctx);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.storage_keep_rx = Some(receiver);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.storage_release_notice =
                        Some("保留状态任务意外结束；已重新盘点记录。".into());
                    self.storage_keep_target = None;
                    self.refresh_storage_inventory(ctx);
                }
            }
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some(receiver) = self.storage_inspection.as_ref() {
            match receiver.try_recv() {
                Ok(Ok((status, preview))) => {
                    let expected_parent = self.storage_draft.selected_parent.as_ref().or_else(|| {
                        self.managed_config
                            .as_ref()
                            .map(|config| &config.selected_parent)
                    });
                    if status.source_parent.as_ref() == expected_parent {
                        self.storage_status = Some(status);
                        self.storage_preview = preview;
                    }
                    self.storage_inspection = None;
                }
                Ok(Err(error)) => {
                    self.storage_status =
                        Some(crate::recording_storage_view::RecordingStorageStatus {
                            note: Some(format!("本机存储盘点失败：{error}")),
                            ..Default::default()
                        });
                    self.storage_preview = None;
                    self.storage_inspection = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.storage_status =
                        Some(crate::recording_storage_view::RecordingStorageStatus {
                            note: Some("本机存储盘点任务意外结束。".into()),
                            ..Default::default()
                        });
                    self.storage_inspection = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(probe) = &self.probe {
            let screenshot = ctx.input(|input| {
                input.events.iter().find_map(|event| {
                    if let egui::Event::Screenshot { image, .. } = event {
                        Some(image.clone())
                    } else {
                        None
                    }
                })
            });
            if let Some(image) = screenshot {
                let result = write_probe_ppm(&probe.path, &image);
                eprintln!("probe screenshot={result:?} pixels={}x{} pixels_per_point={:.3} packets={} filtered={} selected={:?} field={:?} playhead={:.3}",image.size[0],image.size[1],ctx.pixels_per_point(),self.session.packets.len(), self.filtered_len(), self.selected, self.selected_field, self.playhead);
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
        }
        // Opt-in renderer probe: inspect a real selected frame in isolation.
        if self.probe.as_ref().is_some_and(|probe| probe.detail) {
            self.refresh_detail_snapshot();
            egui::CentralPanel::default()
                .frame(inspector_ui::panel_frame())
                .show(ctx, |ui| self.inspector(ui));
            if let Some(probe) = self.probe.as_mut() {
                if !probe.requested && probe.started.elapsed().as_secs_f64() >= 0.5 {
                    probe.requested = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
                }
            }
            request_paced_repaint(ctx, 16);
            return;
        }
        if self.initial_placement_pending {
            let geometry = ctx.input(|i| (i.viewport().outer_rect, i.viewport().monitor_size));
            if let (Some(rect), Some(screen)) = geometry {
                self.initial_placement_pending = false;
                if rect.left() >= 0.0 && rect.right() <= screen.x && rect.top() >= 0.0 {
                    let shift = (rect.right() + 488.0 - screen.x)
                        .max(0.0)
                        .min(rect.left().max(0.0));
                    if shift > 0.0 {
                        ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(Pos2::new(
                            rect.left() - shift,
                            rect.top(),
                        )));
                    }
                }
            }
        }
        if let Some(mut probe) = self.native_probe.take() {
            let elapsed = probe.started.elapsed().as_secs_f32();
            let cycle = if probe.long {
                (elapsed / 7.0) as u64
            } else {
                0
            };
            if cycle != probe.cycle {
                probe.cycle = cycle;
                probe.step = 1;
            }
            let cycle_elapsed = if probe.long { elapsed % 7.0 } else { elapsed };
            let outer = ctx.input(|input| input.viewport().outer_rect);
            if probe.step == 0 && cycle_elapsed >= 0.35 {
                probe.initial_outer = outer;
                probe.initial_view = Some(self.view);
                probe.initial_selection = self.selection;
                probe.step = 1;
                eprintln!(
                    "NATIVE_PROBE baseline outer={outer:?} root={:?} selected={:?} rows={} view={:?} selection={:?}",
                    ctx.viewport_id(),
                    self.selected,
                    self.filtered_len(), self.view, self.selection
                );
            }
            if probe.step == 1 && cycle_elapsed >= 1.0 {
                self.selected = Some(probe.first_index);
                self.selected_field = None;
                self.inspector_tab = InspectorTab::Packet;
                self.drawer_open = true;
                probe.step = 2;
                eprintln!(
                    "NATIVE_PROBE open outer={outer:?} frame={} viewport={:?} view={:?} selection={:?}",
                    probe.first_index+1, egui::ViewportId::from_hash_of("packet-details"), self.view, self.selection
                );
            }
            if probe.step == 2 && cycle_elapsed >= 3.0 {
                let next =
                    (probe.first_index + 1).min(self.session.packets.len().saturating_sub(1));
                self.selected = Some(next);
                self.selected_field = None;
                self.drawer_open = true;
                probe.step = 3;
                eprintln!(
                    "NATIVE_PROBE switch outer={outer:?} frame={} viewport={:?} view={:?} selection={:?}",
                    next + 1, egui::ViewportId::from_hash_of("packet-details"), self.view, self.selection
                );
            }
            if probe.step == 3 && cycle_elapsed >= 5.0 {
                self.drawer_open = false;
                probe.step = 4;
                eprintln!(
                    "NATIVE_PROBE close outer={outer:?} selected={:?}",
                    self.selected
                );
            }
            if probe.busy
                && self.session.format() == "live"
                && (probe.long || probe.appended < 16000)
                && probe.last_batch.elapsed().as_millis() >= 120
            {
                if let Ok(frame) = self.session.raw(0) {
                    let n = 250u64;
                    let base = self.session.packets.len() as u64;
                    let batch = (0..n)
                        .map(|i| protocol_analyzer_core::Observation {
                            timestamp_ticks: Some((base + i) * 1000),
                            ticks_per_second: Some(1_000_000),
                            timestamp_offset_seconds: Some(0),
                            interface_id: 0,
                            section: 0,
                            linktype: 1,
                            original_len: frame.len() as u32,
                            data: frame.clone(),
                        })
                        .collect();
                    let batch_started = Instant::now();
                    if self.session.append_live(batch).is_ok() {
                        probe.appended += n as usize;
                        self.publish_live_frame();
                        self.rebuild_filter();
                        if probe.long && probe.appended % 2500 == 0 {
                            eprintln!(
                                "NATIVE_PROBE append total={} batch_ms={} rows={} phase={}",
                                probe.appended,
                                batch_started.elapsed().as_millis(),
                                self.filtered_len(),
                                if self.drawer_open { "Open" } else { "Hidden" }
                            );
                        }
                    }
                }
                probe.last_batch = Instant::now();
            }
            if probe.step == 4 && cycle_elapsed >= 6.0 {
                probe.step = 5;
                eprintln!("NATIVE_PROBE final outer={outer:?} initial={:?} same={} selected={:?} appended={} rows={} selection={:?} selection_same={} view={:?} view_same={} latest_at_right={}",probe.initial_outer,outer==probe.initial_outer,self.selected,probe.appended,self.filtered_len(),self.selection,self.selection==probe.initial_selection,self.view,Some(self.view)==probe.initial_view,(self.view.1-self.session.duration()).abs()<1e-7);
            }
            if elapsed >= if probe.long { 65.0 } else { 7.0 } {
                self.drawer_presenter.shutdown();
                self.drawer_alive = false;
                self.drawer_open = false;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            } else {
                request_paced_repaint(ctx, 16);
            }
            self.native_probe = Some(probe);
        }
        self.update_capture(ctx);
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        self.poll_managed_seal(ctx);
        if self.capture_index_requested && self.capture_session_started {
            self.session.service_indexed_checkpoint(Instant::now());
        }
        if self.session.indexed_checkpoint_status() == source::IndexedCheckpointStatus::Pending {
            request_paced_repaint(ctx, 33);
        }
        self.poll_selection_export();
        self.poll_analysis_report(ctx, self.remote.open);
        self.poll_indexed_save();
        let capture_active = self.capture_busy();
        let save_blocks_close = self.capture_save.is_some() || other_capture_saving;
        let close_requested = ctx.input(|i| i.viewport().close_requested());
        if close_requested && save_blocks_close {
            crate::platform_window::cancel_close_and_reveal(ctx);
        }
        self.poll_capture_save(ctx);
        let close_requested = close_requested && !save_blocks_close;
        if close_requested && self.managed_capture_busy() {
            crate::platform_window::cancel_close_and_reveal(ctx);
            self.status = "正在完成录制，请等待封存结束。".into();
        }
        if close_requested && self.selection_export_rx.is_some() {
            crate::platform_window::cancel_close_and_reveal(ctx);
            self.status = "正在导出选区，请等待完成。".into();
        }
        if close_requested && !self.analysis_report_jobs.is_empty() {
            crate::platform_window::cancel_close_and_reveal(ctx);
        }
        if close_requested && self.indexed_save_rx.is_some() {
            crate::platform_window::cancel_close_and_reveal(ctx);
            self.status = "正在保存索引会话，请等待完成。".into();
        }
        let indexed_export_busy = self
            .opened_index
            .as_ref()
            .is_some_and(IndexedArchive::export_in_progress);
        if close_requested && indexed_export_busy {
            crate::platform_window::cancel_close_and_reveal(ctx);
            self.status = crate::i18n::tr(
                ctx,
                "Exporting indexed capture range; please wait until it finishes.",
                "正在导出索引时段，请等待完成。",
            )
            .into();
        }
        let close_ready = close_requested
            && self.selection_export_rx.is_none()
            && self.analysis_report_jobs.is_empty()
            && self.indexed_save_rx.is_none()
            && !indexed_export_busy
            && !capture_active;
        if close_ready && !self.unsaved {
            self.drawer_presenter.shutdown();
            self.drawer_open = false;
            self.drawer_alive = false;
        }
        if close_ready && self.unsaved {
            crate::platform_window::cancel_close_and_reveal(ctx);
            self.pending_selection_export = None;
            if self.pending.is_none() {
                self.pending = Some(Action::Close);
            }
        }
        if let Some(action) = self.pending {
            let lang = crate::i18n::current(ctx);
            let _ = theme::surfaces::modal(ctx, "unsaved-capture").show(ctx, |ui| {
                theme::surfaces::dialog_header(
                    ui,
                    380.,
                    crate::i18n::t(lang, "Unsaved Capture", "抓包尚未保存"),
                );
                let message = match action {
                    Action::Start => crate::i18n::t(
                        lang,
                        "Save the current capture before starting a new one?",
                        "开始新采集前，是否保存当前抓包？",
                    ),
                    Action::Close => crate::i18n::t(
                        lang,
                        "Save the current capture before closing?",
                        "关闭前，是否保存当前抓包？",
                    ),
                    _ => crate::i18n::t(
                        lang,
                        "Save the current capture before replacing it?",
                        "替换当前数据前，是否保存抓包？",
                    ),
                };
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(message)
                            .size(theme::CAPTION_TEXT_SIZE)
                            .color(theme::MUTED),
                    )
                    .wrap(),
                );
                ui.add_space(theme::metrics::CONTROL_GAP);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        theme::control_row(ui);
                        if theme::prominent_action(
                            ui,
                            crate::i18n::t(lang, "Save Capture…", "另存抓包…"),
                            true,
                            theme::ACCENT,
                        )
                        .clicked()
                            && self.save_dialog(ctx, Some(action))
                        {
                            self.pending = None;
                        }
                        if ui
                            .add(theme::control_button(crate::i18n::t(
                                lang,
                                "Don't Save",
                                "不保存",
                            )))
                            .clicked()
                        {
                            self.pending = None;
                            self.execute_action(action, ctx);
                        }
                        if ui
                            .add(theme::control_button(crate::i18n::t(
                                lang, "Cancel", "取消",
                            )))
                            .clicked()
                        {
                            self.cancel_pending_action();
                        }
                    });
                });
            });
            if self.pending.is_some()
                && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
            {
                self.cancel_pending_action();
                ctx.request_repaint();
            }
        }
        if let Some(rx) = &self.journey_rx {
            match rx.try_recv() {
                Ok(result) => {
                    self.journey_rx = None;
                    match result {
                        Ok(journey) => {
                            self.journey = Some(journey);
                            self.link_cache = None;
                            self.status = "本机链路演示已完成，可展开应用事件。".into();
                        }
                        Err(e) => self.status = format!("本机链路演示失败：{e}"),
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.journey_rx = None;
                    self.status = "本机链路演示任务意外结束。".into();
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    request_paced_repaint(ctx, 100);
                }
            }
        }
        let now = Instant::now();
        let dt = (now - self.last_frame).as_secs_f64();
        self.last_frame = now;
        self.advance_custom_tracks(ctx);
        if self.playing {
            self.replay_advance(dt);
            request_paced_repaint(ctx, 16);
        }
        if self.probe.is_some() {
            let scenario=std::env::var("PROTOCOL_ANALYZER_PROBE_MODE").unwrap_or_default();
            let remote_probe = std::env::var_os("PROTOCOL_ANALYZER_PROBE_REMOTE").is_some();
            let lanes=scenario.starts_with("tracks");
            let delay = if remote_probe { 8.0 } else if lanes || scenario.contains("filters") { 1.8 } else { 0.55 };
            let paged=scenario.contains("paged");
            let compare=scenario.starts_with("compare");
            let loaded=!paged || (self.open_rx.is_none() && self.viewport_provider.as_ref().is_some_and(|p|p.is_local()&&p.through_id>0));
            #[cfg(feature = "qa-resident")]
            let packet_probe = scenario.starts_with("packets-");
            #[cfg(not(feature = "qa-resident"))]
            let packet_probe = false;
            #[cfg(feature = "qa-resident")]
            if loaded && packet_probe && self.main_view != MainView::Packets {
                self.prepare_packet_probe(ctx, &scenario);
                ctx.request_repaint();
                return;
            }
            #[cfg(feature = "qa-resident")]
            if loaded && scenario.starts_with("map-filters") && !self.filter_panel_open {
                self.prepare_packet_probe(ctx, &scenario);
                ctx.request_repaint();
                return;
            }
            if loaded && lanes { self.timeline_tracks_expanded=true; }
            if loaded && compare && !self.investigation.comparing{
                self.main_view=MainView::Topology;
                self.investigation.comparing=true;
                self.follow_live=false;
                self.live_frame=None;
                self.playing=false;
            }
            let reviewing=scenario.starts_with("review");
            if loaded&&reviewing {
                self.main_view=MainView::Diagnostics;
                self.diagnostics_mode=if scenario.contains("events"){inspector_ui::AnalysisMode::Transactions}
                    else if scenario.contains("warnings"){inspector_ui::AnalysisMode::Diagnostics}
                    else{inspector_ui::AnalysisMode::Connections};
            }
            // A summary can finish before the time buckets. A screenshot of the
            // loading state cannot serve as a completed-workbench regression.
            let time_ready = !paged || self.viewport_provider.as_ref().is_some_and(|p| {
                p.overview.is_some() && p.viewport.is_some() && p.idle()
            });
            let ready = loaded && time_ready && if packet_probe {
                self.main_view == MainView::Packets && (!paged || self.viewport_provider.as_ref().is_some_and(|p|
                    p.local_packet_count().is_some_and(|n| n == 0 || !p.rows.is_empty())))
            } else if lanes {
                !self.timeline_tracks_memo.paged_geometry.is_empty()
            } else if reviewing {
                self.review.ready()
            } else if compare {
                self.investigation.comparison_ready()
            } else {
                !paged || self.paged_map.current().is_some()
            };
            #[cfg(feature = "qa-resident")]
            let ready = self.opening.sample_phase(&scenario).unwrap_or(ready);
            let probe=self.probe.as_mut().unwrap();
            // A screenshot of a new file also pays the full index build on
            // slow volumes. Report timing separately from visual readiness.
            let elapsed = probe.started.elapsed();
            let deadline = std::time::Duration::from_secs(if paged { 300 } else { 120 });
            let open_failed = self.open_issue.is_some() && self.open_rx.is_none();
            if !ready && (elapsed >= deadline || (paged && open_failed)) {
                eprintln!("SCREENSHOT_FAILED mode={scenario} loaded={loaded} open_error={open_failed} elapsed_ms={}", elapsed.as_millis());
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            if ready && !probe.detail && !probe.requested && elapsed.as_secs_f64() >= delay {
                eprintln!("SCREENSHOT_READY mode={scenario} paged={paged} compare={compare} elapsed_ms={}", elapsed.as_millis());
                probe.requested = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
            }
            request_paced_repaint(ctx, 16);
        }
        self.handle_workspace_escape(ctx);
        self.remote.poll_background(ctx);
        let status_bar_rect = self.workspace_header(ctx, other_capture_saving);
        self.remote.show(ctx);
        self.remote.drive_save_dialog(ctx, frame);
        let can_open_archive_capture = !self.capture_busy()
            && self.open_rx.is_none()
            && self.indexed_save_rx.is_none()
            && self.capture_save.is_none();
        let local_workspace = !self.remote.open;
        if let Some(index) = self
            .opened_index
            .as_mut()
            .filter(|index| local_workspace && !index.workbench)
        {
            match index.show(ctx, can_open_archive_capture) {
                ArchiveAction::Keep => {}
                ArchiveAction::Close => self.opened_index = None,
                ArchiveAction::OpenCapture => self.request_action(Action::OpenArchiveCapture, ctx),
                ArchiveAction::OpenWorkbench => {
                    self.request_action(Action::OpenIndexWorkbench, ctx)
                }
            }
        }
        if self
            .link_cache
            .as_ref()
            .is_some_and(|(count, _)| *count != self.session.packets.len())
        {
            if let Some(journey) = &self.journey {
                self.link_cache = Some((
                    self.session.packets.len(),
                    self.journey_finder.update(journey, &self.session),
                ));
            }
        }
        if self.show_settings {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            let mut storage_intent = None;
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            let capture_busy = self.capture_busy();
            let mut settings_open = self.show_settings;
            settings::show_window(ctx, &mut settings_open, |ui, topic| match topic {
                settings::Topic::General => {
                    self.appearance_settings(ui);
                    self.timeline_settings(ui);
                    if !self.remote.open {
                        theme::surfaces::grouped_card(ui, None, |ui| {
                            theme::section(
                                ui,
                                crate::i18n::tr(ui.ctx(), "Advanced Diagnostics", "高级诊断"),
                            )
                            .id_salt("settings-diagnostics")
                            .default_open(false)
                            .show(ui, |ui| {
                                ui.add_space(4.0);
                                self.diagnostic_tools(ui);
                            });
                        });
                    }
                }
                settings::Topic::Recording => {
                    if self.remote.open {
                        theme::surfaces::grouped_card(ui, None, |ui| {
                            theme::caption(
                                ui,
                                crate::i18n::tr(
                                    ui.ctx(),
                                    "Switch to Local to configure local capture and recording storage.",
                                    "切换到本机后可设置本机采集与录制存储。",
                                ),
                            );
                        });
                    } else {
                        self.capture_settings(ui);
                        #[cfg(any(target_os = "macos", target_os = "linux"))]
                        {
                            storage_intent = self.recording_settings(ui);
                        }
                        self.paged_cache_settings(ui);
                    }
                }
                settings::Topic::Remote => self.remote_settings(ui),
            });
            self.show_settings = settings_open;
            if !self.show_settings {
                self.clear_pending_storage_confirmations();
            }
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            let storage_intent = if self.show_settings {
                crate::recording_storage_view::show_confirmations(
                    ctx,
                    &self.storage_draft,
                    self.storage_reviewed_release.as_ref(),
                    capture_busy,
                    self.storage_release_review_rx.is_some()
                        || self.storage_release_exec_rx.is_some()
                        || self.storage_keep_rx.is_some(),
                )
                .or(storage_intent)
            } else {
                storage_intent
            };
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Some(intent) = storage_intent {
                use crate::recording_storage_view::RecordingStorageIntent;
                match intent {
                    RecordingStorageIntent::ChooseParent => {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_title(crate::i18n::tr(
                                ctx,
                                "Choose Local Recording Folder",
                                "选择本机录制保存文件夹",
                            ))
                            .pick_folder()
                        {
                            self.storage_draft.selected_parent = Some(path);
                            self.storage_status = None;
                            self.storage_preview = None;
                            self.storage_release_notice = None;
                            self.storage_preferences_error = None;
                            self.storage_inspection = self
                                .storage_draft
                                .configuration()
                                .ok()
                                .flatten()
                                .map(|config| {
                                    crate::recording_storage_view::inspect_async(
                                        ctx.clone(),
                                        config,
                                        false,
                                    )
                                });
                        }
                    }
                    RecordingStorageIntent::ClearParent => {
                        self.storage_draft.selected_parent = None;
                        self.storage_inspection = None;
                        self.storage_status = None;
                        self.storage_preview = None;
                        self.storage_release_notice = None;
                    }
                    RecordingStorageIntent::Apply(config) => {
                        let enabling = config.as_ref().is_some_and(|next| {
                            next.automatic_retention
                                && !self
                                    .managed_config
                                    .as_ref()
                                    .is_some_and(|current| current.automatic_retention)
                        });
                        if enabling {
                            self.storage_auto_pending_config = config;
                            self.storage_draft.automatic_confirmation_pending = true;
                        } else {
                            self.persist_storage_config(config, ctx);
                        }
                    }
                    RecordingStorageIntent::ConfirmAutomaticRetention => {
                        self.storage_draft.automatic_confirmation_pending = false;
                        if let Some(config) = self.storage_auto_pending_config.take() {
                            self.persist_storage_config(Some(config), ctx);
                        }
                    }
                    RecordingStorageIntent::CancelAutomaticRetention => {
                        self.storage_auto_pending_config = None;
                        self.storage_draft.automatic_confirmation_pending = false;
                        self.storage_draft.automatic_retention = self
                            .managed_config
                            .as_ref()
                            .is_some_and(|config| config.automatic_retention);
                        self.storage_release_notice = Some("已取消；自动清理保持原设置。".into());
                    }
                    RecordingStorageIntent::Open { id, directory } => {
                        self.request_managed_open(id, directory, ctx);
                    }
                    RecordingStorageIntent::Preview => {
                        if let Ok(Some(config)) = self.storage_draft.configuration() {
                            self.storage_preview = None;
                            self.storage_inspection =
                                Some(crate::recording_storage_view::inspect_async(
                                    ctx.clone(),
                                    config,
                                    true,
                                ));
                        }
                    }
                    RecordingStorageIntent::SetKept {
                        parent,
                        record,
                        desired,
                    } => {
                        let snapshot_matches =
                            crate::recording_storage_view::current_inventory_contains_record(
                                self.managed_config.as_ref(),
                                self.storage_status.as_ref(),
                                &parent,
                                &record,
                            );
                        let desired_matches_snapshot = if record.keep_needs_attention {
                            desired
                        } else if record.kept {
                            !desired
                        } else {
                            desired && record.release_eligible
                        };
                        if !capture_busy
                            && self.storage_keep_rx.is_none()
                            && self.storage_release_review_rx.is_none()
                            && self.storage_release_exec_rx.is_none()
                            && self.storage_reviewed_release.is_none()
                            && snapshot_matches
                            && desired_matches_snapshot
                        {
                            let parent_for_worker = parent.clone();
                            let target = record.id.clone();
                            let ctx = ctx.clone();
                            let (tx, rx) = std::sync::mpsc::sync_channel(1);
                            std::thread::spawn(move || {
                                let result = crate::recording_library::keep::set_kept(
                                    &parent, &record, desired,
                                )
                                .map_err(|error| error.to_string());
                                let _ = tx.send(result);
                                ctx.request_repaint();
                            });
                            self.storage_keep_target = Some((parent_for_worker, target, desired));
                            self.storage_keep_rx = Some(rx);
                            self.storage_release_notice =
                                Some("正在后台更新所选录制的保留状态…".into());
                        } else {
                            self.storage_release_notice = Some(
                                "列表或保存位置已改变，或当前记录状态不允许此操作；未修改保留标记。正在重新盘点。".into(),
                            );
                            self.refresh_storage_inventory(ctx);
                        }
                    }
                    RecordingStorageIntent::ReviewRelease(record) => {
                        let snapshot_matches = self.managed_config.as_ref().is_some_and(|config| {
                            crate::recording_storage_view::current_inventory_contains_record(
                                Some(config),
                                self.storage_status.as_ref(),
                                &config.selected_parent,
                                &record,
                            )
                        });
                        if !capture_busy
                            && self.storage_release_review_rx.is_none()
                            && self.storage_release_exec_rx.is_none()
                            && self.storage_reviewed_release.is_none()
                            && record.release_eligible
                            && snapshot_matches
                        {
                            if let Some(config) = self.managed_config.as_ref() {
                                let parent = config.selected_parent.clone();
                                let ctx = ctx.clone();
                                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                                std::thread::spawn(move || {
                                    let result =
                                        crate::recording_library::release::review(&parent, &record)
                                            .map_err(|error| error.to_string());
                                    let _ = tx.send(result);
                                    ctx.request_repaint();
                                });
                                self.storage_release_review_rx = Some(rx);
                                self.storage_release_notice =
                                    Some("正在后台复核所选的已完成录制…".into());
                            }
                        } else {
                            self.storage_release_notice = Some(
                                "列表已改变、该记录不可释放或当前有操作进行；未执行释放。正在重新盘点。".into(),
                            );
                            self.refresh_storage_inventory(ctx);
                        }
                    }
                    RecordingStorageIntent::CancelRelease => {
                        self.storage_reviewed_release = None;
                        self.storage_release_notice = Some("已取消；没有释放录制。".into());
                    }
                    RecordingStorageIntent::ConfirmRelease => {
                        if !capture_busy && self.storage_release_exec_rx.is_none() {
                            if let Some(reviewed) = self.storage_reviewed_release.take() {
                                let ctx = ctx.clone();
                                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                                std::thread::spawn(move || {
                                    let result =
                                        crate::recording_library::release::release(reviewed)
                                            .map_err(|error| error.to_string());
                                    let _ = tx.send(result);
                                    ctx.request_repaint();
                                });
                                self.storage_release_exec_rx = Some(rx);
                                self.storage_release_notice =
                                    Some("正在后台释放这一条录制…".into());
                            }
                        }
                    }
                }
            }
        }
        self.maybe_request_remote_full_packet(ctx);
        self.refresh_detail_snapshot();
        if !self.use_embedded_inspector() {
            #[cfg(windows)]
            let opening = self.drawer_open && !self.drawer_alive;
            if self.drawer_open {
                if !self.drawer_alive {
                    let height =
                        ctx.input(|i| i.viewport().inner_rect.map_or(720.0, |rect| rect.height()));
                    self.drawer_initial_size = Some(Vec2::new(480.0, height.max(560.0)));
                }
                self.drawer_alive = true;
            }
            if self.drawer_alive {
                let id = egui::ViewportId::from_hash_of("packet-details");
                let use_native = self.drawer_presenter.native_animation() && !self.drawer_fallback;
                let title = if use_native {
                    self.drawer_presenter.title().to_owned()
                } else {
                    crate::i18n::tr(ctx, "Packet Inspector", "报文详情").to_owned()
                };
                let builder = egui::ViewportBuilder::default()
                    .with_title(title)
                    .with_visible(!use_native)
                    .with_inner_size(self.drawer_initial_size.unwrap_or(Vec2::new(480.0, 720.0)))
                    .with_min_inner_size([340.0, 320.0])
                    .with_resizable(true);
                #[cfg(windows)]
                let builder = self.drawer_presenter.place(ctx, builder, opening);
                let mut unsupported = false;
                let mut painted = false;
                ctx.show_viewport_immediate(id, builder, |child, class| {
                    if class == egui::ViewportClass::Embedded {
                        unsupported = true;
                        return;
                    }
                    if child.input(|i| i.viewport().close_requested()) {
                        child.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                        self.drawer_open = false;
                    }
                    let escape_closes = !workspace_popup_open(child)
                        && !Self::handle_stream_find_escape(child)
                        && !workspace_text_had_focus(child)
                        && !child.wants_keyboard_input();
                    egui::CentralPanel::default()
                        .frame(inspector_ui::panel_frame())
                        .show(child, |ui| self.inspector(ui));
                    if escape_closes
                        && child
                            .input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
                    {
                        self.drawer_open = false;
                    }
                    remember_workspace_text_focus(child);
                    painted = true;
                });
                self.drawer_ready |= painted;
                if unsupported {
                    self.viewport_embedded_unsupported = true;
                    self.enter_embedded_inspector_fallback(
                        ctx,
                        "当前环境不支持独立详情窗口，已自动切换为主窗内嵌详情面板。".into(),
                    );
                } else if self.use_embedded_inspector() {
                    // User toggled to embedded mode inside the inspector header.
                } else if use_native {
                    let presentation =
                        self.drawer_presenter
                            .update(frame, self.drawer_open, self.drawer_ready);
                    if let Some(probe) = self.native_probe.as_mut() {
                        let text = format!("{presentation:?}");
                        if text != probe.last_status {
                            eprintln!(
                                "NATIVE_PROBE presentation={text} ready={}",
                                self.drawer_ready
                            );
                            probe.last_status = text;
                        }
                    }
                    match presentation {
                        drawer_presentation::Status::Waiting
                        | drawer_presentation::Status::Animating => request_paced_repaint(ctx, 16),
                        drawer_presentation::Status::Open => {}
                        drawer_presentation::Status::Closed => {
                            self.drawer_alive = false;
                            self.drawer_ready = false;
                            self.drawer_fallback = false;
                            self.detail_snapshot = None;
                        }
                        drawer_presentation::Status::Fallback(_reason) => {
                            // Keep native_drawer's detached floating window (Above parent) as
                            // the default independent right-side Inspector even on standard
                            // laptop screens. Only ViewportClass::Embedded, Status::Unavailable,
                            // or clicking [嵌入主窗] enters embedded mode.
                        }
                        drawer_presentation::Status::Unavailable(reason) => {
                            if !self.inspector_prefer_independent {
                                self.enter_embedded_inspector_fallback(
                                    ctx,
                                    format!(
                                        "独立详情抽屉不可用，已自动切换为主窗内嵌详情面板（{reason}）。"
                                    ),
                                );
                            } else {
                                self.drawer_presenter.shutdown();
                                self.drawer_fallback = true;
                                self.status = format!("使用独立详情窗口：{reason}");
                                ctx.request_repaint();
                            }
                        }
                    }
                } else if !self.drawer_open {
                    self.drawer_alive = false;
                    self.drawer_ready = false;
                    self.detail_snapshot = None;
                }
            }
        } else if !self.drawer_open {
            if self.drawer_alive {
                self.drawer_presenter.shutdown();
                self.drawer_alive = false;
                self.drawer_ready = false;
                self.drawer_fallback = false;
            }
            if drawer_was_open && !self.use_embedded_inspector() {
                self.detail_snapshot = None;
            }
        }
        if let Some(index) = self.opened_index.as_mut().filter(|index| index.workbench) {
            match index.show_workbench(ctx, can_open_archive_capture) {
                ArchiveAction::Close => {
                    self.opened_index = None;
                    self.status = crate::i18n::tr(ctx, "Demo data", "演示数据").into();
                }
                ArchiveAction::OpenCapture => self.request_action(Action::OpenArchiveCapture, ctx),
                _ => {}
            }
            return;
        }
        if memory_probe::suppress_workspace_content(ctx) {
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(theme::CANVAS))
                .show(ctx, |_| {});
            return;
        }
        self.handle_dropped_files(ctx);
        self.drain_inspector_actions(ctx);
        self.handle_global_shortcuts(ctx);
        if !ctx.wants_keyboard_input()
            && !self.workspace_keyboard_blocked(ctx)
            && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::F))
        {
            if self.selection.is_some() {
                self.focus_selection();
            } else if self.follow_live
                || self.live_frame.is_some()
                || (self.session.format() == "live" && self.view_is_appending())
            {
                self.toggle_follow_live();
                ctx.request_repaint();
            }
        }
        if !ctx.wants_keyboard_input()
            && !self.workspace_keyboard_blocked(ctx)
            && self.can_replay()
            && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Space))
        {
            if self.playing {
                self.playing = false;
            } else {
                self.replay_start();
            }
            self.replay_active = true;
            self.rebuild_filter();
            ctx.request_repaint();
        }
        let waiting = self.awaiting_input();
        let timeline_region = if waiting {
            self.timeline_tracks_memo.animating = false;
            self.timeline_tracks_memo.visible = false;
            Rect::NOTHING
        } else {
            self.show_workbench_timeline(ctx)
        };
        let throttle_live_scroll = self.follow_live
            && self.selection.is_none()
            && self.is_actively_streaming()
            && self.last_live_filter_refresh.elapsed() < std::time::Duration::from_millis(150)
            && self.packet_list_request.as_ref().is_some_and(|prev| {
                !prev.selection
                    && prev.replay.is_none()
                    && !self.replay_active
                    && self
                        .indexed_scope()
                        .is_some_and(|scope| prev.query == self.frame_query(scope))
            });
        // A viewport pan can keep showing the previous list briefly.
        // Selection drags and replay have their own exact query semantics.
        let navigating_timeline = self.timeline_navigation_busy(ctx)
            && self.drag_start.is_none()
            && self.track_drag_start.is_none()
            && !self.replay_active;
        if !navigating_timeline {
            self.refresh_capture_filter();
            if !throttle_live_scroll {
                self.rebuild_filter();
            }
            self.advance_frame_query();
        }
        self.sync_workbench_preferences(ctx);
        if let Some(jump_index) = ctx.data_mut(|d| {
            d.remove_temp::<usize>(egui::Id::new(timeline_ui::TIMELINE_JUMP_FRAME_KEY))
        }) {
            self.jump_to_frame(ctx, jump_index, false);
        }
        self.sync_packets_view(ctx);
        let embedded_inspector_region = self.show_embedded_inspector(ctx);
        let packet_list_region = egui::CentralPanel::default()
            .frame(theme::surfaces::canvas_panel_frame(0, 6))
            .show(ctx, |ui| {
                if waiting {
                    self.welcome(ui);
                } else {
                    theme::surfaces::card_frame().show(ui, |ui| {
                        ui.set_min_size(ui.available_size());
                        let popup_was_open =
                            popup_open_at_frame_start || ctx.memory(|m| m.any_popup_open());
                        topology_ui::set_popup_was_open(ctx, popup_was_open);
                        self.show_workspace_navigation_ui(ui, ctx);
                        let (sep_rect, _) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width().max(0.0), 1.0),
                            egui::Sense::hover(),
                        );
                        ui.painter().hline(
                            sep_rect.x_range(),
                            sep_rect.center().y,
                            Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
                        );
                        self.show_main_workspace(ui, navigating_timeline);
                    });
                }
            })
            .response
            .rect;
        if self.pan_origin.is_some()
            && !ctx.input(|input| {
                input.pointer.button_down(egui::PointerButton::Secondary)
                    || input.pointer.button_down(egui::PointerButton::Middle)
            })
        {
            self.pan_origin = None;
        }
        if self.pending_frame_query.is_some() {
            request_paced_repaint(ctx, 16);
        }
        self.show_selection_export(ctx);
        let has_time_range = self
            .selection
            .is_some_and(|(a, b)| a.is_finite() && b.is_finite() && a != b);
        let palette_command = {
            let can_follow_stream = self.can_follow_stream();
            let frame_count = self
                .viewport_provider
                .as_ref()
                .filter(|p| p.is_local())
                .and_then(viewport_provider::ViewportProvider::local_packet_count)
                .map(|n| n as usize)
                .unwrap_or_else(|| self.session.packets.len());
            let session = &self.session;
            let preview_frame = |idx: usize| -> Option<String> {
                let p = session.packets.get(idx)?;
                let (src, dst) = session.packet_endpoints(idx);
                let protocol = theme::protocol_display_label(&p.protocol);
                Some(format!("{protocol} {src} → {dst} · {}", p.info))
            };
            let report_blocker = self
                .command_palette
                .open
                .then(|| self.analysis_report_blocker())
                .flatten();
            let palette_ctx = command_palette::Context {
                frame_count,
                has_analysis_report: self.has_analysis_report_source(),
                report_blocker: report_blocker.as_deref(),
                report_export_pending: self.analysis_report_export_pending(),
                has_selection: self.selected.is_some(),
                can_follow_stream,
                capturing: self.capture.capabilities().active,
                live_mode: self.session.format() == "live" && self.view_is_appending(),
                is_remote: self.remote.open,
                inspector_embedded: self.use_embedded_inspector(),
                preview_frame: &preview_frame,
            };
            self.command_palette.frame_id_offset = self.remote_base_offset;
            command_palette::show_with_time_range(
                ctx,
                &mut self.command_palette,
                &palette_ctx,
                reduce_workbench_motion(ctx),
                has_time_range,
            )
        };
        if let Some(cmd) = palette_command {
            self.execute_palette_command(ctx, cmd);
        }
        if !waiting {
            self.handle_workspace_keyboard(ctx);
        }
        remember_workspace_text_focus(ctx);
        if self.drawer_dismissal.frame_activated {
            ctx.request_repaint();
        }
        self.dismiss_drawer_from_workspace(
            ctx,
            !drawer_was_open || dismissal_blocked || capture_phase != self.capture.phase(),
            timeline_region,
            packet_list_region,
            embedded_inspector_region,
        );
        if let Some((kind, message)) = self.pending_toast.take() {
            let message = if message == "已恢复实时跟随" {
                crate::i18n::tr(ctx, "Live follow resumed", "已恢复实时跟随").to_owned()
            } else {
                message
            };
            theme::push_toast(ctx, kind, message);
        }
        theme::draw_toast_above(ctx, Some(status_bar_rect.top()));
    }
}

fn workspace_popup_open(ctx: &egui::Context) -> bool {
    if ctx.is_context_menu_open()
        || ctx.memory(|memory| memory.top_modal_layer().is_some() || memory.any_popup_open())
    {
        return true;
    }
    // Stationary egui menus are foreground areas and do not use Memory::popup.
    ctx.memory(|memory| memory.areas().visible_layer_ids())
        .into_iter()
        .any(|layer| {
            layer.order == egui::Order::Foreground
                && layer.id != egui::Id::new("command-palette")
                && layer.id != egui::Id::new("command-palette-backdrop")
                && egui::AreaState::load(ctx, layer.id).is_some_and(|area| area.interactable)
        })
}

fn workspace_text_had_focus(ctx: &egui::Context) -> bool {
    let key = egui::Id::new(("workspace-text-focus", ctx.viewport_id()));
    ctx.data(|data| data.get_temp::<egui::Id>(key))
        .is_some_and(|id| ctx.memory(|m| m.had_focus_last_frame(id)))
}

fn workspace_text_focus(ctx: &egui::Context) -> Option<egui::Id> {
    ctx.memory(|m| m.focused())
        .filter(|&id| egui::text_edit::TextEditState::load(ctx, id).is_some())
}

fn remember_workspace_text_focus(ctx: &egui::Context) {
    let key = egui::Id::new(("workspace-text-focus", ctx.viewport_id()));
    let focused = workspace_text_focus(ctx);
    ctx.data_mut(|data| {
        if let Some(id) = focused {
            data.insert_temp(key, id);
        } else {
            data.remove::<egui::Id>(key);
        }
    });
}

fn startup_capture_path(args: impl IntoIterator<Item = std::ffi::OsString>) -> Option<PathBuf> {
    args.into_iter()
        .find(|arg| arg != "--remote-preview-v4" && arg != "--paged-capture")
        .map(PathBuf::from)
}

#[cfg(test)]
mod preview_launch_tests {
    use super::*;

    #[test]
    fn preview_flag_does_not_hide_or_become_a_capture_path() {
        assert_eq!(startup_capture_path(["--remote-preview-v4".into()]), None);
        assert_eq!(
            startup_capture_path(["--remote-preview-v4".into(), "first.pcap".into()]),
            Some(PathBuf::from("first.pcap"))
        );
        assert_eq!(
            startup_capture_path(["first.pcap".into(), "--remote-preview-v4".into()]),
            Some(PathBuf::from("first.pcap"))
        );
        assert_eq!(
            startup_capture_path(["first.pcap".into(), "second.pcap".into()]),
            Some(PathBuf::from("first.pcap"))
        );
    }
}
/// Each source owns its complete Analyzer state; both use the same rendering path.
fn remote_snapshot_ready(
    terminal: Option<bool>,
    expected: u64,
    committed_end: u64,
    failed: bool,
) -> bool {
    !failed && terminal == Some(true) && committed_end == expected
}

// Match the feed's four outstanding requests. Keep excess batches with their feed.
type ReadyRemoteBatches = std::collections::VecDeque<Box<crate::remote::feed::Batch>>;
const REMOTE_BATCHES_PER_FRAME: usize = 4;
const REMOTE_BATCH_UI_BUDGET: std::time::Duration = std::time::Duration::from_millis(10);
const REMOTE_CATCH_UP_THRESHOLD: u64 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalBannerPlatform {
    Linux,
    Windows,
    MacOs,
    Other,
}

impl LocalBannerPlatform {
    fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Other
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LocalPermissionBanner {
    headline: &'static str,
    detail: &'static str,
}

#[cfg(test)]
fn local_permission_banner_spec(platform: LocalBannerPlatform) -> LocalPermissionBanner {
    local_permission_banner_spec_localized(crate::i18n::Language::ZhCn, platform)
}

fn local_permission_banner_spec_localized(
    lang: crate::i18n::Language,
    platform: LocalBannerPlatform,
) -> LocalPermissionBanner {
    match platform {
        LocalBannerPlatform::Linux => LocalPermissionBanner {
            headline: crate::i18n::t(lang, "Capture permission required", "本地抓包权限不足"),
            detail: crate::i18n::t(
                lang,
                "Ask an administrator to check CAP_NET_RAW for the capture process. Opening local capture files still works.",
                "请管理员检查采集进程的 CAP_NET_RAW 权限。仍可打开本地抓包文件。",
            ),
        },
        LocalBannerPlatform::Windows => LocalPermissionBanner {
            headline: crate::i18n::t(
                lang,
                "Administrator privileges required",
                "本地抓包需要管理员权限",
            ),
            detail: crate::i18n::t(
                lang,
                "Right-click the app and choose Run as administrator. Opening capture files works without elevation.",
                "请右键点击程序，选择「以管理员身份运行」。仅查看抓包文件时，直接打开即可。",
            ),
        },
        LocalBannerPlatform::MacOs => LocalPermissionBanner {
            headline: crate::i18n::t(lang, "Capture not authorized", "本地抓包未获授权"),
            detail: crate::i18n::t(
                lang,
                "Click Start Capture to re-authorize, or open an existing capture file.",
                "点「开始采集」重新授权，或打开已有的抓包文件。",
            ),
        },
        LocalBannerPlatform::Other => LocalPermissionBanner {
            headline: crate::i18n::t(lang, "Capture permission required", "本地抓包权限不足"),
            detail: crate::i18n::t(
                lang,
                "Check account permissions, or open an existing capture file.",
                "请检查当前账号的权限，或打开已有的抓包文件。",
            ),
        },
    }
}

fn may_drain_remote_batch(processed: usize, elapsed: std::time::Duration) -> bool {
    processed < REMOTE_BATCHES_PER_FRAME && (processed == 0 || elapsed < REMOTE_BATCH_UI_BUDGET)
}

fn restore_frozen_remote_status(
    app: &mut Analyzer,
    complete: bool,
    status: Option<&str>,
    needs_restore: &mut bool,
) {
    app.remote_complete = complete;
    if *needs_restore
        && matches!(
            app.status.as_str(),
            "未选择有效远端会话；当前显示上一次读取的数据"
                | "远端连接中断；已完整读取的已停止会话仍可离线查看和保存"
                | "远端连接中断；当前显示此前已读取的数据"
        )
    {
        if let Some(status) = status {
            app.status = status.to_owned();
        }
    }
    *needs_restore = false;
}

fn finish_remote_snapshot(
    session: &mut Session,
    state: &str,
    stats: Option<&crate::remote::RemoteCaptureStats>,
    base_offset: u64,
    hydration: &RemoteHydrationCache,
) -> (bool, String) {
    use protocol_analyzer_core::{Knowledge, StopReason};
    let stopped = state == "stopped";
    let stop_reason = stats.and_then(|s| s.stop_reason.as_deref());
    let reason = if !stopped {
        StopReason::Failed(format!("远端会话状态：{state}"))
    } else if stop_reason == Some("requested") {
        StopReason::UserStopped
    } else {
        StopReason::Completed
    };
    let dropped = stats
        .and_then(|s| s.kernel_dropped)
        .map_or(Knowledge::Unknown, Knowledge::Known);
    session.finish_live(
        reason,
        dropped.clone(),
        stats.and_then(|s|s.queue_dropped).map_or(Knowledge::Unknown, Knowledge::Known),
        Knowledge::Unknown,
    );
    let count = session.packets.len();
    let terminal = if stop_reason == Some("quota") {
        Cow::Borrowed("远端存储空间已满，已自动停止录制")
    } else if stopped {
        Cow::Borrowed("远端会话已停止")
    } else {
        Cow::Owned(format!("远端会话异常结束（{state}）"))
    };
    let mut status = if base_offset > 0 {
        format!(
            "{terminal}，已载入最新 {} 帧（会话累计 {} 帧）",
            theme::grouped_u64(count as u64),
            theme::grouped_u64(base_offset.saturating_add(count as u64)),
        )
    } else if stopped {
        format!("{terminal}，已读取全部 {count} 条已提交帧")
    } else {
        format!("{terminal}，已读取 {count} 条已提交帧；录制完整性未知")
    };
    match dropped {
        Knowledge::Known(n) => status.push_str(&format!("；内核丢包 {n}")),
        Knowledge::Unknown => status.push_str("；内核丢包未知"),
    }
    if let Some(n)=stats.and_then(|s|s.queue_dropped).filter(|&n|n>0) {
        status.push_str(&format!("。写入队列丢失 {} 帧",theme::grouped_u64(n)));
    }
    let actual_truncated = hydration.capture_truncated_count(session);
    status.push_str(&format!("；已读取帧截断 {actual_truncated}"));
    if let Some(reported) = stats.and_then(|s| s.truncated) {
        if reported != actual_truncated {
            status.push_str(&format!("；远端报告截断 {reported}"));
        }
    }
    match stats.and_then(|s| s.observed_uncommitted) {
        Some(n) if n > 0 => status.push_str(&format!("；已观测但未提交 {n} 帧")),
        None => status.push_str("；已观测但未提交帧数未知"),
        _ => {}
    }
    (stopped && base_offset == 0, status)
}

#[derive(Clone)]
enum RemoteFeedError {
    Retryable(String),
    RequiresReload(String),
}

impl RemoteFeedError {
    fn details(&self) -> crate::remote::config::RemoteFeedErrorDetails<'_> {
        crate::remote::config::RemoteFeedErrorDetails::new(
            self.message(),
            matches!(self, Self::RequiresReload(_)),
        )
    }

    fn message(&self) -> &str {
        match self {
            Self::Retryable(message) | Self::RequiresReload(message) => message,
        }
    }
}

struct SharedAnalyzer {
    local: Analyzer,
    remote_pane: Option<Analyzer>,
    identity: Option<crate::remote::feed::SourceId>,
    feed: Option<(crate::remote::feed::RemoteFeed, ReadyRemoteBatches)>,
    feed_error: Option<RemoteFeedError>,
    finished: Option<(u64, bool)>,
    finished_status: Option<String>,
    status_needs_reconnect_restore: bool,
    remote_bridge_reset: bool,
    finalized_conflict: bool,
    last_status_count: u64,
    source_ready: bool,
    last_remote: bool,
    initial_stopped_fit: Option<(f64, f64)>,
    #[cfg(feature="qa-resident")]
    qa_remote: Option<remote_check::Run>,
    memory_probe: Option<memory_probe::Probe>,
    memory_probe_error: Option<String>,
    #[cfg(windows)]
    windows_tray: Option<crate::tray_windows::WindowsTray>,
    #[cfg(windows)]
    windows_tray_lifecycle: crate::tray_windows::TrayLifecycle,
    #[cfg(windows)]
    windows_tray_sampler: crate::tray_windows::TrayRateSampler,
    #[cfg(windows)]
    windows_tray_bytes: (u64, usize, u64),
    #[cfg(target_os = "macos")]
    mac_startup_front_pending: bool,
    #[cfg(target_os = "macos")]
    mac_last_capture_phase: platform::CapturePhase,
    #[cfg(target_os = "macos")]
    mac_auth_refocus_at: Option<Instant>,
    #[cfg(target_os = "macos")]
    mac_hidden_to_menu_bar: bool,
    #[cfg(target_os = "macos")]
    mac_restore_until: Option<Instant>,
    #[cfg(test)]
    shared_viewport_qa: bool,
}

impl SharedAnalyzer {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let (mut memory_probe, memory_probe_error) = match memory_probe::Probe::from_env() {
            Ok(probe) => (probe, None),
            Err(error) => (None, Some(error)),
        };
        // Egui can prewarm several sizes for each fallback font. Fetch just
        // the glyphs the current view uses, keeping Retina pixel density.
        cc.egui_ctx.options_mut(|o|o.preload_font_glyphs=false);
        let mut local = Analyzer::new(cc);
        #[cfg(target_os="macos")]
        match crate::resident::Client::connect(&cc.egui_ctx){
            Ok(v)=>local.capture.companion=v,
            Err(e)=>local.status=format!("无法接入菜单栏。{e}"),
        }
        #[cfg(target_os = "macos")]
        let mac_startup_front_pending =
            !cfg!(test) && local.probe.is_none() && memory_probe.is_none();
        #[cfg(all(target_os = "macos", not(test)))]
        if mac_startup_front_pending {
            crate::platform_window::apply_mac_regular_policy();
            crate::platform_window::bring_workbench_to_front(&cc.egui_ctx);
        }
        #[cfg(windows)]
        let windows_tray = if !cfg!(test) && local.probe.is_none() && memory_probe.is_none() {
            crate::tray_windows::WindowsTray::spawn_with_visibility(
                cc.egui_ctx.clone(),
                presentation::current(&cc.egui_ctx).show_menu_bar,
            )
        } else {
            None
        };
        if let Some(probe) = memory_probe.as_mut() {
            probe.start(&mut local, &cc.egui_ctx);
        }
        #[cfg(feature="qa-resident")]
        let qa_remote=remote_check::Run::new(&mut local);
        let last_remote = local.remote.open;
        let mut shared = Self {
            local,
            remote_pane: None,
            identity: None,
            feed: None,
            feed_error: None,
            finished: None,
            finished_status: None,
            status_needs_reconnect_restore: false,
            remote_bridge_reset: false,
            finalized_conflict: false,
            last_status_count: 0,
            source_ready: false,
            last_remote,
            initial_stopped_fit: None,
            memory_probe,
            memory_probe_error,
            #[cfg(windows)]
            windows_tray,
            #[cfg(windows)]
            windows_tray_lifecycle: crate::tray_windows::TrayLifecycle::default(),
            #[cfg(windows)]
            windows_tray_sampler: crate::tray_windows::TrayRateSampler::default(),
            #[cfg(windows)]
            windows_tray_bytes: (0, 0, 0),
            #[cfg(target_os = "macos")]
            mac_startup_front_pending,
            #[cfg(target_os = "macos")]
            mac_last_capture_phase: platform::CapturePhase::Idle,
            #[cfg(target_os = "macos")]
            mac_auth_refocus_at: None,
            #[cfg(target_os = "macos")]
            mac_hidden_to_menu_bar: false,
            #[cfg(target_os = "macos")]
            mac_restore_until: None,
            #[cfg(feature="qa-resident")]
            qa_remote,
            #[cfg(test)]
            shared_viewport_qa: false,
        };
        if std::env::var_os("PROTOCOL_ANALYZER_PROBE_REMOTE").is_some() {
            let _ = shared.init_remote_pane(&cc.egui_ctx);
        }
        shared
    }

    fn init_remote_pane(&mut self, ctx: &egui::Context) -> &mut Analyzer {
        if self.remote_pane.is_none() {
            let mut remote = Analyzer::new_dormant();
            #[cfg(not(test))]
            let remote_loaded = workbench_preferences::remote_application_path()
                .and_then(|path| workbench_preferences::load(&path));
            #[cfg(test)]
            let remote_loaded: std::io::Result<
                Option<workbench_preferences::WorkbenchPreferences>,
            > = Ok(None);
            let (remote_preferences, remote_writable) = match remote_loaded {
                Ok(value) => (value.unwrap_or_default(), !cfg!(test)),
                Err(error) => {
                    remote.status = if crate::i18n::is_en(ctx) {
                        format!(
                            "Failed to read remote workbench settings; original file preserved: {error}"
                        )
                    } else {
                        format!("远端工作台设置读取失败，已保留原文件：{error}")
                    };
                    (Default::default(), false)
                }
            };
            remote.inspector_embedded = remote_preferences.inspector_embedded;
            remote.load_saved_rules(&remote_preferences.rules);
            #[cfg(windows)]
            {
                remote.window_hidden_to_tray = self.windows_tray_lifecycle.hidden_to_tray;
            }
            #[cfg(target_os = "macos")]
            {
                remote.window_hidden_to_tray = self.mac_hidden_to_menu_bar;
            }
            ctx.data_mut(|data| {
                data.insert_temp(
                    egui::Id::new("remote-workbench-preferences"),
                    WorkbenchPreferenceState {
                        value: remote_preferences,
                        writable: remote_writable,
                    },
                )
            });
            if std::env::var_os("PROTOCOL_ANALYZER_PROBE_REMOTE").is_some() {
                remote.probe = self.local.probe.take();
            }
            // Even and odd generations keep egui's source-specific transient IDs apart.
            remote.session_generation = 1;
            let session = Session::new_live(protocol_analyzer_core::SourceMetadata {
                backend: "远端未选择会话".into(),
                interface: None,
                clock: None,
            })
            .expect("empty remote session is valid");
            remote.load_source(
                session,
                "选择远端会话后显示数据".into(),
                ViewedSource::Remote("尚未选择会话".into()),
            );
            self.remote_pane = Some(remote);
        }
        self.remote_pane.as_mut().expect("initialized above")
    }

    #[cfg(test)]
    fn remote_mut(&mut self) -> &mut Analyzer {
        let ctx = egui::Context::default();
        self.init_remote_pane(&ctx)
    }

    fn initial_stopped_view_untouched(&self) -> bool {
        let Some(remote) = self.remote_pane.as_ref() else {
            return false;
        };
        let Some((detail_span, overview_span)) = self.initial_stopped_fit else {
            return false;
        };
        let Some(frame) = remote.live_frame else {
            return false;
        };
        remote.follow_live
            && remote.selection.is_none()
            && remote.overview_context.is_none()
            && frame.detail_span == detail_span
            && frame.overview_span == overview_span
            && remote.view
                == navigation::latest(frame.end.unwrap_or(0.0), detail_span, LIVE_TAIL_FRACTION)
    }
    fn fit_initial_stopped_view_if_untouched(&mut self) {
        if self.initial_stopped_view_untouched() {
            if let Some(remote) = self.remote_pane.as_mut() {
                remote.view = (0.0, remote.session.duration().max(0.001));
                remote.follow_live = false;
                remote.live_wall_anchor = None;
                remote.live_frame = None;
                remote.overview_context = None;
            }
        }
    }
    fn sync_remote(&mut self, ctx: &egui::Context) {
        if !self.local.remote.open
            && self.local.remote.selected_source().is_none()
            && self.remote_pane.is_none()
        {
            return;
        }
        let _ = self.init_remote_pane(ctx);
        let remote = self.remote_pane.as_mut().expect("initialized above");
        if remote.capture_save.is_some() {
            return;
        }
        remote.remote_appending = false;
        #[cfg(test)]
        if self.shared_viewport_qa {
            remote.remote_catching_up = false;
            if let Some((identity, count, connected)) = self.local.remote.selected_source() {
                let changed = remote
                    .viewport_provider
                    .as_ref()
                    .is_none_or(|p| p.source != identity || p.through_id != count);
                if changed && connected {
                    remote.viewport_provider = None;
                    remote.detail_snapshot = None;
                    remote.selected = None;
                    remote.selection = None;
                    match remote.prepare_viewport_provider(&self.local.remote) {
                        Ok(()) => {
                            let duration =
                                remote.viewport_provider.as_ref().unwrap().frame.bounds.1;
                            remote.view = (0.0, duration);
                            self.identity = Some(identity);
                        }
                        Err(error) => remote.status = error,
                    }
                }
            } else {
                remote.viewport_provider = None;
                self.identity = None;
            }
            self.feed = None;
            return;
        }
        if let Some(provider) = remote
            .viewport_provider
            .as_mut()
            .filter(|p| p.is_remote_indexed())
        {
            if !self.remote_bridge_reset
                && !provider.source.profile_id.is_empty()
                && provider.source.profile_id != self.local.remote.active_profile_id()
            {
                provider.reset_remote_bridge();
                self.remote_bridge_reset = true;
            }
        }
        if ctx
            .data_mut(|data| data.remove_temp::<bool>(egui::Id::new("remote-reload")))
            .unwrap_or(false)
        {
            if let Some(provider) = remote
                .viewport_provider
                .as_mut()
                .filter(|p| p.is_remote_indexed())
            {
                provider.reset_remote_bridge();
                self.remote_bridge_reset = true;
            }
            self.feed = None;
            self.identity = None;
            self.feed_error = None;
            self.finished = None;
            self.finished_status = None;
            self.status_needs_reconnect_restore = false;
            self.finalized_conflict = false;
            self.source_ready = false;
        }
        let retry = ctx
            .data_mut(|data| data.remove_temp::<bool>(egui::Id::new("remote-retry")))
            .unwrap_or(false);
        let Some((identity, count, connected)) = self.local.remote.selected_source() else {
            if !self.remote_bridge_reset {
                if let Some(provider) = remote
                    .viewport_provider
                    .as_mut()
                    .filter(|p| p.is_remote_indexed())
                {
                    provider.reset_remote_bridge();
                    self.remote_bridge_reset = true;
                }
            }
            self.feed = None;
            remote.remote_complete = false;
            remote.remote_catching_up = false;
            remote.remote_hydration.inflight = None;
            while self.local.remote.poll_full_packet().is_some() {}
            if self.identity.is_some() {
                if !self.status_needs_reconnect_restore {
                    remote.status = "未选择有效远端会话；当前显示上一次读取的数据".into();
                    self.status_needs_reconnect_restore = true;
                }
            } else {
                remote.status = self.local.remote.source_status().into();
            }
            return;
        };
        let attached = remote
            .viewport_provider
            .as_ref()
            .is_some_and(|p| p.is_remote_indexed());
        if attached && !connected {
            if !self.remote_bridge_reset {
                if let Some(provider) = remote.viewport_provider.as_mut() {
                    provider.reset_remote_bridge();
                }
                self.remote_bridge_reset = true;
            }
            self.feed = None;
            self.status_needs_reconnect_restore = true;
            remote.remote_catching_up = false;
            remote.status = "远端已断开，保留上次读取的内容".into();
            return;
        }
        if self.local.remote.supports_indexed_view()
            && self.local.remote.selected_source_finished().is_some()
            && (count == 0 || self.local.remote.selected_time_bounds().is_some())
        {
            if !self.local.remote.open {
                remote.remote_catching_up = false;
                return;
            }
            self.remote_bridge_reset = false;
            self.attach_indexed_remote(identity, count, retry, ctx);
            return;
        }
        if attached {
            // A legacy agent cannot serve a previously opened indexed view.
            self.identity=None;
        }
        if self.identity.as_ref() != Some(&identity) {
            self.last_status_count = count;
            self.initial_stopped_fit = None;
            self.feed = None;
            self.feed_error = None;
            self.finished = None;
            self.finished_status = None;
            self.status_needs_reconnect_restore = false;
            self.finalized_conflict = false;
            self.source_ready = false;
            remote.capture_ingest_failed = false;
            match Session::new_live_indexed(identity.metadata()) {
                Ok(session) => {
                    remote.load_source(
                        session,
                        "正在读取远端帧".into(),
                        ViewedSource::Remote(format!("{} · {}", identity.host, identity.interface)),
                    );
                    remote.follow_latest();
                    if self.local.remote.selected_source_state() == Some("stopped") {
                        self.initial_stopped_fit =
                            remote.live_frame.map(|f| (f.detail_span, f.overview_span));
                    }
                    self.identity = Some(identity.clone());
                    self.source_ready = true;
                }
                Err(error) => {
                    let session = Session::new_live(identity.metadata())
                        .expect("empty remote session is valid");
                    remote.load_source(
                        session,
                        format!("无法创建远端索引：{error}；请重新加载会话"),
                        ViewedSource::Remote(format!("{} · {}", identity.host, identity.interface)),
                    );
                    self.feed_error = Some(RemoteFeedError::RequiresReload(error));
                    self.identity = Some(identity.clone());
                    return;
                }
            }
        }
        if !self.source_ready {
            return;
        }
        while let Some((source, packet_id, result)) = self.local.remote.poll_full_packet() {
            if source == identity {
                remote.apply_remote_full_packet(packet_id, result, ctx);
            }
        }
        if connected {
            remote.maybe_request_remote_full_packet_with(&mut self.local.remote, &identity, ctx);
        } else if remote.remote_hydration.inflight.is_some() {
            remote.remote_hydration.inflight = None;
        }
        if !self.local.remote.open || !connected {
            self.feed = None;
            remote.remote_catching_up = false;
            if !connected && !self.status_needs_reconnect_restore {
                remote.status = if self.finished.is_some_and(|(_, complete)| complete)
                    && !remote.remote_header_only
                {
                    "远端连接中断；已完整读取的已停止会话仍可离线查看和保存".into()
                } else {
                    "远端连接中断；当前显示此前已读取的数据".into()
                };
                self.status_needs_reconnect_restore = true;
            }
            return;
        }
        let reconnected = self.status_needs_reconnect_restore;
        // Hello can succeed before discovery refreshes the selected session's checkpoint.
        if reconnected && self.local.remote.has_pending() {
            return;
        }
        if let Some((frozen, complete)) = self.finished {
            self.feed = None;
            remote.remote_appending = false;
            remote.remote_catching_up = false;
            if count != frozen {
                self.finalized_conflict = true;
            }
            if self.finalized_conflict {
                remote.remote_complete = false;
                remote.status =
                    format!("远端帧数从 {frozen} 变为 {count}；保留原视图，请重新选择会话加载");
            } else {
                restore_frozen_remote_status(
                    remote,
                    complete,
                    self.finished_status.as_deref(),
                    &mut self.status_needs_reconnect_restore,
                );
            }
            return;
        }
        self.status_needs_reconnect_restore = false;
        let committed_end = remote.remote_committed_end();
        if count < committed_end
            && (reconnected
                || count < self.last_status_count
                || self.local.remote.selected_source_finished() != Some(false))
        {
            self.feed = None;
            self.feed_error = Some(RemoteFeedError::RequiresReload(
                "远端已提交帧数回退，已停止读取".into(),
            ));
        } else if count >= committed_end
            && (reconnected || retry)
            && matches!(self.feed_error, Some(RemoteFeedError::Retryable(_)))
        {
            self.feed_error = None;
            remote.status = "远端已恢复读取".into();
        }
        self.last_status_count = count;
        remote.remote_appending = self.feed_error.is_none()
            && matches!(
                self.local.remote.selected_source_state(),
                Some("running" | "stopping")
            );
        if !remote.remote_appending {
            remote.remote_catching_up = false;
        }
        if self.feed.is_none()
            && self.feed_error.is_none()
            && count >= committed_end
            && !remote.remote_complete
        {
            let resume_after = remote.remote_feed_resume_after(&self.local.remote, count);
            match self.local.remote.start_feed(ctx, resume_after) {
                Ok(feed) => self.feed = Some((feed, ReadyRemoteBatches::new())),
                Err(error) => self.feed_error = Some(RemoteFeedError::Retryable(error)),
            }
        }
        if let Some((feed, ready)) = &mut self.feed {
            // The last batch can report a newer count than the status poll.
            let before = remote.remote_committed_end();
            remote.remote_catching_up |=
                remote.remote_appending && count.saturating_sub(before) > REMOTE_CATCH_UP_THRESHOLD;
            feed.update_count(count);
            self.feed_error = remote
                .drain_remote_feed(
                    ready,
                    &identity,
                    count,
                    || feed.take_update(),
                    |end| feed.commit(end, true),
                )
                .err();
            if self.feed_error.is_some() {
                remote.remote_appending = false;
            }
            if !remote.remote_appending {
                remote.remote_catching_up = false;
            }
            if remote.remote_committed_end() != before {
                remote.publish_live_frame();
                // A size boundary may have left another ready batch in this feed.
                ctx.request_repaint();
            }
        }
        if remote_snapshot_ready(
            self.local.remote.selected_source_finished(),
            count,
            remote.remote_committed_end(),
            self.feed_error.is_some(),
        ) && !remote.remote_complete
        {
            let state = self.local.remote.selected_source_state().unwrap_or("");
            let stats = self.local.remote.selected_terminal_capture_stats();
            let (complete, status) = finish_remote_snapshot(
                &mut remote.session,
                state,
                stats.as_ref(),
                remote.remote_base_offset,
                &remote.remote_hydration,
            );
            remote.remote_catching_up = false;
            let status = if remote.remote_header_only {
                format!("{status}。{REMOTE_HEADER_ONLY_HINT}")
            } else {
                status
            };
            remote.remote_complete = complete;
            remote.status = status.clone();
            if complete {
                self.fit_initial_stopped_view_if_untouched();
            }
            self.initial_stopped_fit = None;
            self.finished = Some((count, complete));
            self.feed = None;
            self.finished_status = Some(status);
        }
        if let Some(error) = &self.feed_error {
            self.feed = None;
            if let Some(remote) = self.remote_pane.as_mut() {
                remote.remote_complete = false;
                remote.remote_appending = false;
                remote.remote_catching_up = false;
                let action = match error {
                    RemoteFeedError::Retryable(_) => "可点击上方「重试读取」",
                    RemoteFeedError::RequiresReload(_) => "点左上角的会话名称，重新加载会话",
                };
                remote.status = format!("远端读取中断：{}；{action}", error.message());
            }
        }
    }
    #[cfg(target_os = "macos")]
    pub(super) fn reveal_mac_workbench(&mut self, ctx: &egui::Context) {
        self.mac_hidden_to_menu_bar = false;
        self.mac_restore_until = Some(Instant::now() + Duration::from_millis(600));
        self.local.window_hidden_to_tray = false;
        if let Some(remote) = self.remote_pane.as_mut() {
            remote.window_hidden_to_tray = false;
        }
        crate::platform_window::bring_workbench_to_front(ctx);
    }

    #[cfg(target_os = "macos")]
    fn update_mac_window_lifecycle(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        if self.mac_startup_front_pending {
            self.mac_startup_front_pending = false;
            crate::platform_window::bring_workbench_to_front(ctx);
        }

        // After macOS authorization (osascript / SecurityAgent) completes or is cancelled,
        // reclaim foreground focus so the workbench stays in front instead of hiding behind
        // whichever app was previously active.
        let phase = self.local.capture.phase();
        if self.mac_last_capture_phase == platform::CapturePhase::Starting
            && phase != platform::CapturePhase::Starting
            && !self.mac_hidden_to_menu_bar
        {
            crate::platform_window::bring_workbench_to_front(ctx);
            self.mac_auth_refocus_at = Some(now + Duration::from_millis(180));
            ctx.request_repaint_after(Duration::from_millis(190));
        }
        self.mac_last_capture_phase = phase;

        if let Some(due) = self.mac_auth_refocus_at {
            if now >= due {
                self.mac_auth_refocus_at = None;
                if !self.mac_hidden_to_menu_bar {
                    crate::platform_window::bring_workbench_to_front(ctx);
                }
            } else {
                ctx.request_repaint_after(due.saturating_duration_since(now));
            }
        }

        // When minimized with the top Menu Bar resident attached and visible, switch
        // the workbench process to Accessory so its Dock icon & minimized tile disappear,
        // leaving only the top Menu Bar icon until restored. When the top Menu Bar is
        // turned off, keep the normal Dock icon so the user can restore from the Dock.
        if self.mac_restore_until.is_some_and(|until| now >= until) {
            self.mac_restore_until = None;
        }
        let show_menu_bar = presentation::current(ctx).show_menu_bar;
        if self.mac_hidden_to_menu_bar && !show_menu_bar {
            self.reveal_mac_workbench(ctx);
        } else if self.local.has_menu_bar_companion() && show_menu_bar {
            let (minimized, focused) = ctx.input(|i| {
                (
                    i.viewport().minimized == Some(true),
                    i.viewport().focused == Some(true),
                )
            });
            if minimized && !self.mac_hidden_to_menu_bar && self.mac_restore_until.is_none() {
                self.mac_hidden_to_menu_bar = true;
                self.local.window_hidden_to_tray = true;
                if let Some(remote) = self.remote_pane.as_mut() {
                    remote.window_hidden_to_tray = true;
                }
                #[cfg(not(test))]
                crate::platform_window::hide_mac_workbench_to_menu_bar();
            } else if !minimized && focused && self.mac_hidden_to_menu_bar {
                self.mac_hidden_to_menu_bar = false;
                self.local.window_hidden_to_tray = false;
                if let Some(remote) = self.remote_pane.as_mut() {
                    remote.window_hidden_to_tray = false;
                }
                #[cfg(not(test))]
                crate::platform_window::apply_mac_regular_policy();
            }
        }
    }

    #[cfg(windows)]
    fn build_windows_tray_telemetry(
        &mut self,
        ctx: &egui::Context,
        capture_active: bool,
    ) -> crate::tray_windows::TrayTelemetry {
        let generation = self.local.session_generation;
        let packets = &self.local.session.packets;
        if self.windows_tray_bytes.0 != generation || packets.len() < self.windows_tray_bytes.1 {
            self.windows_tray_sampler.reset();
            let total_bytes: u64 = packets.iter().map(|p| u64::from(p.original_len)).sum();
            self.windows_tray_bytes = (generation, packets.len(), total_bytes);
        } else if packets.len() > self.windows_tray_bytes.1 {
            let added: u64 = packets[self.windows_tray_bytes.1..]
                .iter()
                .map(|p| u64::from(p.original_len))
                .sum();
            self.windows_tray_bytes.1 = packets.len();
            self.windows_tray_bytes.2 = self.windows_tray_bytes.2.saturating_add(added);
        }
        let indexed_frames = self
            .local
            .viewport_provider
            .as_ref()
            .map(|p| p.through_id)
            .unwrap_or(0);
        let total_frames = indexed_frames.max(packets.len() as u64);
        let total_bytes = self.windows_tray_bytes.2;
        let now_s = ctx.input(|i| i.time);
        let (bytes_per_sec, packets_per_sec, sparkline, sparkline_len) =
            self.windows_tray_sampler
                .sample(now_s, total_frames, total_bytes, capture_active);
        crate::tray_windows::TrayTelemetry {
            capturing: capture_active,
            can_capture: self.local.capture.capabilities().available,
            remote_connected: self.local.remote.is_connected(),
            interface: self.local.capture.interface.clone(),
            total_frames,
            bytes_per_sec,
            packets_per_sec,
            sparkline,
            sparkline_len,
        }
    }

    #[cfg(windows)]
    fn update_windows_tray(&mut self, ctx: &egui::Context) -> bool {
        use crate::tray_windows::{TrayAction, TrayCloseDecision, TrayLifecycle};

        if self.local.take_close_cancelled() || self.local.remote.take_close_cancelled() {
            self.windows_tray_lifecycle.cancel_quit();
        }
        let actions = self
            .windows_tray
            .as_ref()
            .map(crate::tray_windows::WindowsTray::poll)
            .unwrap_or_default();
        let mut tray_quit_received = false;
        for action in actions {
            self.windows_tray_lifecycle.on_action(action);
            match action {
                TrayAction::Show => {
                    crate::platform_window::bring_workbench_to_front(ctx);
                }
                TrayAction::StartCapture => {
                    if !self.local.capture_busy() && self.local.capture.capabilities().available {
                        self.local.request_action(Action::Start, ctx);
                        if self.local.pending.is_some() {
                            self.windows_tray_lifecycle.hidden_to_tray = false;
                            crate::platform_window::bring_workbench_to_front(ctx);
                        }
                    }
                }
                TrayAction::StopCapture => {
                    if self.local.capture_busy() {
                        self.local.capture.stop();
                        self.local.status =
                            crate::i18n::tr(ctx, "Stopping capture…", "正在停止采集…").into();
                    }
                }
                TrayAction::OpenSettings => {
                    self.local.show_settings = true;
                    crate::platform_window::bring_workbench_to_front(ctx);
                }
                TrayAction::Quit => {
                    tray_quit_received = true;
                    if self.local.capture_busy() {
                        self.local.capture.stop();
                        self.local.status = crate::i18n::tr(
                            ctx,
                            "Stopping capture before quitting…",
                            "正在停止采集并退出…",
                        )
                        .into();
                    }
                }
            }
        }
        let capture_active = self.local.capture_busy();
        let pending_writes = self.local.capture_save.is_some()
            || self.local.selection_export_rx.is_some()
            || self.local.indexed_save_rx.is_some()
            || self
                .local
                .opened_index
                .as_ref()
                .is_some_and(IndexedArchive::export_in_progress)
            || !self.local.analysis_report_jobs.is_empty()
            || self.local.remote.has_pending_download()
            || self.remote_pane.as_ref().is_some_and(|p| {
                p.capture_save.is_some()
                    || p.selection_export_rx.is_some()
                    || p.indexed_save_rx.is_some()
                    || p.opened_index
                        .as_ref()
                        .is_some_and(IndexedArchive::export_in_progress)
                    || !p.analysis_report_jobs.is_empty()
            });
        let has_unsaved = self.local.unsaved;
        let has_remote_active = self.local.remote.background_recording_known().is_some();
        let settings = presentation::current(ctx);
        let lang = settings.language;
        let show_tray = settings.show_menu_bar;
        let idle_hide_to_tray = settings.idle_close == presentation::IdleClose::HideToTray;

        let telemetry = self.build_windows_tray_telemetry(ctx, capture_active);
        if let Some(tray) = self.windows_tray.as_mut() {
            tray.update_language(lang);
            tray.set_visible(show_tray);
            let tip = TrayLifecycle::tooltip_text_localized(
                lang,
                capture_active,
                &self.local.capture.interface,
            );
            tray.sync_status(
                capture_active,
                self.windows_tray_lifecycle.quit_requested,
                tip,
                telemetry,
            );
        }
        if !show_tray && self.windows_tray_lifecycle.hidden_to_tray {
            self.windows_tray_lifecycle.hidden_to_tray = false;
            self.local.window_hidden_to_tray = false;
            if let Some(remote) = self.remote_pane.as_mut() {
                remote.window_hidden_to_tray = false;
            }
            crate::platform_window::bring_workbench_to_front(ctx);
        }
        if self.windows_tray_lifecycle.force_quit {
            self.local.unsaved = false;
            self.local.pending = None;
            self.local.close_local_paged_readers();
            self.local.drawer_presenter.shutdown();
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return true;
        }
        if self.windows_tray_lifecycle.should_auto_close_now(
            capture_active,
            pending_writes,
            has_unsaved,
            has_remote_active,
        ) {
            if !self.windows_tray_lifecycle.close_dispatched {
                self.windows_tray_lifecycle.close_dispatched = true;
                self.local.close_local_paged_readers();
                self.local.drawer_presenter.shutdown();
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            return true;
        }
        if self.windows_tray_lifecycle.should_dispatch_confirm_close(
            capture_active,
            pending_writes,
            has_unsaved,
            has_remote_active,
        ) {
            self.windows_tray_lifecycle.close_dispatched = true;
            crate::platform_window::bring_workbench_to_front(ctx);
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return false;
        }
        if tray_quit_received && (capture_active || pending_writes) {
            crate::platform_window::bring_workbench_to_front(ctx);
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            let tray_active = self.windows_tray.is_some() && show_tray;
            match self.windows_tray_lifecycle.on_close_requested(
                tray_active,
                capture_active,
                pending_writes,
                idle_hide_to_tray,
            ) {
                TrayCloseDecision::HideToTray => {
                    self.local.window_hidden_to_tray = true;
                    self.local.drawer_open = false;
                    self.local.drawer_alive = false;
                    self.local.drawer_ready = false;
                    if let Some(remote) = self.remote_pane.as_mut() {
                        remote.window_hidden_to_tray = true;
                        remote.drawer_open = false;
                        remote.drawer_alive = false;
                        remote.drawer_ready = false;
                    }
                    ctx.send_viewport_cmd_to(
                        egui::ViewportId::from_hash_of("packet-details"),
                        egui::ViewportCommand::Close,
                    );
                    crate::platform_window::hide_workbench_to_tray(ctx);
                    return true;
                }
                TrayCloseDecision::StopThenQuit => {
                    if capture_active {
                        self.local.capture.stop();
                    }
                    crate::platform_window::cancel_close_and_reveal(ctx);
                }
                TrayCloseDecision::AllowExit => {
                    // Keep `windows_tray` alive until `on_exit`, and never clear `unsaved`
                    // so normal save / remote-capture confirmation modals still run.
                }
            }
        }
        false
    }
}

impl eframe::App for SharedAnalyzer {
    fn raw_input_hook(&mut self, ctx: &egui::Context, input: &mut egui::RawInput) {
        #[cfg(feature="qa-resident")]
        if let Some(run)=self.qa_remote.as_mut(){run.inject(input);}
        // The root and immediate Inspector share egui's glyph atlas. eframe
        // forwards the GPU limit to both but only calls this hook on the root.
        // Overriding max_texture_side here makes the child rebuild the atlas
        // after the toolbar was laid out, invalidating its glyph coordinates.
        if let Some(probe) = self.memory_probe.as_mut() {
            probe.inject(&self.local, ctx, input);
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        #[cfg(windows)]
        if let Some(mut tray) = self.windows_tray.take() {
            tray.shutdown();
        }
        // Give a cancelled import a chance to remove its unsealed private
        // files. Never let a slow filesystem hold the application open.
        if let Some(receiver) = self.local.open_rx.take() {
            let grace = self.local.opening.cancel_for_exit();
            let _ = receiver.recv_timeout(grace);
        }
        self.local.close_local_paged_readers();
        if let Some(remote) = self.remote_pane.as_mut() {
            remote.close_local_paged_readers();
        }
        // Stop and drop any direct live capture handle cleanly before exit
        // (e.g. Windows PktMon, Linux AF_PACKET, standalone macOS capture)
        // without stopping a macOS menu-bar companion recording on detach.
        #[cfg(target_os = "macos")]
        let _companion = self.local.capture.companion.take();
        self.local.capture.stop();
        let _ = std::mem::take(&mut self.local.capture);
    }

    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        crate::theme::sync_thread_language(ctx);
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if ctx
            .data_mut(|d| d.remove_temp::<bool>(egui::Id::new("pa-refresh-storage-lang")))
            .unwrap_or(false)
        {
            self.local.refresh_storage_inventory(ctx);
        }
        #[cfg(windows)]
        {
            if !cfg!(test) {
                crate::platform_window::record_native_main_window();
            }
            if !self.windows_tray_lifecycle.quit_requested
                || self.windows_tray_lifecycle.force_quit
            {
                if self.update_windows_tray(ctx) {
                    return;
                }
                self.local.remote.review_close(ctx);
                let _ = self.local.remote.take_close_cancelled();
            } else {
                self.local.remote.review_close(ctx);
                if self.local.remote.take_close_cancelled() {
                    self.windows_tray_lifecycle.cancel_quit();
                }
                if self.update_windows_tray(ctx) {
                    return;
                }
            }
            let hidden = self.windows_tray_lifecycle.hidden_to_tray;
            self.local.window_hidden_to_tray = hidden;
            if let Some(remote) = self.remote_pane.as_mut() {
                remote.window_hidden_to_tray = hidden;
            }
        }
        #[cfg(not(windows))]
        {
            self.local.remote.review_close(ctx);
        }
        #[cfg(target_os="macos")]
        if self.update_menu(ctx){return;}
        #[cfg(target_os="macos")]
        self.update_mac_window_lifecycle(ctx);
        if let Some(error) = self.memory_probe_error.take() {
            eprintln!("MEMORY_PROBE_ERROR mode=invalid reason={error}");
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        #[cfg(target_os="macos")]
        if self.memory_probe.is_some() && ctx.cumulative_pass_nr()==2{
            memory_probe::render_surface(frame);
        }
        if let Some(probe) = self.memory_probe.as_mut() {
            probe.before_update(&mut self.local, ctx);
        }
        let now_remote = self.local.remote.open;
        let remote_writing=self.local.remote.has_pending_download();
        let background = if now_remote {
            Some(&mut self.local)
        } else {
            self.remote_pane.as_mut()
        };
        let other_capture_saving = remote_writing
            || background.as_ref().is_some_and(|pane| {
                pane.capture_save.is_some()
                    || pane.selection_export_rx.is_some()
                    || pane.indexed_save_rx.is_some()
                    || pane
                        .opened_index
                        .as_ref()
                        .is_some_and(IndexedArchive::export_in_progress)
            });
        // A source switch must not detach the writer for the previous
        // workbench. Poll its result even when its controls are hidden.
        if let Some(background) = background {
            background.poll_selection_export();
            background.poll_indexed_save();
            if let Some(index) = background.opened_index.as_mut() {
                index.poll_export();
            }
            background.poll_analysis_report(ctx, now_remote);
            if !background.analysis_report_jobs.is_empty()
                && ctx.input(|i| i.viewport().close_requested())
            {
                crate::platform_window::cancel_close_and_reveal(ctx);
            }
        }
        if now_remote != self.last_remote {
            let outgoing = if now_remote {
                Some(&mut self.local)
            } else {
                self.remote_pane.as_mut()
            };
            if let Some(outgoing) = outgoing {
                outgoing.playing = false;
                outgoing.drawer_presenter.shutdown();
                outgoing.drawer_open = false;
                outgoing.drawer_alive = false;
                outgoing.drawer_ready = false;
                outgoing.drawer_fallback = false;
                outgoing.drawer_dismissal = DrawerDismissal::default();
                if !now_remote {
                    outgoing.remote_catching_up = false;
                    if let Some(provider) = outgoing.viewport_provider.as_mut() {
                        provider.pause_hidden_summary_wakeups(false, false);
                        if provider.is_remote_indexed() && !provider.idle() {
                            provider.reset_remote_bridge();
                            self.remote_bridge_reset = true;
                        }
                    }
                }
            }
            ctx.send_viewport_cmd_to(
                egui::ViewportId::from_hash_of("packet-details"),
                egui::ViewportCommand::Close,
            );
            self.last_remote = now_remote;
        }
        if self.local.remote.open {
            self.local.remote.enter_view(ctx);
        }
        self.sync_remote(ctx);
        if !self.local.remote.open {
            if let Some(remote) = self.remote_pane.as_mut() {
                remote.poll_capture_save(ctx);
            }
        }
        if self.local.remote.open {
            let _ = self.init_remote_pane(ctx);
            let remote = self.remote_pane.as_mut().expect("initialized above");
            let overview = remote.overview_range();
            if remote.viewport_provider.as_ref().is_some_and(|p|p.is_remote_indexed()){
                if self.local.remote.supports_indexed_view() && !self.finalized_conflict {
                    remote.sync_local_viewport(ctx);
                } else {
                    timeline_ui::set_remote_timeline_frame(ctx,remote.viewport_provider.as_ref().map(|p|p.frame.clone()));
                }
            } else if let Some(provider) = remote.viewport_provider.as_mut() {
                provider.set_overview_span(overview);
                match crate::remote::shared_view::provider_route(true, &remote.packet_filters) {
                    crate::remote::shared_view::ProviderRoute::Range(filter) => {
                        if let Err(error) =
                            provider.sync_scopes(remote.view, remote.selection, filter)
                        {
                            provider.error = Some(error);
                        }
                        if remote.main_view != MainView::Packets {
                            provider.packet_area = None;
                        }
                        provider.poll(ctx);
                        provider.frame.overview = provider.overview.clone();
                        provider.frame.detail = provider.viewport.clone();
                        timeline_ui::set_remote_timeline_frame(ctx, Some(provider.frame.clone()));
                    }
                    crate::remote::shared_view::ProviderRoute::FullSession { reason } => {
                        provider.error = Some(reason);
                        timeline_ui::set_remote_timeline_frame(ctx, None);
                    }
                }
            } else {
                timeline_ui::set_remote_timeline_frame(ctx, None);
            }
            self.local.update_capture(ctx);
            self.local.refresh_capture_filter();
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            self.local.poll_managed_seal(ctx);
            if self.local.capture_index_requested && self.local.capture_session_started {
                self.local
                    .session
                    .service_indexed_checkpoint(Instant::now());
            }
            self.local.poll_capture_save(ctx);
            if !other_capture_saving
                && self
                    .remote_pane
                    .as_ref()
                    .is_none_or(|pane| pane.capture_save.is_none())
                && ctx.input(|i| i.viewport().close_requested())
                && (self.local.capture_busy() || self.local.unsaved)
            {
                crate::platform_window::cancel_close_and_reveal(ctx);
                self.local.remote.open = false;
                if self.local.unsaved && !self.local.capture_busy() {
                    self.local.pending = Some(Action::Close);
                }
                self.local.update_workspace(ctx, frame, false);
                return;
            }
            let remote = self.remote_pane.as_mut().expect("initialized above");
            remote.remote_feed_error.clone_from(&self.feed_error);
            source_bar::set_local_recording(
                ctx,
                self.local.capture.phase() == platform::CapturePhase::Capturing,
            );
            std::mem::swap(&mut self.local.remote, &mut remote.remote);
            remote.update_workspace(ctx, frame, other_capture_saving);
            std::mem::swap(&mut self.local.remote, &mut remote.remote);
            if self.initial_stopped_fit.is_some() && !self.initial_stopped_view_untouched() {
                self.initial_stopped_fit = None;
            }
        } else {
            self.local.publish_live_frame();
            self.local.sync_local_viewport(ctx);
            self.local
                .update_workspace(ctx, frame, other_capture_saving);
        }
        #[cfg(windows)]
        if self.local.take_close_cancelled() {
            self.windows_tray_lifecycle.cancel_quit();
            let capture_active = self.local.capture_busy();
            let telemetry = self.build_windows_tray_telemetry(ctx, capture_active);
            if let Some(tray) = self.windows_tray.as_mut() {
                let lang = crate::i18n::current(ctx);
                tray.update_language(lang);
                let tip = crate::tray_windows::TrayLifecycle::tooltip_text_localized(
                    lang,
                    capture_active,
                    &self.local.capture.interface,
                );
                tray.sync_status(capture_active, false, tip, telemetry);
            }
        }
        if let Some(probe) = self.memory_probe.as_mut() {
            probe.after_update(&self.local, ctx);
        }
        #[cfg(feature="qa-resident")]
        if let Some(mut run)=self.qa_remote.take() {
            if run.after(self,ctx){self.qa_remote=Some(run);}
        }
    }
}

pub(crate) fn run() -> eframe::Result {
    if let Some(result) = journey::child_entry() {
        if let Err(e) = result {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("--journey-smoke") {
        match journey::run() {
            Ok(j) => {
                for e in j.events {
                    println!("{} pid={} unix_ns={}", e.source, e.pid, e.unix_ns);
                }
                return Ok(());
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }
    let detail_probe = std::env::var_os("PROTOCOL_ANALYZER_PROBE_DETAIL").is_some();
    let narrow_probe = std::env::var_os("PROTOCOL_ANALYZER_PROBE_NARROW").is_some();
    let window_probe = match std::env::var("PROTOCOL_ANALYZER_PROBE_WINDOW") {
        Err(std::env::VarError::NotPresent) => None,
        Ok(value) if value.eq_ignore_ascii_case("compact") => Some([960.0, 660.0]),
        Ok(value) if value.eq_ignore_ascii_case("standard") => Some([1280.0, 800.0]),
        other => {
            panic!("invalid PROTOCOL_ANALYZER_PROBE_WINDOW: {other:?}; use compact or standard")
        }
    };
    assert!(
        window_probe.is_none() || !(detail_probe || narrow_probe),
        "window size probe cannot be combined with detail or narrow probes"
    );
    let probe_size = if let Some(size) = window_probe {
        eprintln!(
            "WINDOW_PROBE requested_inner_points={}x{}",
            size[0], size[1]
        );
        size
    } else if detail_probe && narrow_probe {
        [360.0, 560.0]
    } else if detail_probe {
        [480.0, 560.0]
    } else if narrow_probe {
        [780.0, 560.0]
    } else if cfg!(target_os = "macos") {
        [960.0, 660.0]
    } else {
        [1120.0, 720.0]
    };
    #[cfg(feature="metal-renderer")]
    let metal=std::env::var_os("PROTOCOL_ANALYZER_RENDERER").as_deref()!=Some(std::ffi::OsStr::new("glow"));
    let viewport=egui::ViewportBuilder::default()
        .with_inner_size(probe_size)
        .with_min_inner_size(if detail_probe {[250.0,280.0]}else{[780.0,560.0]});
    // Finder already supplies the multi-resolution bundle icon. Avoid replacing
    // it with eframe's built-in logo and decoding a separate full dock image.
    #[cfg(target_os = "macos")]
    let viewport = viewport.with_icon(egui::IconData::default());
    #[cfg(any(windows, target_os = "linux"))]
    let viewport = if let Some(icon) = crate::platform::window_icon() {
        viewport.with_icon(icon)
    } else {
        viewport
    };
    #[cfg(target_os = "linux")]
    let viewport = viewport.with_app_id("Pakt");
    let options = eframe::NativeOptions {
        #[cfg(feature="metal-renderer")]
        renderer:if metal{eframe::Renderer::Wgpu}else{eframe::Renderer::Glow},
        #[cfg(feature="metal-renderer")]
        wgpu_options:eframe::egui_wgpu::WgpuConfiguration{
            desired_maximum_frame_latency:Some(1),..Default::default()
        },
        viewport,
        ..Default::default()
    };
    #[cfg(feature = "qa-resident")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--preview-controls")) {
        return control_preview::run(options);
    }
    eframe::run_native(
        "Pakt",
        options,
        Box::new(|cc| Ok(Box::new(SharedAnalyzer::new(cc)))),
    )
}

#[cfg(test)]
#[path = "analyzer_tests.rs"]
mod tests;

#[cfg(test)]
mod filter_dispatch_tests {
    use super::*;
    use protocol_analyzer_core::{Observation, SourceMetadata};

    #[test]
    fn narrow_ranges_pause_the_current_scan_and_wide_ranges_publish_current_rows() {
        let context = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(context.clone()));
        let frame = source::sample().raw(0).unwrap();
        let observe = |ticks| Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: frame.len() as u32,
            data: frame.clone(),
        };
        let total = 260_000u64;
        let mut session = Session::new_live(SourceMetadata {
            backend: "synthetic".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        for start in (0..total).step_by(4096) {
            session
                .append_live((start..(start + 4096).min(total)).map(observe).collect())
                .unwrap();
        }
        app.load(session, "test".into());
        let filter = |text: &str| {
            PacketFilterSet::from_rows(vec![vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::TextContains(text.into()),
            }]])
            .unwrap()
        };
        // More than the 128k candidates allowed in a local projection, but
        // less than half the session so the candidate limit alone decides.
        let wide_end = 129_000;
        let wide = Some((0.0, f64::from(wide_end)));
        let narrow = Some((1.0, 501.0));
        app.selection = wide;
        app.apply_packet_filters(filter("udp"));
        assert!(app.packet_query_pending());
        assert_eq!(app.filtered_len(), 0);
        let query = app.frame_query(PageScope::Overall);
        assert!(!app.session.prepare_frame_query(&query, Instant::now()));

        app.selection = narrow;
        app.rebuild_filter();
        // A late arrival belongs to the wide range, outside the narrow one.
        app.session.append_live(vec![observe(0)]).unwrap();
        let mut completed = false;
        for _ in 0..270 {
            app.selection = narrow;
            app.rebuild_filter();
            assert!(!app.packet_query_pending());
            assert_eq!(app.filtered_len(), INLINE_PACKET_LIST_ROWS);
            assert_eq!(app.filtered_page(0, 3), [1, 2, 3]);
            app.advance_frame_query();
            assert!(!app.packet_query_pending());

            app.selection = wide;
            app.rebuild_filter();
            assert!(app.packet_query_pending());
            assert_eq!(app.filtered_len(), 0);
            // An already expired deadline permits exactly one scan block.
            // Event scheduling and processor speed cannot hide a restart.
            if app.session.prepare_frame_query(&query, Instant::now()) {
                app.advance_frame_query();
                completed = true;
                break;
            }
        }
        assert!(completed, "same-key wide ranges must eventually publish");
        assert!(!app.packet_query_pending());
        assert_eq!(app.filtered_len(), wide_end as usize + 1);
        assert_eq!(app.filtered_page(0, 4), [0, total as usize, 1, 2]);

        app.apply_packet_filters(filter("missing test content"));
        assert!(app.packet_query_pending());
        assert!(app.filtered_page(0, 4).is_empty());
        let other = app.frame_query(PageScope::Overall);
        assert!(!app.session.prepare_frame_query(&other, Instant::now()));
        app.selection = narrow;
        app.rebuild_filter();
        assert!(!app.packet_query_pending());
        assert_eq!(app.filtered_len(), 0);

        app.load(source::sample(), "another session".into());
        app.advance_frame_query();
        assert!(!app.packet_query_pending());
        assert_eq!(app.filtered_len(), app.session.packets.len());
        assert!(app
            .filtered_page(0, 4)
            .iter()
            .all(|id| *id < app.session.packets.len()));
    }
}

#[cfg(test)]
mod cross_platform_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn local_permission_banner_names_only_relevant_capabilities() {
        let linux = local_permission_banner_spec(LocalBannerPlatform::Linux);
        assert!(linux.detail.contains("CAP_NET_RAW"));
        assert!(!linux.detail.contains("setcap"));
        let windows = local_permission_banner_spec(LocalBannerPlatform::Windows);
        assert!(windows.detail.contains("管理员"));
        assert!(!windows.detail.contains("Npcap"));
        let macos = local_permission_banner_spec(LocalBannerPlatform::MacOs);
        assert!(macos.headline.contains("授权"));
    }

    #[test]
    fn local_permission_banner_renders_and_can_be_dismissed() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.capture.permission_denied = true;
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1120.0, 720.0));
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| app.show_local_permission_banner(ctx),
        );
        let rendered_texts: Vec<String> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        assert!(
            rendered_texts.iter().any(|t| t.contains("关闭提示")),
            "permission banner should expose dismiss button, saw {rendered_texts:?}"
        );
        assert!(
            rendered_texts.iter().any(|t| t.contains("本地抓包")),
            "permission banner should render local capture headline, saw {rendered_texts:?}"
        );
        let dismiss = output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "关闭提示" =>
                Some(text.galley.mesh_bounds.translate(text.pos.to_vec2()).center()),
            _ => None,
        }).expect("dismiss control");
        for pressed in [true, false] {
            let _ = ctx.run(egui::RawInput {
                screen_rect: Some(screen),
                events: vec![
                    egui::Event::PointerMoved(dismiss),
                    egui::Event::PointerButton {
                        pos: dismiss, button: egui::PointerButton::Primary,
                        pressed, modifiers: egui::Modifiers::NONE
                    }
                ],
                ..Default::default()
            }, |ctx| app.show_local_permission_banner(ctx));
        }
        assert!(app.capture.permission_banner_dismissed);
    }

    #[test]
    fn remote_drain_budget_allows_four_batches_within_ten_ms() {
        assert_eq!(REMOTE_BATCHES_PER_FRAME, 4);
        assert_eq!(REMOTE_BATCH_UI_BUDGET, Duration::from_millis(10));
        assert!(may_drain_remote_batch(0, Duration::from_millis(20)));
        assert!(may_drain_remote_batch(1, Duration::from_millis(9)));
        assert!(may_drain_remote_batch(3, Duration::from_micros(9_999)));
        assert!(!may_drain_remote_batch(1, Duration::from_millis(10)));
        assert!(!may_drain_remote_batch(4, Duration::ZERO));
    }

    #[test]
    fn remote_full_packet_overrides_header_in_inspector_and_clears_on_load_source() {
        use protocol_analyzer_core::Observation;

        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx));
        app.workspace_remote = true;

        // Build a synthetic Ethernet + IPv4 + TCP + HTTP packet longer than 160 bytes.
        let mut http_payload = b"GET /items/full-hydration-check HTTP/1.1\r\nHost: example.test\r\nUser-Agent: protocol-analyzer-test-agent\r\nX-Padding: ".to_vec();
        http_payload.extend(std::iter::repeat_n(b'A', 180));
        http_payload.extend_from_slice(b"\r\n\r\n");

        let ip_len = (20 + 20 + http_payload.len()) as u16;
        let mut full = Vec::with_capacity(14 + ip_len as usize);
        // Ethernet header (14 bytes)
        full.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        full.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        full.extend_from_slice(&[0x08, 0x00]);
        // IPv4 header (20 bytes)
        let mut ipv4 = [
            0x45,
            0x00,
            (ip_len >> 8) as u8,
            (ip_len & 0xff) as u8,
            0x12,
            0x34,
            0x40,
            0x00,
            64,
            6, // TCP
            0x00,
            0x00,
            10,
            0,
            0,
            1,
            10,
            0,
            0,
            2,
        ];
        let mut ip_sum: u32 = 0;
        for chunk in ipv4.chunks_exact(2) {
            ip_sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        while (ip_sum >> 16) != 0 {
            ip_sum = (ip_sum & 0xffff) + (ip_sum >> 16);
        }
        let ip_csum = !(ip_sum as u16);
        ipv4[10] = (ip_csum >> 8) as u8;
        ipv4[11] = (ip_csum & 0xff) as u8;
        full.extend_from_slice(&ipv4);
        // TCP header (20 bytes)
        let tcp_offset = full.len();
        full.extend_from_slice(&[
            0xc0, 0x01, // src port 49153
            0x00, 0x50, // dst port 80
            0x00, 0x00, 0x00, 0x01, // seq
            0x00, 0x00, 0x00, 0x01, // ack
            0x50, 0x18, // data offset 5, PSH+ACK
            0x40, 0x00, // window
            0x00, 0x00, // checksum placeholder
            0x00, 0x00, // urgent
        ]);
        full.extend_from_slice(&http_payload);
        // Compute valid TCP checksum over full payload.
        let tcp_len = (20 + http_payload.len()) as u16;
        let mut tcp_sum: u32 = 0;
        for pair in [
            [10u8, 0],
            [0, 1],
            [10, 0],
            [0, 2],
            [0, 6],
            [(tcp_len >> 8) as u8, (tcp_len & 0xff) as u8],
        ] {
            tcp_sum += u32::from(u16::from_be_bytes(pair));
        }
        let tcp_seg = &full[tcp_offset..];
        let mut i = 0;
        while i + 1 < tcp_seg.len() {
            tcp_sum += u32::from(u16::from_be_bytes([tcp_seg[i], tcp_seg[i + 1]]));
            i += 2;
        }
        if i < tcp_seg.len() {
            tcp_sum += u32::from(u16::from_be_bytes([tcp_seg[i], 0]));
        }
        while (tcp_sum >> 16) != 0 {
            tcp_sum = (tcp_sum & 0xffff) + (tcp_sum >> 16);
        }
        let tcp_csum = !(tcp_sum as u16);
        full[tcp_offset + 16] = (tcp_csum >> 8) as u8;
        full[tcp_offset + 17] = (tcp_csum & 0xff) as u8;

        assert!(full.len() > 240);
        let head = full[..160].to_vec();

        let source = crate::remote::Remote::test_range_source(
            serde_json::json!({"session_id":"rec", "interface":"eth0", "packets":"0", "state":"running"}), None,
        ).unwrap().selected_source().unwrap().0;
        app.load_source(
            Session::new_live(source.metadata()).unwrap(),
            "remote".into(),
            ViewedSource::Remote("remote-host · eth0".into()),
        );
        let obs = Observation {
            timestamp_ticks: Some(1_000_000_000),
            ticks_per_second: Some(1_000_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: full.len() as u32,
            data: head.clone(),
        };
        let batch = crate::remote::feed::Batch {
            source: source.clone(),
            start: 1,
            end: 2,
            snapshot: 3,
            header_only: true,
            body_omitted: vec![true, false],
            prepared: source::PreparedLiveBatch::plain(source.metadata(), vec![obs.clone(), obs])
                .unwrap(),
        };
        app.commit_remote_batch(batch, &source, 1).unwrap();
        assert_eq!(app.status, "远端已读取 2 / 3 帧");
        app.selected = Some(0);
        app.drawer_open = true;
        assert!(
            !app.needs_remote_full_packet(1),
            "a snaplen-truncated frame is already complete"
        );
        assert!(app.needs_remote_full_packet(0));
        assert_eq!(
            app.selection_export_blocker(),
            Some(REMOTE_HEADER_ONLY_HINT)
        );
        assert!(!app.save_dialog(&egui::Context::default(), None));

        // Before hydration: Inspector decodes the 160-byte header only.
        app.refresh_detail_snapshot();
        let before = app.detail_snapshot.as_ref().unwrap();
        assert_eq!(before.raw.as_ref().unwrap().len(), 160);
        assert_eq!(before.original_len as usize, full.len());

        // Hydrate full bytes and invalidate detail_snapshot as sync_remote does.
        app.remote_hydration.insert(0, full.clone());
        app.detail_snapshot = None;
        assert!(!app.needs_remote_full_packet(0));
        app.refresh_detail_snapshot();
        let after = app.detail_snapshot.as_ref().unwrap();
        assert_eq!(after.raw.as_ref().unwrap(), &full);
        assert!(after.l7.is_some());
        assert_eq!(after.protocol, "TCP");

        // Cache is bounded to 64 entries.
        for idx in 1..=70 {
            app.remote_hydration.insert(idx, vec![idx as u8; 8]);
        }
        assert_eq!(app.remote_hydration.full_packets.len(), 64);
        assert!(!app.remote_hydration.full_packets.contains_key(&0));
        assert!(app.remote_hydration.full_packets.contains_key(&70));

        // load_source clears hydrated cache, inflight, and error.
        app.remote_hydration.inflight = Some(5);
        app.remote_hydration.error = Some((5, "err".into()));
        app.load_source(
            source::sample(),
            "reset".into(),
            ViewedSource::Example("reset"),
        );
        assert!(app.remote_hydration.full_packets.is_empty());
        assert!(app.remote_hydration.order.is_empty());
        assert!(app.remote_hydration.body_omitted.is_empty());
        assert!(!app.remote_header_only);
        assert!(app.remote_hydration.inflight.is_none());
        assert!(app.remote_hydration.error.is_none());
    }

    #[test]
    fn drain_preparations_does_not_leak_outstanding_when_worker_missing_or_closed() {
        use protocol_analyzer_core::{Knowledge, StopReason};
        use source::session_worker::PreparationWorker;

        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx));

        // Case 1: preparation worker is None while a barrier + pending finish exist.
        app.preparation = None;
        app.prepare_barrier_required = true;
        app.prepare_outstanding = 0;
        app.capture_finish_pending = Some(platform::CaptureEvent::Finished {
            reason: StopReason::UserStopped,
            kernel_dropped: Knowledge::Known(0),
            queue_dropped: 0,
        });
        app.drain_preparations();
        assert_eq!(app.prepare_outstanding, 0);
        assert!(!app.prepare_barrier_required);
        assert!(app.prepare_pending.is_empty());
        assert!(
            app.capture_finish_pending.is_none(),
            "missing preparation worker must not stall capture_finish_pending"
        );

        // Case 2: preparation worker command channel is closed when barrier is submitted.
        let mut worker = PreparationWorker::start(2);
        worker.close();
        app.preparation = Some(worker);
        app.capture_ingest_failed = false;
        app.prepare_barrier_required = true;
        app.prepare_outstanding = 0;
        app.capture_finish_pending = Some(platform::CaptureEvent::Finished {
            reason: StopReason::UserStopped,
            kernel_dropped: Knowledge::Known(0),
            queue_dropped: 0,
        });
        app.drain_preparations();
        assert_eq!(app.prepare_outstanding, 0);
        assert!(!app.prepare_barrier_required);
        assert!(app.prepare_pending.is_empty());
        assert!(app.capture_ingest_failed);
        assert!(
            app.capture_finish_pending.is_none(),
            "closed preparation worker must not leak barrier or stall capture_finish_pending"
        );
        assert!(app.preparation.is_none());
    }

    #[test]
    fn shared_analyzer_on_exit_resets_capture_without_stopping_macos_companion() {
        use eframe::App as _;

        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx);
        let mut shared = SharedAnalyzer::new(&cc);
        shared.local.capture.interface = "lo0".into();

        #[cfg(target_os = "macos")]
        let mut parent_sock = {
            let (client, parent_sock) = crate::resident::Client::test_active_for_exit();
            assert!(client.phase().active());
            shared.local.capture.companion = Some(client);
            parent_sock
        };

        shared.on_exit(None);
        assert!(shared.local.capture.interface.is_empty());

        #[cfg(target_os = "macos")]
        {
            use std::io::Read as _;
            assert!(shared.local.capture.companion.is_none());
            parent_sock
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut bytes = Vec::new();
            parent_sock.read_to_end(&mut bytes).unwrap();
            assert!(
                bytes.is_empty(),
                "on_exit must not send Stop to a detached macOS menu-bar companion, sent {:?}",
                String::from_utf8_lossy(&bytes)
            );
        }
    }

    #[test]
    fn p1_1_allow_topology_escape_guards_text_focus_custom_tracks_and_open_rx() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        assert!(app.allow_topology_escape(&ctx));

        app.show_custom_tracks = true;
        assert!(!app.allow_topology_escape(&ctx));
        app.show_custom_tracks = false;

        let (_tx, rx) = std::sync::mpsc::channel();
        app.open_rx = Some(rx);
        assert!(!app.allow_topology_escape(&ctx));
        app.open_rx = None;

        // Focus a TextEdit so workspace_text_had_focus(&ctx) is true when Escape blurs it.
        let edit_id = egui::Id::new("p1-1-test-text-edit");
        let mut text = String::from("dns");
        for _ in 0..2 {
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let resp = ui.add(egui::TextEdit::singleline(&mut text).id(edit_id));
                    resp.request_focus();
                });
                remember_workspace_text_focus(ctx);
            });
        }
        let mut allowed_on_blur_frame = true;
        let _ = ctx.run(
            egui::RawInput {
                events: vec![egui::Event::Key {
                    key: egui::Key::Escape,
                    physical_key: Some(egui::Key::Escape),
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }],
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.add(egui::TextEdit::singleline(&mut text).id(edit_id));
                });
                assert!(workspace_text_had_focus(ctx));
                allowed_on_blur_frame = app.allow_topology_escape(ctx);
            },
        );
        assert!(
            !allowed_on_blur_frame,
            "Escape blurring a focused TextEdit must disable topology Escape clear"
        );
    }

    #[test]
    fn p1_2_clear_selection_and_pin_applied_filter_handle_packet_quick_search() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.packet_quick_search = "dns".into();
        app.rebuild_filter();

        assert!(app.packet_filters.is_empty());
        let expected_dns = parse_quick_search_filter("dns");
        assert!(!expected_dns.is_empty());

        // pin_applied_filter pins active packet_quick_search even when packet_filters is empty.
        let pinned = app
            .pin_applied_filter()
            .expect("quick search filter should be pinnable");
        assert!(!pinned.1);
        assert_eq!(app.custom_tracks.len(), 1);
        assert!(app.custom_tracks[0].visible);
        assert!(app.custom_tracks[0].pin_to_status_bar);
        assert_eq!(app.custom_tracks[0].filter, expected_dns);

        // ClearSelection clears packet_quick_search, resets TrackScope, and clears packet_filters.
        let track_id = app.custom_tracks[0].id;
        app.set_scope(TrackScope::Custom(track_id));
        app.packet_quick_search = "tcp".into();
        app.rebuild_filter();
        app.apply_topology_action(&ctx, topology_ui::TopologyInteractiveAction::ClearSelection);
        assert!(app.packet_quick_search.is_empty());
        assert!(app.packet_filters.is_empty());
        assert!(app.effective_packet_filters().is_empty());
        assert_eq!(app.track_scope, TrackScope::Overall);
    }

    #[test]
    fn exclude_selection_inverts_via_de_morgan_and_round_trips() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));

        // Single positive selection: `App == WeType` -> `App != WeType` -> `App == WeType`.
        let wetype_is = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::ProcessName("WeType".into()),
            }],
        )
        .unwrap();
        app.apply_packet_filters(wetype_is.clone());
        app.apply_topology_action(
            &ctx,
            topology_ui::TopologyInteractiveAction::ExcludeSelection,
        );
        assert_eq!(
            app.packet_filters.conditions(),
            &[FilterCondition {
                relation: FilterRelation::IsNot,
                predicate: FilterPredicate::ProcessName("WeType".into()),
            }]
        );
        app.apply_topology_action(
            &ctx,
            topology_ui::TopologyInteractiveAction::ExcludeSelection,
        );
        assert_eq!(app.packet_filters, wetype_is);

        // Multi-select positive OR: `App == WeType OR App == curl` -> `App != WeType AND App != curl`.
        let multi_or = PacketFilterSet::new(
            FilterMode::Any,
            vec![
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::ProcessName("WeType".into()),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::ProcessName("curl".into()),
                },
            ],
        )
        .unwrap();
        app.apply_packet_filters(multi_or.clone());
        app.apply_topology_action(
            &ctx,
            topology_ui::TopologyInteractiveAction::ExcludeSelection,
        );
        let groups: Vec<_> = app.packet_filters.groups().collect();
        assert_eq!(
            groups,
            vec![
                vec![vec![FilterCondition {
                    relation: FilterRelation::IsNot,
                    predicate: FilterPredicate::ProcessName("WeType".into()),
                }]],
                vec![vec![FilterCondition {
                    relation: FilterRelation::IsNot,
                    predicate: FilterPredicate::ProcessName("curl".into()),
                }]],
            ]
        );
        // Flipping all-IsNot again restores `App == WeType OR App == curl`.
        app.apply_topology_action(
            &ctx,
            topology_ui::TopologyInteractiveAction::ExcludeSelection,
        );
        assert_eq!(app.packet_filters, multi_or);
    }

    #[test]
    fn menu_pinned_rules_materialize_tracks_without_duplicating() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx));
        let filter = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::ProcessName("WeType".into()),
            }],
        )
        .unwrap();
        let watch = crate::live_telemetry::compile_watch_rule("WeType".into(), 0, &filter)
            .expect("compiled watch rule");

        // First materialization creates a visible, status-bar-pinned CustomTrack.
        assert!(app.apply_menu_pinned_rules(std::slice::from_ref(&watch)));
        assert_eq!(app.custom_tracks.len(), 1);
        assert!(app.custom_tracks[0].visible);
        assert!(app.custom_tracks[0].pin_to_status_bar);
        assert_eq!(app.custom_tracks[0].filter, filter);

        // Repeating the same rule deduplicates without creating another track.
        assert!(!app.apply_menu_pinned_rules(std::slice::from_ref(&watch)));
        assert_eq!(app.custom_tracks.len(), 1);

        // If an existing track was hidden and unpinned, re-pinning re-enables it in place.
        let id = app.custom_tracks[0].id;
        app.set_custom_track_visible(id, false);
        app.set_custom_track_status_bar(id, false);
        assert!(app.apply_menu_pinned_rules(std::slice::from_ref(&watch)));
        assert_eq!(app.custom_tracks.len(), 1);
        assert!(app.custom_tracks[0].visible);
        assert!(app.custom_tracks[0].pin_to_status_bar);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn p0_1_unwritable_empty_preferences_do_not_wipe_status_watches() {
        use std::io::Read as _;

        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut shared = SharedAnalyzer::new(&cc);
        assert!(!shared.local.workbench_preferences_writable(&ctx));
        assert!(shared.local.custom_tracks.is_empty());

        let (client, mut parent_sock) = crate::resident::Client::test_active_for_exit();
        assert!(client.has_snapshot());
        shared.local.capture.companion = Some(client);
        let _ = shared.update_menu(&ctx);

        parent_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        // Drop client so parent_sock sees EOF after draining whatever update_menu wrote.
        shared.local.capture.companion = None;
        let mut sent = String::new();
        parent_sock.read_to_string(&mut sent).unwrap();
        assert!(
            !sent.contains("SyncWatches"),
            "unwritable preferences with empty custom_tracks must never wipe status watches, sent: {sent}"
        );
    }

    #[test]
    fn build_131_popup_dismissal_via_outside_click_or_escape_preserves_active_filters() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.initial_placement_pending = false;
        app.load_source(
            source::sample(),
            "sample".into(),
            ViewedSource::Example("sample"),
        );
        app.switch_main_view(&ctx, MainView::Topology);

        // Apply multiple filter conditions so the strip renders `+N` overflow at 620px width.
        let filters = PacketFilterSet::new(
            FilterMode::Any,
            vec![
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("TCP".into()),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("UDP".into()),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("DNS".into()),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("TLS".into()),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::ProcessName("curl".into()),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::ProcessName("WeType".into()),
                },
            ],
        )
        .unwrap();
        app.apply_packet_filters(filters.clone());

        let mut frame = eframe::Frame::_new_kittest();
        let render = |app: &mut Analyzer, frame: &mut eframe::Frame, events: Vec<egui::Event>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(620.0, 560.0))),
                    events,
                    ..Default::default()
                },
                |ctx| app.update_workspace(ctx, frame, false),
            )
        };
        let click_at = |app: &mut Analyzer, frame: &mut eframe::Frame, pos: Pos2| {
            let _ = render(
                app,
                frame,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            render(
                app,
                frame,
                vec![egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                }],
            )
        };
        let find_text = |out: &egui::FullOutput, pred: &dyn Fn(&str) -> bool| {
            out.shapes.iter().find_map(|s| match &s.shape {
                egui::Shape::Text(t) if pred(t.galley.text()) => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
        };

        let _ = render(&mut app, &mut frame, vec![]);
        let base = render(&mut app, &mut frame, vec![]);
        let blank_canvas = Pos2::new(310.0, 520.0);

        // 1. Open `视图 ▾` and click blank topology canvas -> popup closes, filters stay intact.
        let view_btn =
            find_text(&base, &|t| t == "视图" || t.starts_with("视图 ·")).expect("视图 button");
        let _ = click_at(&mut app, &mut frame, view_btn);
        let _ = render(&mut app, &mut frame, vec![]);
        assert!(ctx.memory(|m| m.any_popup_open()));
        let _ = click_at(&mut app, &mut frame, blank_canvas);
        assert!(!ctx.memory(|m| m.any_popup_open()));
        assert_eq!(
            app.packet_filters, filters,
            "clicking outside 视图 ▾ onto topology canvas must not wipe active filters"
        );

        // 2. Open `+N` overflow chips popup and press Escape -> popup closes, filters stay intact.
        let after_view = render(&mut app, &mut frame, vec![]);
        let overflow_btn = find_text(&after_view, &|t| {
            t.starts_with('+') && t.len() > 1 && t[1..].chars().all(|c| c.is_ascii_digit())
        })
        .expect("+N overflow button");
        let _ = click_at(&mut app, &mut frame, overflow_btn);
        let _ = render(&mut app, &mut frame, vec![]);
        assert!(ctx.memory(|m| m.any_popup_open()));
        let _ = render(
            &mut app,
            &mut frame,
            vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: Some(egui::Key::Escape),
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert!(
            !ctx.memory(|m| m.any_popup_open()),
            "Escape must dismiss +N overflow popup"
        );
        assert_eq!(
            app.packet_filters, filters,
            "Escape closing +N overflow popup must not wipe active filters"
        );

        // 3. Open `+N` overflow chips popup and click blank topology canvas -> popup closes, filters stay intact.
        let _ = click_at(&mut app, &mut frame, overflow_btn);
        let _ = render(&mut app, &mut frame, vec![]);
        assert!(ctx.memory(|m| m.any_popup_open()));
        let _ = click_at(&mut app, &mut frame, blank_canvas);
        assert!(!ctx.memory(|m| m.any_popup_open()));
        assert_eq!(
            app.packet_filters, filters,
            "clicking outside +N popup onto topology canvas must not wipe active filters"
        );
    }

    #[test]
    fn build_131_cached_topology_graph_returns_swr_when_local_paged_stale() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let root = crate::source::background_save_tests::TestDirectory::new();
        let path = root.0.join("swr_cached.pcap");
        let fixture = include_bytes!("../../../fixtures/demo_traffic.pcap");
        std::fs::write(&path, fixture).unwrap();
        let recording = crate::local_viewport::Recording::open_cached(&path, None).unwrap();
        let sections = recording.sections.clone();
        let provider = viewport_provider::ViewportProvider::new_local(
            crate::remote::range_view::RangeView::local(recording).unwrap(),
            sections,
            10,
        )
        .unwrap();
        app.viewport_provider = Some(provider);

        let canvas = Rect::from_min_size(Pos2::ZERO, Vec2::new(820.0, 480.0));
        // Poll until initial indexed topology result lands.
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.paged_map.current().is_none() && Instant::now() < deadline {
            let _ = app.indexed_topology(&ctx, canvas);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            app.paged_map.current().is_some(),
            "initial indexed topology should finish within deadline"
        );

        // Trigger an overflow search query so paged_map transitions to stale while re-querying.
        let mut opts = topology_ui::indexed::options(&ctx);
        opts.search = "nonexistent-host".into();
        topology_ui::indexed::activate(&ctx, &opts);
        let _ = app.indexed_topology(&ctx, canvas);
        assert!(
            app.paged_map.current().is_none(),
            "paged_map should be stale while async search query runs"
        );
        assert!(
            app.cached_topology_graph().is_some(),
            "cached_topology_graph must keep returning SWR graph while paged_map is stale"
        );
        app.paged_map.shutdown();
    }

    #[test]
    fn build_131_diagnostics_switcher_uses_segmented_tabs_and_switches_mode() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.diagnostics_mode = inspector_ui::AnalysisMode::Connections;

        let run = |app: &mut Analyzer, events: Vec<egui::Event>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 120.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.diagnostics_switcher(ui, false);
                    });
                },
            )
        };

        let out = run(&mut app, vec![]);
        let diag_pos = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "异常诊断" => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .expect("异常诊断 segmented tab must render");
        let _ = run(
            &mut app,
            vec![
                egui::Event::PointerMoved(diag_pos),
                egui::Event::PointerButton {
                    pos: diag_pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        let _ = run(
            &mut app,
            vec![egui::Event::PointerButton {
                pos: diag_pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert_eq!(app.diagnostics_mode, inspector_ui::AnalysisMode::Diagnostics);
    }

    #[test]
    fn build_132_local_paged_topology_renders_populated_sparklines_after_zoom() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let root = crate::source::background_save_tests::TestDirectory::new();
        let path = root.0.join("paged_sparks.pcap");
        let fixture = include_bytes!("../../../fixtures/demo_traffic.pcap");
        std::fs::write(&path, fixture).unwrap();
        let recording = crate::local_viewport::Recording::open_cached(&path, None).unwrap();
        let sections = recording.sections.clone();
        let duration = sections[0].bounds.duration_seconds().max(0.1);
        let provider = viewport_provider::ViewportProvider::new_local(
            crate::remote::range_view::RangeView::local(recording).unwrap(),
            sections,
            10,
        )
        .unwrap();
        app.viewport_provider = Some(provider);
        app.view = (0.0, duration);
        app.chart_style = ChartStyle::Line;

        let canvas = Rect::from_min_size(Pos2::ZERO, Vec2::new(1120.0, 560.0));
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.paged_map.current().is_none() && Instant::now() < deadline {
            let _ = app.indexed_topology(&ctx, canvas);
            std::thread::sleep(Duration::from_millis(10));
        }
        let graph = app
            .indexed_topology(&ctx, canvas)
            .unwrap()
            .expect("indexed topology ready")
            .clone();
        assert!(!graph.left_nodes.is_empty() && !graph.right_nodes.is_empty());
        assert!(
            graph.spark_data_end.is_some(),
            "local paged topology must populate spark_data_end"
        );
        assert!(
            graph
                .left_nodes
                .iter()
                .any(|n| n.spark_total.iter().flatten().any(|&c| c > 0)),
            "local paged topology nodes must carry non-zero sparkline buckets"
        );
        let out = ctx.run(
            egui::RawInput {
                screen_rect: Some(canvas),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let _ = topology_ui::show_topology_synced(ui, &graph, Some(0.2));
                });
            },
        );
        let has_spark_mesh = out.shapes.iter().any(|s| {
            matches!(&s.shape, egui::Shape::Mesh(m) if !m.vertices.is_empty() && !m.indices.is_empty())
        });
        assert!(
            has_spark_mesh,
            "local paged topology Line style must paint non-empty sparkline meshes"
        );
        app.paged_map.shutdown();
    }

    #[test]
    fn sync_remote_resets_remote_bridge_only_once_across_disconnected_frames() {
        use crate::remote::{
            feed::SourceId,
            range_view::{IndexFeatures, RangeView},
            shared_view::TimeBounds,
        };

        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = SharedAnalyzer::new(&cc);
        let source = SourceId {
            host: "remote-host".into(),
            profile: "official",
            profile_id: "profile-a".into(),
            generation: Some("0123456789abcdef0123456789abcdef".into()),
            started_ns: Some(1_000_000_000),
            session: "sess-1".into(),
            interface: "eth0".into(),
        };
        let worker = RangeView::mock_indexed(
            source,
            "0123456789abcdef0123456789abcdef".into(),
            Arc::new(|_| Err("offline".into())),
            IndexFeatures {
                review: true,
                compare: true,
                binding: true,
                vlan: true,
                lanes: true,
                export: true,
            },
        )
        .unwrap();
        let bounds = TimeBounds::new(1_000_000_000, 2_000_000_000).unwrap();
        let section = crate::local_viewport::Section::remote(bounds, 10);
        let provider =
            viewport_provider::ViewportProvider::new_local(worker, vec![section].into(), 10)
                .unwrap();
        app.remote_mut().viewport_provider = Some(provider);

        // Steady no-session / disconnected frames must reset the remote bridge once, not every frame.
        assert!(!app.remote_bridge_reset);
        app.sync_remote(&ctx);
        assert!(app.remote_bridge_reset);
        app.sync_remote(&ctx);
        assert!(app.remote_bridge_reset);

        // Switching to a disconnected selected source also keeps reset latched without repeating.
        let mut remote = crate::remote::Remote::test_range_source(
            serde_json::json!({
                "session_id": "sess-1",
                "interface": "eth0",
                "packets": 10,
                "state": "running"
            }),
            None,
        )
        .unwrap();
        remote.disconnect_now();
        app.local.remote = remote;
        app.remote_bridge_reset = false;
        app.sync_remote(&ctx);
        assert!(app.remote_bridge_reset);
        app.sync_remote(&ctx);
        assert!(app.remote_bridge_reset);
    }

    #[cfg(windows)]
    #[test]
    fn windows_tray_idle_quit_closes_silently_without_flashing_window() {
        use crate::tray_windows::TrayAction;

        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut shared = SharedAnalyzer::new(&cc);
        shared.local.unsaved = false;
        shared.windows_tray_lifecycle.hidden_to_tray = true;
        shared.windows_tray_lifecycle.on_action(TrayAction::Quit);

        let out = ctx.run(egui::RawInput::default(), |ctx| {
            assert!(shared.update_windows_tray(ctx));
        });
        let cmds = &out.viewport_output[&egui::ViewportId::ROOT].commands;
        assert!(cmds
            .iter()
            .any(|c| matches!(c, egui::ViewportCommand::Close)));
        assert!(!cmds
            .iter()
            .any(|c| matches!(c, egui::ViewportCommand::Visible(true) | egui::ViewportCommand::Focus)));
    }

    #[cfg(windows)]
    #[test]
    fn windows_tray_open_settings_surfaces_window_and_telemetry_resets_across_generations() {
        use crate::tray_windows::TrayAction;

        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut shared = SharedAnalyzer::new(&cc);
        shared.windows_tray_lifecycle.hidden_to_tray = true;
        shared.windows_tray_lifecycle.on_action(TrayAction::OpenSettings);
        assert!(!shared.windows_tray_lifecycle.hidden_to_tray);

        let t1 = shared.build_windows_tray_telemetry(&ctx, false);
        assert_eq!(t1.total_frames, shared.local.session.packets.len() as u64);
        shared.local.session_generation = shared.local.session_generation.wrapping_add(2);
        let t2 = shared.build_windows_tray_telemetry(&ctx, false);
        assert_eq!(t2.sparkline_len, 0);
    }

    #[test]
    fn english_and_chinese_missing_packet_and_diagnostics_labels_switch_cleanly() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        fn push_texts(shape: &egui::Shape, texts: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(text) => texts.push(text.galley.text().to_owned()),
                egui::Shape::Vec(shapes) => {
                    for child in shapes {
                        push_texts(child, texts);
                    }
                }
                _ => {}
            }
        }
        let collect_texts = |out: &egui::FullOutput| -> Vec<String> {
            let mut texts = Vec::new();
            for clipped in &out.shapes {
                push_texts(&clipped.shape, &mut texts);
            }
            texts
        };

        crate::i18n::set(&ctx, crate::i18n::Language::En);
        let en_out = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(640.0, 480.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    Analyzer::missing_packet_notice(ui, 4, 0);
                    theme::section(
                        ui,
                        crate::i18n::tr(ui.ctx(), "Advanced Diagnostics", "高级诊断"),
                    )
                    .id_salt("i18n-test-diag")
                    .default_open(false)
                    .show(ui, |ui| {
                        app.diagnostic_tools(ui);
                    });
                });
            },
        );
        let en_texts = collect_texts(&en_out);
        assert!(
            en_texts
                .iter()
                .any(|t| t == "Packet #5 is not in the current list"),
            "missing EN packet notice in {en_texts:?}"
        );
        assert!(
            en_texts.iter().any(|t| t == "Advanced Diagnostics"),
            "missing EN diagnostics section in {en_texts:?}"
        );

        crate::i18n::set(&ctx, crate::i18n::Language::ZhCn);
        let zh_out = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(640.0, 480.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    Analyzer::missing_packet_notice(ui, 4, 0);
                });
            },
        );
        let zh_texts = collect_texts(&zh_out);
        assert!(
            zh_texts.iter().any(|t| t == "报文 #5 不在当前列表"),
            "missing ZH packet notice in {zh_texts:?}"
        );
    }

    #[test]
    fn accesskit_enabled_full_workbench_never_deadlocks_across_all_views_and_languages() {
        use eframe::App as _;

        // 1. Cold startup Frame 1 + Frame 2 via SharedAnalyzer::update with AccessKit active
        //    (reproduces the exact real macOS/Windows/Linux launch path where DocumentMenu::show
        //    previously self-deadlocked inside Response::widget_info).
        let startup_ctx = egui::Context::default();
        startup_ctx.enable_accesskit();
        let startup_cc = eframe::CreationContext::_new_kittest(startup_ctx.clone());
        let mut shared = SharedAnalyzer::new(&startup_cc);
        let mut frame = eframe::Frame::_new_kittest();
        let raw_input = || egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 820.0))),
            ..Default::default()
        };
        let frame1 = startup_ctx.run(raw_input(), |ctx| shared.update(ctx, &mut frame));
        assert!(
            frame1.platform_output.accesskit_update.is_some(),
            "AccessKit update must be emitted on cold startup Frame 1"
        );
        let _ = startup_ctx.run(raw_input(), |ctx| shared.update(ctx, &mut frame));

        // 2. Full workbench coverage across EVERY primary view, overlay, modal, and both languages
        //    with AccessKit enabled so every widget_info closure actually runs under ctx.write().
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.activate_frame(0);
        app.refresh_detail_snapshot();

        for lang in [crate::i18n::Language::En, crate::i18n::Language::ZhCn] {
            presentation::change(&ctx, |s| s.language = lang);

            let run_frame = |app: &mut Analyzer, frame: &mut eframe::Frame| {
                let out = ctx.run(raw_input(), |ctx| app.update_workspace(ctx, frame, false));
                assert!(
                    out.platform_output.accesskit_update.is_some(),
                    "AccessKit update must be produced for {lang:?}"
                );
            };

            // Topology tab + multi-track expanded & collapsing + bookmarks
            app.main_view = MainView::Topology;
            app.timeline_tracks_expanded = true;
            app.markers_ns = vec![1_000_000];
            run_frame(&mut app, &mut frame);
            app.timeline_tracks_expanded = false;
            run_frame(&mut app, &mut frame);

            // Packets tab + filter drawer + embedded inspector + raw bytes drawer
            app.main_view = MainView::Packets;
            app.filter_panel_open = true;
            app.drawer_open = true;
            app.inspector_embedded = true;
            run_frame(&mut app, &mut frame);
            app.filter_panel_open = false;
            app.drawer_open = false;

            // Diagnostics tab
            app.main_view = MainView::Diagnostics;
            run_frame(&mut app, &mut frame);

            // Period comparison mode
            app.investigation.comparing = true;
            run_frame(&mut app, &mut frame);
            app.investigation.comparing = false;

            // Settings sheet
            app.show_settings = true;
            run_frame(&mut app, &mut frame);
            app.show_settings = false;

            // Command palette
            app.command_palette.open = true;
            run_frame(&mut app, &mut frame);
            app.command_palette.open = false;

            // Custom tracks modal
            app.show_custom_tracks = true;
            run_frame(&mut app, &mut frame);
            app.show_custom_tracks = false;

            // Remote host workspace bar
            app.remote.open = true;
            run_frame(&mut app, &mut frame);
            app.remote.open = false;

            // Unsaved capture confirmation modal
            app.unsaved = true;
            app.pending = Some(Action::Close);
            run_frame(&mut app, &mut frame);
            app.pending = None;
            app.unsaved = false;
        }
    }
}
