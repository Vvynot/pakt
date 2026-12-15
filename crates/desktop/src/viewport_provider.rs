//! Snapshot-bound remote and local-paged data for the shared Analyzer.
//! No synthetic Session is created.
#[path="viewport_append.rs"]
mod append;
#[path="viewport_lanes.rs"]
mod lanes;
use super::timeline_ui::{RemoteTimelineFrame, TimelineProtocolBins};
use crate::live_tail::{LiveTailBuffer, LiveTailRow};
use crate::local_viewport::{
    LocalNearest, LocalPagedReaderSpec, LocalPagedReportHandle, NearestStep, PagedSaveJob,
};
use crate::remote::{
    feed::SourceId,
    range_view::{
        detail_matches_row, Data, Detail, Failure, Filter, PacketEdge, PagedAnalytics, RangeView,
        ReplayPoint, Request, Row, Scope, LOCAL_BATCH_LIMIT,
    },
    shared_view::{ProtocolBuckets, TimeBounds},
};
use crate::source::packet_filter::PacketFilterSet;
use eframe::egui;
use std::{
    collections::VecDeque,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Chart {
    Overview,
    Viewport,
    ViewportContext,
    Lane(u64),
}

enum Task {
    Histogram(Chart, ProtocolBuckets, i128, i128),
    Rows(Scope, Option<u64>),
    Reveal(Scope, ReplayPoint, u64),
    PageEdge(Scope, PacketEdge),
    ReplayRows(Scope, Option<ReplayPoint>),
    Count(Scope, Option<ReplayPoint>),
    ProtocolFacets(Scope),
    LocalAnalytics(Scope),
    LocalFlow(u64, u64),
    Step(Scope, i128, Option<ReplayPoint>, bool),
    Nearest(
        Scope,
        NearestStep,
        Option<crate::local_viewport::ActiveWindow>,
    ),
    Detail(Option<Row>, u64, u64),
}

impl From<&LiveTailRow> for Row {
    fn from(r: &LiveTailRow) -> Self {
        Self {
            local_section: Some(r.local_section),
            packet_id: r.packet_id,
            time_ns: r.time_ns,
            linktype: r.linktype,
            captured_len: r.captured_len,
            original_len: r.original_len,
            protocol: r.protocol.clone(),
            summary: r.summary.clone(),
            source_mac: r.source_mac.clone(),
            destination_mac: r.destination_mac.clone(),
            source_ip: r.source_ip.clone(),
            destination_ip: r.destination_ip.clone(),
            source_port: r.source_port,
            destination_port: r.destination_port,
        }
    }
}

type FilterCache = (Result<PacketFilterSet, String>, Result<Filter, String>);

struct Flight {
    generation: u64,
    started: Instant,
    items: Vec<(Request, Task)>,
}

impl Task {
    fn priority(&self, indexed_remote: bool) -> u8 {
        match self {
            Self::Detail(..) | Self::Step(..) | Self::Nearest(..) => 0,
            Self::Rows(..) | Self::ReplayRows(..) | Self::PageEdge(..) | Self::Reveal(..) => 1,
            Self::Histogram(Chart::Viewport, ..) => 2,
            Self::Histogram(Chart::ViewportContext, ..) => 3,
            // Preserve FIFO within the remote projection's aggregate and
            // background groups. Only the local SQLite worker runs batches.
            Self::Count(..) => 3,
            Self::ProtocolFacets(..) | Self::LocalFlow(..) | Self::LocalAnalytics(..)
                if indexed_remote =>
            {
                3
            }
            Self::Histogram(Chart::Overview, ..) => 4,
            Self::Histogram(..) if indexed_remote => 4,
            Self::ProtocolFacets(..) => 5,
            Self::LocalFlow(..) | Self::LocalAnalytics(..) => 6,
            Self::Histogram(Chart::Lane(_), ..) => 8,
        }
    }

    fn batchable(&self) -> bool {
        matches!(
            self,
            Self::Rows(..)
                | Self::ReplayRows(..)
                | Self::Count(..)
                | Self::Histogram(
                    Chart::Viewport | Chart::ViewportContext | Chart::Overview,
                    ..
                )
        )
    }
}

const LOCAL_ROW_LIMIT: usize = 2048;
const LOCAL_SCROLL_PREFETCH_ROWS: usize = 24;
const MAX_TRANSIENT_RETRIES: u8 = 6;
const LIVE_SUMMARY_REFRESH: Duration = Duration::from_millis(600);

pub(crate) fn is_benign_cancel_error(msg: &str) -> bool {
    msg.contains("视窗查询已取消")
        || msg.contains("query cancelled")
        || msg.contains("track query canceled")
        || msg.contains("SQLite 9:")
}

pub(crate) fn is_transient_busy_error(msg: &str) -> bool {
    msg.contains("SQLite 5:")
        || msg.contains("SQLite 6:")
        || msg.contains("database is locked")
        || msg.contains("database table is locked")
        || msg.contains("database is busy")
}
const REMOTE_LIVE_SUMMARY_REFRESH: Duration = Duration::from_millis(750);
const LIVE_SUMMARY_REFRESH_MAX: Duration = Duration::from_millis(2000);
const REMOTE_LIVE_SUMMARY_REFRESH_MAX: Duration = Duration::from_millis(4000);
const SUMMARY_NOTICE_DELAY: Duration = Duration::from_millis(450);

#[derive(Default)]
struct LocalScroll {
    has_newer: bool,
    shift_rows: i32,
    offset: f32,
    intent: i8,
    reset: bool,
}

fn row_task(task: &Task) -> bool {
    matches!(
        task,
        Task::Rows(..) | Task::Reveal(..) | Task::PageEdge(..) | Task::ReplayRows(..)
    )
}

fn replay_includes(old: Option<ReplayPoint>, new: Option<ReplayPoint>) -> bool {
    match (old, new) {
        (_, None) => true,
        (Some(old), Some(new)) => (old.time_ns, old.packet_id) <= (new.time_ns, new.packet_id),
        (None, Some(_)) => false,
    }
}

/// A single inclusive cursor governs every read of the replay. Clip after
/// alignment so scrubbing doesn't change bin widths. At a duplicated timestamp
/// the time bound alone is insufficient, including for export and facets.
fn clip_replay(mut scope: Scope, limit: Option<ReplayPoint>) -> Scope {
    use protocol_analyzer_paged_history::workbench::QueryExpr;
    let Some(limit) = limit else { return scope; };
    if limit.time_ns >= scope.end_ns { return scope; }
    let end = limit.time_ns.saturating_add(1);
    scope.end_ns = end.max(scope.start_ns.saturating_add(1)).min(scope.end_ns);
    if limit.packet_id < scope.through_id || end <= scope.start_ns {
        let cursor = QueryExpr::Through { time_ns: limit.time_ns, packet_id: limit.packet_id };
        let condition = scope.filter.local_expression.take().map(Arc::unwrap_or_clone)
            .or_else(|| scope.filter.protocol.take().map(QueryExpr::Protocol));
        scope.filter.local_expression = Some(Arc::new(match condition {
            Some(expression) => QueryExpr::All(vec![expression, cursor]),
            None => cursor,
        }));
    }
    scope
}

fn includes_frame(limit: Option<ReplayPoint>, time_ns: i128, id: u64) -> bool {
    limit.is_none_or(|p| (time_ns, id) <= (p.time_ns, p.packet_id))
}

/// Snap a histogram bin width to a clean `1-2-5` decimal step (`10^k * {1, 2, 5}`)
/// so bin widths stay stable across incremental live commits.
fn snap_bin_width_ns(min_width_ns: i128) -> i128 {
    let target = min_width_ns.max(1);
    let mut decade: i128 = 1;
    loop {
        for mult in [1_i128, 2, 5] {
            if let Some(step) = decade.checked_mul(mult) {
                if step >= target {
                    return step;
                }
            }
        }
        match decade.checked_mul(10) {
            Some(next) => decade = next,
            None => return target,
        }
    }
}

fn visible_ns(range: (f64, f64)) -> i128 {
    let span = range.1 - range.0;
    if span.is_finite() && span > 0.0 {
        ((span * 1e9).round() as i128).clamp(1, i128::from(u64::MAX) + 1)
    } else {
        0
    }
}

/// Choose a snapped `1-2-5` bin width and align `start_ns` downward to a
/// `width_ns` grid multiple relative to `bounds_start`, staying within
/// `[bounds_start, bounds_end]` and at most 256 bins.
fn aligned_histogram(scope: &Scope, bounds_start: i128, visible_ns: i128) -> (Scope, i128) {
    // The view is often much wider than the first seconds of a live capture.
    // Dividing only the observed part into 255 bins makes buckets smaller than
    // one screen pixel. Keep the sampling grid fixed as new frames arrive.
    let span = (scope.end_ns - scope.start_ns).max(visible_ns).max(1);
    // Reserve 1 bin of headroom so downward alignment by `< width_ns` can
    // never exceed the 256-bin protocol limit.
    let min_width = ((span + 254) / 255).max(1);
    let width_ns = snap_bin_width_ns(min_width);
    let offset = scope.start_ns.saturating_sub(bounds_start).max(0);
    let aligned_start = bounds_start + (offset / width_ns) * width_ns;
    let mut aligned = scope.clone();
    aligned.start_ns = aligned_start.max(bounds_start);
    (aligned, width_ns)
}

fn live_tail_by_endpoint(
    direction: crate::source::AddressDirection,
    mut side: impl FnMut(crate::source::AddressDirection) -> Option<bool>,
) -> Option<bool> {
    use crate::source::AddressDirection;
    match direction {
        AddressDirection::Source | AddressDirection::Destination => side(direction),
        AddressDirection::Either => match (
            side(AddressDirection::Source),
            side(AddressDirection::Destination),
        ) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        },
    }
}

fn live_tail_condition_supported(
    condition: &crate::source::packet_filter::FilterCondition,
) -> bool {
    use crate::source::packet_filter::{FilterPredicate as P, FilterRelation, TopologyExclusion};
    match (&condition.relation, &condition.predicate) {
        // Nullable endpoint/port columns under IsNot defer to SQLite for exact absence semantics.
        (FilterRelation::IsNot, P::Address { .. } | P::Port { .. }) => false,
        (
            _,
            P::Protocol(_)
            | P::Address { .. }
            | P::Port { .. }
            | P::LinkType(_)
            | P::Truncated(_)
            | P::CapturedLength(_),
        ) => true,
        (_, P::TextContains(text)) => matches!(
            TopologyExclusion::read(text),
            Some(TopologyExclusion::Host(_) | TopologyExclusion::Pair(..))
        ),
        _ => false,
    }
}

pub fn live_tail_filter_supported(filter: &PacketFilterSet) -> bool {
    filter.groups().all(|rows| {
        rows.iter()
            .all(|row| row.iter().all(live_tail_condition_supported))
    })
}

fn live_tail_eval_predicate(
    row: &LiveTailRow,
    predicate: &crate::source::packet_filter::FilterPredicate,
) -> Option<bool> {
    use crate::source::{
        cidr_bounds,
        packet_filter::{FilterPredicate as P, TopologyExclusion},
        Address, AddressDirection, AddressMatcher,
    };
    use std::net::IpAddr;

    let parse_ip = |value: Option<&str>| value.and_then(|s| s.parse::<IpAddr>().ok());
    let format_mac = |bytes: &[u8; 6]| {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
        )
    };
    match predicate {
        P::Protocol(name) => {
            if row.protocol == "Malformed" || row.protocol.starts_with("LinkType(") {
                None
            } else {
                Some(row.protocol.eq_ignore_ascii_case(name.trim()))
            }
        }
        P::Address { direction, matcher } => match matcher {
            AddressMatcher::Exact(Address::Ip(expected)) => {
                live_tail_by_endpoint(*direction, |side| {
                    let ip = match side {
                        AddressDirection::Source => parse_ip(row.source_ip.as_deref()),
                        AddressDirection::Destination => parse_ip(row.destination_ip.as_deref()),
                        AddressDirection::Either => None,
                    }?;
                    Some(ip == *expected)
                })
            }
            AddressMatcher::Cidr { network, prefix } => {
                let (low, high) = cidr_bounds(*network, *prefix)?;
                live_tail_by_endpoint(*direction, |side| {
                    let ip = match side {
                        AddressDirection::Source => parse_ip(row.source_ip.as_deref()),
                        AddressDirection::Destination => parse_ip(row.destination_ip.as_deref()),
                        AddressDirection::Either => None,
                    }?;
                    Some(match (ip, low, high) {
                        (IpAddr::V4(v), IpAddr::V4(l), IpAddr::V4(h)) => v >= l && v <= h,
                        (IpAddr::V6(v), IpAddr::V6(l), IpAddr::V6(h)) => v >= l && v <= h,
                        _ => false,
                    })
                })
            }
            AddressMatcher::Exact(Address::Mac(expected)) => {
                let target = format_mac(expected);
                live_tail_by_endpoint(*direction, |side| {
                    let mac = match side {
                        AddressDirection::Source => row.source_mac.as_deref(),
                        AddressDirection::Destination => row.destination_mac.as_deref(),
                        AddressDirection::Either => None,
                    }?;
                    Some(mac.eq_ignore_ascii_case(&target))
                })
            }
        },
        P::Port { direction, range } => live_tail_by_endpoint(*direction, |side| {
            let port = match side {
                AddressDirection::Source => row.source_port,
                AddressDirection::Destination => row.destination_port,
                AddressDirection::Either => None,
            }?;
            Some(range.contains(&port))
        }),
        P::LinkType(expected) => Some(row.linktype == *expected),
        P::Truncated(expected) => Some((row.captured_len < row.original_len) == *expected),
        P::CapturedLength(range) => Some(range.contains(&row.captured_len)),
        P::TextContains(text) => {
            let node = TopologyExclusion::read(text)?;
            let endpoints = (
                parse_ip(row.source_ip.as_deref()),
                parse_ip(row.destination_ip.as_deref()),
            );
            Some(node.matches(endpoints, None))
        }
        _ => None,
    }
}

fn live_tail_matches_filter(row: &LiveTailRow, filter: &PacketFilterSet) -> bool {
    use crate::source::packet_filter::FilterRelation;
    if filter.is_empty() {
        return true;
    }
    filter.groups().all(|rows| {
        rows.iter().any(|and_row| {
            and_row.iter().all(|condition| {
                live_tail_eval_predicate(row, &condition.predicate)
                    == Some(condition.relation == FilterRelation::Is)
            })
        })
    })
}

/// One worker and one immutable selected-source snapshot. Histograms are published
/// only once all server pages are verified; raw bytes only after row identity checks.
pub(super) struct ViewportProvider {
    worker: RangeView,
    local: bool,
    pub local_sections: Arc<[crate::local_viewport::Section]>,
    local_section: Option<u32>,
    active_window: Option<crate::local_viewport::ActiveWindow>,
    pending_active: Option<crate::local_viewport::ActiveWindow>,
    active_stopped: bool,
    remote_append: Option<(u64, i128)>,
    pub source: SourceId,
    pub bounds: TimeBounds,
    pub through_id: u64,
    pub overview: Option<TimelineProtocolBins>,
    pub viewport: Option<TimelineProtocolBins>,
    /// Snapshot of the completed bins, independent of the latest IPC publication.
    pub viewport_through_id: u64,
    pub live_tail: LiveTailBuffer,
    pub rows: Vec<Row>,
    pub packet_area: Option<egui::Rect>,
    pub next_before: Option<u64>,
    local_reveal: Option<ReplayPoint>,
    // Only explicit jumps (e.g. a comparison sample) may move the list.
    // Resolve their time after the new scoped query has been installed.
    reveal_after_lookup: Option<u64>,
    pub detail: Option<Detail>,
    pub error: Option<String>,
    pub filter_error: Option<String>,
    transient_retry_count: u8,
    transient_retry_after: Option<Instant>,
    pub frame: RemoteTimelineFrame,
    overview_scope: Option<Scope>,
    overview_ready_scope: Option<Scope>,
    overview_visible_ns: i128,
    overview_width_ns: i128,
    viewport_scope: Option<Scope>,
    viewport_ready_scope: Option<Scope>,
    viewport_width_ns: i128,
    lanes: lanes::LaneCache,
    context_scope: Option<(Scope, i128)>,
    context_ready_scope: Option<(Scope, i128)>,
    context_buckets: Option<TimelineProtocolBins>,
    rows_scope: Option<Scope>,
    visible_page_scope: Option<Scope>,
    count_scope: Option<Scope>,
    facets_scope: Option<Scope>,
    analytics_scope: Option<Scope>,
    flow_target: Option<(u64, u64)>,
    replay_limit: Option<ReplayPoint>,
    replay_rows: bool,
    replay_through: Option<ReplayPoint>,
    counted_rows: Option<(Scope, Option<ReplayPoint>, u64)>,
    protocol_facets: Option<(Scope, Vec<(String, u64, u64)>)>,
    local_analytics: Option<(Scope, PagedAnalytics)>,
    facets_cached_full_end: bool,
    analytics_cached_full_end: bool,
    last_facets_completed: Option<Instant>,
    last_facets_duration: Duration,
    facets_cooldown_due: Option<Instant>,
    facets_notice: crate::swr::DelayedNotice,
    last_analytics_completed: Option<Instant>,
    last_analytics_duration: Duration,
    analytics_cooldown_due: Option<Instant>,
    analytics_notice: crate::swr::DelayedNotice,
    local_flow: Option<(u64, u64, Vec<Row>)>,
    exact_step: Option<ReplayPoint>,
    step_reply: Option<ReplayPoint>,
    nearest_reply: Option<Option<ReplayPoint>>,
    step_scope: Option<Scope>,
    local_filter: Option<FilterCache>,
    local_facet_filter: Option<FilterCache>,
    scroll: LocalScroll,
    detached_browsing: bool,
    queue: VecDeque<Task>,
    inflight: Option<Flight>,
    selected: Option<(u64, u64)>,
}

impl ViewportProvider {
    pub fn new(worker: RangeView, bounds: TimeBounds, through_id: u64) -> Self {
        let source = worker.source().clone();
        let duration = bounds.duration_seconds().max(0.000_000_001);
        let local = source.profile == crate::local_viewport::PROFILE;
        let mut frame =
            RemoteTimelineFrame::new(i128::from(bounds.first_ns), (0.0, duration), Some(duration));
        frame.is_local_paged = local;
        Self {
            worker,
            local,
            local_sections: Arc::default(),
            local_section: None,
            active_window: None,
            pending_active: None,
            active_stopped: false,
            remote_append: None,
            source,
            bounds,
            through_id,
            overview: None,
            viewport: None,
            viewport_through_id: 0,
            live_tail: LiveTailBuffer::default(),
            rows: Vec::new(),
            packet_area: None,
            next_before: None,
            local_reveal: None,
            reveal_after_lookup: None,
            detail: None,
            error: None,
            filter_error: None,
            transient_retry_count: 0,
            transient_retry_after: None,
            frame,
            overview_scope: None,
            overview_ready_scope: None,
            overview_visible_ns: 0,
            overview_width_ns: 0,
            viewport_scope: None,
            viewport_ready_scope: None,
            viewport_width_ns: 0,
            lanes: Default::default(),
            context_scope: None,
            context_ready_scope: None,
            context_buckets: None,
            rows_scope: None,
            visible_page_scope: None,
            count_scope: None,
            facets_scope: None,
            analytics_scope: None,
            flow_target: None,
            replay_limit: None,
            replay_rows: false,
            replay_through: None,
            counted_rows: None,
            protocol_facets: None,
            local_analytics: None,
            facets_cached_full_end: false,
            analytics_cached_full_end: false,
            last_facets_completed: None,
            last_facets_duration: Duration::ZERO,
            facets_cooldown_due: None,
            facets_notice: crate::swr::DelayedNotice::default(),
            last_analytics_completed: None,
            last_analytics_duration: Duration::ZERO,
            analytics_cooldown_due: None,
            analytics_notice: crate::swr::DelayedNotice::default(),
            local_flow: None,
            exact_step: None,
            step_reply: None,
            nearest_reply: None,
            step_scope: None,
            local_filter: None,
            local_facet_filter: None,
            scroll: LocalScroll::default(),
            detached_browsing: false,
            queue: VecDeque::new(),
            inflight: None,
            selected: None,
        }
    }

    pub fn new_local(
        worker: RangeView,
        sections: Arc<[crate::local_viewport::Section]>,
        through_id: u64,
    ) -> Result<Self, String> {
        let initial = sections.first().ok_or("本机录制没有可显示的段")?;
        let mut provider = Self::new(worker, initial.bounds, through_id);
        provider.local = true;
        provider.frame.is_local_paged = true;
        provider.local_section = Some(initial.id);
        provider.local_sections = sections;
        Ok(provider)
    }

    #[cfg(target_os = "macos")]
    pub fn new_active(
        worker: RangeView,
        window: crate::local_viewport::ActiveWindow,
    ) -> Result<Self, String> {
        let mut provider =
            Self::new_local(worker, window.sections.clone(), window.prefix.frames())?;
        provider.live_tail.push_batch(&window.tail_rows);
        provider.active_window = Some(window);
        Ok(provider)
    }

    // Historical name retained for existing view code. This flag selects
    // the full paged workbench (as opposed to the legacy QA-only feed).
    pub fn supports_review(&self)->bool{self.local&&self.worker.index.as_ref().is_none_or(|index|index.supports_review)}
    pub fn supports_comparison(&self)->bool{self.local&&self.worker.index.as_ref().is_none_or(|index|index.supports_compare)}
    pub fn is_remote_indexed(&self)->bool{self.worker.index.is_some()}
    pub fn remote_preparation(&self) -> Option<(u64, u64)> {
        self.worker.index.as_ref()?.preparation()
    }
    pub fn is_local(&self) -> bool {
        self.local
    }

    pub fn local_section(&self) -> Option<u32> {
        self.local_section
    }

    pub fn local_store_dir(&self) -> Option<&std::path::Path> {
        self.worker.local_store_dir()
    }

    pub fn is_active_recording(&self) -> bool {
        self.active_window.is_some()
    }

    pub fn is_appending(&self) -> bool {
        !self.active_stopped && (self.saves_active_prefix() || self.is_remote_indexed())
    }

    pub(super) fn active_prefix_bytes(&self) -> Option<u64> {
        self.pending_active
            .as_ref()
            .or(self.active_window.as_ref())
            .map(|window| window.prefix.bytes())
    }

    pub fn saves_active_prefix(&self) -> bool {
        self.pending_active
            .as_ref()
            .or(self.active_window.as_ref())
            .is_some_and(|window| !window.prefix.is_finished())
    }

    #[cfg(target_os = "macos")]
    pub fn stop_active(&mut self) {
        self.active_stopped = true;
        self.last_facets_completed = None;
        self.facets_cooldown_due = None;
        self.last_analytics_completed = None;
        self.analytics_cooldown_due = None;
    }

    #[cfg(target_os = "macos")]
    pub fn advance_active(
        &mut self,
        window: crate::local_viewport::ActiveWindow,
    ) -> Result<bool, String> {
        let current = self
            .pending_active
            .as_ref()
            .or(self.active_window.as_ref())
            .ok_or("本机分页来源不在采集中")?;
        if !current.prefix.is_same_recording(&window.prefix)
            || window.prefix.frames() < current.prefix.frames()
            || window.prefix.bytes() < current.prefix.bytes()
            || current.prefix.is_finished()
        {
            return Err("本机录制已提交前缀的来源或顺序无效".into());
        }
        let grew = window.prefix.bytes() > current.prefix.bytes();
        if self.error.is_none()
            && self.pending_active.is_none()
            && window.prefix.frames() == current.prefix.frames()
        {
            self.live_tail.push_batch(&window.tail_rows);
            self.active_window = Some(window);
            return Ok(grew);
        }
        // Mirror `advance_remote`: never cancel an in-flight or queued SQLite
        // query batch on every live IPC commit, and never silently diverge
        // bounds/through_id while an error is latched. Buffer tail rows
        // immediately so incremental live-tail previews are never lost, and
        // apply the latest stashed window in `poll()` once idle and error-free.
        if self.error.is_some() || self.inflight.is_some() || !self.queue.is_empty() {
            self.live_tail.push_batch(&window.tail_rows);
            self.pending_active = Some(window);
            return Ok(grew);
        }
        self.pending_active = None;
        let frames = window.prefix.frames();
        let sections = window.sections.clone();
        self.advance_prefix(sections, frames, Some(window), None)?;
        Ok(grew)
    }

    /// Packet IDs are recording-wide. Keep the other sections in the same
    /// bounded ring so switching back does not lose their preview.
    pub fn live_tail_row(&self, packet_id: u64) -> Option<&LiveTailRow> {
        let newest = self.live_tail.latest_packet_id()?;
        if packet_id < self.live_tail.oldest_packet_id()? || packet_id > self.through_id {
            return None;
        }
        // Direct offset for contiguous IDs. IPC can skip batches, so fall
        // back to a binary search of the descending ring when there is a gap.
        let offset = newest.checked_sub(packet_id)?;
        let mut hi = self.live_tail.len().min(
            usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .saturating_add(1),
        );
        let mut lo = 0;
        let mut pos = hi - 1;
        loop {
            let row = self.live_tail.newest_first_iter().nth(pos)?;
            match row.packet_id.cmp(&packet_id) {
                std::cmp::Ordering::Equal => {
                    return (Some(row.local_section) == self.local_section).then_some(row)
                }
                std::cmp::Ordering::Greater => lo = pos + 1,
                std::cmp::Ordering::Less => hi = pos,
            }
            if lo >= hi {
                return None;
            }
            pos = lo + (hi - lo) / 2;
        }
    }

    pub fn live_tail_newest_rows(&self, section: u32, max_rows: usize) -> Vec<Row> {
        self.live_tail
            .newest_first_iter()
            .filter(|r| r.local_section == section && r.packet_id <= self.through_id)
            .take(max_rows)
            .map(Row::from)
            .collect()
    }

    /// Return up to `max_rows` newest committed `live_tail` rows matching the
    /// active filter (including MAC/IP/Port/Protocol filters), or `None` when
    /// the active filter requires SQLite evaluation.
    pub fn live_tail_newest_rows_for_active_filter(
        &self,
        section: u32,
        max_rows: usize,
    ) -> Option<Vec<Row>> {
        let paged_filter = self.rows_scope.as_ref().map(|scope| &scope.filter);
        let active_filter = if paged_filter.is_none_or(|f| *f == Filter::default()) {
            match self.local_filter.as_ref() {
                None => None,
                Some((Ok(set), Ok(compiled)))
                    if set.is_empty() && *compiled == Filter::default() =>
                {
                    None
                }
                Some((Ok(set), Ok(_))) if live_tail_filter_supported(set) => Some(set),
                _ => return None,
            }
        } else {
            let expected = paged_filter.unwrap();
            match self.local_filter.as_ref() {
                Some((Ok(set), Ok(compiled)))
                    if compiled == expected && live_tail_filter_supported(set) =>
                {
                    Some(set)
                }
                _ => return None,
            }
        };
        let Some(filter_set) = active_filter else {
            return Some(self.live_tail_newest_rows(section, max_rows));
        };
        Some(
            self.live_tail
                .newest_first_iter()
                .filter(|r| {
                    r.local_section == section
                        && r.packet_id <= self.through_id
                        && live_tail_matches_filter(r, filter_set)
                })
                .take(max_rows)
                .map(Row::from)
                .collect(),
        )
    }

    /// Clear background summary cooldown wakeups when the filter drawer and
    /// diagnostics summary views are hidden so idle tabs do not wake SQLite.
    pub fn pause_hidden_summary_wakeups(&mut self, facets_visible: bool, analytics_visible: bool) {
        if !facets_visible {
            self.facets_cooldown_due = None;
        }
        if !analytics_visible {
            self.analytics_cooldown_due = None;
        }
    }

    /// 告诉 ViewportProvider 当前报文列表是否处于「脱离顶部自由浏览 / 手动暂停」状态。
    /// 当 detached == true 时，advance_active / advance_prefix 禁止重发 Task::Rows(None) 冲掉当前浏览页！
    /// 而是原地推进 visible_page_scope 的 through_id / end_ns，并在 through_id > top_row.packet_id 时置 scroll.has_newer = true。
    pub fn rows_filter(&self) -> Option<&Filter> {
        self.rows_scope.as_ref().map(|scope| &scope.filter)
    }

    pub fn has_newer_rows(&self) -> bool {
        self.scroll.has_newer
    }

    pub fn set_detached_browsing(&mut self, detached: bool) {
        let was_detached = self.detached_browsing;
        self.detached_browsing = detached;
        if was_detached && !detached && self.scroll.has_newer {
            self.rows_scope = None;
        }
    }

    /// 当用户处于 detached 态向上滚轮接近顶部且 has_newer == true 时，
    /// 若当前 rows 顶部帧号落在 live_tail 范围内，直接从 live_tail 零 SQLite 延迟前插更新帧（降序、去重、受 LOCAL_ROW_LIMIT 保护），
    /// 返回实际前插的新行数，并自动刷新 scroll.has_newer（当通过 live_tail 已抵达 through_id 时置 has_newer = false）。
    pub fn splice_newer_from_live_tail(&mut self, max_rows: usize) -> usize {
        if max_rows == 0
            || !self.local
            || self.replay_rows
            || self.replay_limit.is_some()
            || self.has_inflight(|t| matches!(t, Task::PageEdge(..)))
            || self.queue.iter().any(|t| matches!(t, Task::PageEdge(..)))
        {
            return 0;
        }
        let Some(scope) = self.visible_page_scope.as_ref() else {
            return 0;
        };
        let Some(section) = scope.local_section else {
            return 0;
        };
        let Some(top_id) = self.rows.first().map(|row| row.packet_id) else {
            return 0;
        };
        let max_id = self.through_id;
        let Some(oldest_tail) = self.live_tail.oldest_packet_id() else {
            if top_id >= max_id {
                self.scroll.has_newer = false;
            }
            return 0;
        };
        let Some(latest_tail) = self.live_tail.latest_packet_id() else {
            if top_id >= max_id {
                self.scroll.has_newer = false;
            }
            return 0;
        };
        if top_id >= max_id {
            self.scroll.has_newer = false;
            return 0;
        }
        let active_filter = if scope.filter == Filter::default() {
            None
        } else {
            match self.local_filter.as_ref() {
                Some((Ok(set), Ok(compiled)))
                    if *compiled == scope.filter && live_tail_filter_supported(set) =>
                {
                    Some(set)
                }
                _ => return 0,
            }
        };
        if top_id.saturating_add(1) < oldest_tail || latest_tail <= top_id {
            return 0;
        }
        let bounds_end = self.bounds.absolute().1;
        let end_ns = scope.end_ns.min(bounds_end);
        let mut expected_id = top_id + 1;
        let mut asc_rows = Vec::with_capacity(max_rows.min(64));
        for row in self.live_tail.newest_first_iter().rev() {
            if row.packet_id <= top_id {
                continue;
            }
            if row.packet_id > max_id {
                break;
            }
            if row.packet_id != expected_id {
                // Gap in live_tail (e.g. skipped IPC batch); let SQLite PageEdge fill it.
                break;
            }
            expected_id += 1;
            let time = i128::from(row.time_ns);
            if row.packet_id <= self.through_id
                && row.local_section == section
                && (scope.start_ns..end_ns).contains(&time)
                && active_filter.is_none_or(|filter| live_tail_matches_filter(row, filter))
            {
                asc_rows.push(Row::from(row));
                if asc_rows.len() == max_rows {
                    break;
                }
            }
        }
        let reached_through = expected_id > max_id;
        if asc_rows.is_empty() {
            if reached_through {
                self.scroll.has_newer = false;
            }
            return 0;
        }
        asc_rows.reverse();
        let added = asc_rows.len();
        let evict = (self.rows.len() + added).saturating_sub(LOCAL_ROW_LIMIT);
        if evict > 0 {
            self.rows.truncate(self.rows.len().saturating_sub(evict));
        }
        asc_rows.append(&mut self.rows);
        self.rows = asc_rows;
        self.scroll.shift_rows += added as i32;
        if evict > 0 {
            self.next_before = self.rows.last().map(|row| row.packet_id);
        }
        if let Some(vp) = self.visible_page_scope.as_mut() {
            vp.through_id = vp.through_id.max(max_id).min(self.through_id);
            vp.end_ns = vp.end_ns.min(bounds_end);
        }
        self.scroll.has_newer = !reached_through;
        added
    }

    /// 脱离实时态时，若 `paged_preview` 曾通过 `live_tail` 展示了比 `self.rows` 更早的连续帧，
    /// 将这部分连续尾窗行无缝追加到 `self.rows` 末尾（受 `LOCAL_ROW_LIMIT` 保护）并同步推进 `next_before`，
    /// 避免脱离瞬间因清空 `paged_preview` 导致列表截断与跳位。
    pub fn extend_older_from_live_tail(&mut self, max_rows: usize) -> usize {
        if max_rows == 0
            || !self.local
            || self.replay_rows
            || self.replay_limit.is_some()
            || self.has_inflight(|t| matches!(t, Task::PageEdge(..)))
            || self.queue.iter().any(|t| matches!(t, Task::PageEdge(..)))
        {
            return 0;
        }
        let Some(scope) = self.visible_page_scope.as_ref() else {
            return 0;
        };
        let Some(section) = scope.local_section else {
            return 0;
        };
        let Some(bottom_id) = self.rows.last().map(|row| row.packet_id) else {
            return 0;
        };
        if bottom_id <= 1 || self.rows.len() >= LOCAL_ROW_LIMIT {
            return 0;
        }
        let active_filter = if scope.filter == Filter::default() {
            None
        } else {
            match self.local_filter.as_ref() {
                Some((Ok(set), Ok(compiled)))
                    if *compiled == scope.filter && live_tail_filter_supported(set) =>
                {
                    Some(set)
                }
                _ => return 0,
            }
        };
        let capacity = LOCAL_ROW_LIMIT.saturating_sub(self.rows.len()).min(max_rows);
        if capacity == 0 {
            return 0;
        }
        let mut expected_id = bottom_id - 1;
        let mut older = Vec::with_capacity(capacity.min(64));
        for row in self.live_tail.newest_first_iter() {
            if row.packet_id >= bottom_id {
                continue;
            }
            if row.packet_id != expected_id {
                break;
            }
            let time = i128::from(row.time_ns);
            if row.local_section == section
                && (scope.start_ns..scope.end_ns).contains(&time)
                && active_filter.is_none_or(|filter| live_tail_matches_filter(row, filter))
            {
                older.push(Row::from(row));
                if older.len() == capacity {
                    break;
                }
            }
            if expected_id <= 1 {
                break;
            }
            expected_id -= 1;
        }
        let added = older.len();
        if added > 0 {
            self.rows.extend(older);
            let last_id = self.rows.last().map(|row| row.packet_id);
            self.next_before = last_id.filter(|&id| id > 1);
        }
        added
    }

    /// For an unfiltered live edge, overlay onto the last authoritative bins,
    /// never onto a previous preview. The timeline accepts at most 256 columns.
    pub fn live_tail_histogram_overlay(
        &self,
        bins: &TimelineProtocolBins,
        after_packet_id: u64,
    ) -> Option<TimelineProtocolBins> {
        self.live_tail_histogram_overlay_until(bins, after_packet_id, None, None)
    }

    /// 供时间轴主图使用：不仅在无筛选时叠加尾窗，还支持在 live_follow 态接收可选 `horizon_ns: Option<i128>`，
    /// 把右端 `end_ns` 平滑延续到 `horizon_ns.max(last_ns + 1)`（补 0 桶直至 80% 青线处，消除波形与「最新」青线之间的呼吸空白缝！）；
    /// 当传入活跃筛选 `filter: Option<&crate::source::packet_filter::PacketFilterSet>` 时，若可基于 LiveTailRow 字段精确匹配（协议/IP/端口）也同步叠加尾窗。
    pub fn live_tail_histogram_overlay_until(
        &self,
        bins: &super::timeline_ui::TimelineProtocolBins,
        after_packet_id: u64,
        horizon_ns: Option<i128>,
        filter: Option<&crate::source::packet_filter::PacketFilterSet>,
    ) -> Option<super::timeline_ui::TimelineProtocolBins> {
        self.live_tail_histogram_overlay_inner(bins, after_packet_id, horizon_ns, filter, false)
    }

    /// 供本机分页模式总览条使用：将未落盘的实时尾窗报文同步叠加至总览并延续至当前 horizon，
    /// 让「总览」与下方「包/秒」明细时间轴实时步调一致。
    pub fn live_tail_overview_overlay_until(
        &self,
        bins: &super::timeline_ui::TimelineProtocolBins,
        horizon_ns: Option<i128>,
    ) -> Option<super::timeline_ui::TimelineProtocolBins> {
        let after_packet_id = self
            .overview_ready_scope
            .as_ref()
            .map_or(self.through_id, |scope| scope.through_id);
        self.live_tail_histogram_overlay_inner(bins, after_packet_id, horizon_ns, None, true)
    }

    /// 供筛选背景总览（`context_buckets`）使用：背景始终无筛选，因此使用
    /// `context_ready_scope` 的 `through_id` 且跳过 `scope_has_filter` 拦截，
    /// 让背景波形与筛选前景及实时尾窗保持同步。
    #[allow(dead_code)]
    pub fn live_tail_context_overlay_until(
        &self,
        bins: &super::timeline_ui::TimelineProtocolBins,
        horizon_ns: Option<i128>,
    ) -> Option<super::timeline_ui::TimelineProtocolBins> {
        let after_packet_id = self
            .context_ready_scope
            .as_ref()
            .map_or(self.through_id, |(scope, _)| scope.through_id);
        self.live_tail_histogram_overlay_inner(bins, after_packet_id, horizon_ns, None, true)
    }

    fn live_tail_visible_through_id(&self) -> u64 {
        self.pending_active
            .as_ref()
            .map_or(self.through_id, |w| w.prefix.frames().max(self.through_id))
    }

    fn live_tail_histogram_overlay_inner(
        &self,
        bins: &super::timeline_ui::TimelineProtocolBins,
        after_packet_id: u64,
        horizon_ns: Option<i128>,
        filter: Option<&crate::source::packet_filter::PacketFilterSet>,
        overview: bool,
    ) -> Option<super::timeline_ui::TimelineProtocolBins> {
        let section = self.local_section?;
        if self.replay_limit.is_some()
            || (!overview && self.filter_error.is_some())
            || bins.width_ns <= 0
            || bins.end_ns <= bins.start_ns
        {
            return None;
        }
        // Do not overlay live tail onto stale bins belonging to a different filter during SWR transition.
        if !overview {
            if let (Some(ready), Some(current)) = (&self.viewport_ready_scope, &self.viewport_scope)
            {
                if ready.filter != current.filter {
                    return None;
                }
            }
        }
        let active_filter = if overview {
            None
        } else {
            filter.filter(|f| !f.is_empty())
        };
        let scope_has_filter = !overview
            && self
                .viewport_scope
                .as_ref()
                .is_some_and(|q| q.filter != Filter::default());
        let can_match_tail = match (scope_has_filter, active_filter) {
            (false, None) => true,
            (_, Some(f)) => live_tail_filter_supported(f),
            (true, None) => false,
        };
        // Never stretch bins with an empty zero-filled tail across horizon_ns
        // while an unsupported live-tail filter is waiting for SQLite.
        if !overview && !can_match_tail {
            return None;
        }
        let visible_through = self.live_tail_visible_through_id();
        let has_tail_candidates = can_match_tail && !self.live_tail.is_empty();
        // Arrival order is not timestamp order. Include rows newer than the
        // completed snapshot OR at/after bins.end_ns (e.g. after returning from
        // a historical pan where viewport_through_id == through_id but bins.end_ns < latest),
        // while skipping rows already covered inside [bins.start_ns, bins.end_ns) <= after_packet_id.
        let mut matched: Vec<&LiveTailRow> = Vec::new();
        let mut last_tail_end: Option<i128> = None;
        if has_tail_candidates {
            for row in self.live_tail.newest_first_iter() {
                if row.packet_id > visible_through || row.local_section != section {
                    continue;
                }
                let time_ns = i128::from(row.time_ns);
                if time_ns < bins.start_ns {
                    continue;
                }
                if row.packet_id <= after_packet_id && time_ns < bins.end_ns {
                    continue;
                }
                if active_filter.is_some_and(|f| !live_tail_matches_filter(row, f)) {
                    continue;
                }
                let row_end = time_ns + 1;
                last_tail_end = Some(last_tail_end.map_or(row_end, |prev| prev.max(row_end)));
                matched.push(row);
            }
        }
        let horizon_end = horizon_ns.filter(|&h| h > bins.end_ns);
        if last_tail_end.is_none() && horizon_end.is_none() {
            return None;
        }
        let mut end_ns = bins.end_ns;
        if let Some(last_end) = last_tail_end {
            end_ns = end_ns.max(last_end);
        }
        if let Some(horizon) = horizon_end {
            end_ns = end_ns.max(horizon);
        }
        let columns = (end_ns - 1 - bins.start_ns) / bins.width_ns + 1;
        let skip = (columns - 256).max(0);
        let start_ns = bins.start_ns + skip * bins.width_ns;
        let count = columns.min(256) as usize;
        let trim = skip.min(bins.bins as i128) as usize;
        let extend = |series: &[(String, Vec<usize>)]| {
            series
                .iter()
                .map(|(name, values)| {
                    let mut data = values.get(trim..).unwrap_or_default().to_vec();
                    data.resize(count, 0);
                    (name.clone(), data)
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let mut packets = extend(&bins.protocols);
        let mut bytes = bins.wire_bytes.as_deref().map(extend);
        let add = |series: &mut std::collections::BTreeMap<String, Vec<usize>>,
                   name: &str,
                   i: usize,
                   n: usize| {
            let values = match series.get_mut(name) {
                Some(values) => values,
                None => series
                    .entry(name.to_owned())
                    .or_insert_with(|| vec![0; count]),
            };
            values[i] = values[i].saturating_add(n);
        };
        for row in matched {
            let delta = i128::from(row.time_ns) - start_ns;
            if delta < 0 {
                continue;
            }
            let i = (delta / bins.width_ns) as usize;
            if i >= count {
                continue;
            }
            add(&mut packets, &row.protocol, i, 1);
            if let Some(bytes) = &mut bytes {
                add(bytes, &row.protocol, i, row.original_len as usize);
            }
        }
        Some(TimelineProtocolBins {
            origin_ns: bins.origin_ns,
            start_ns,
            end_ns,
            width_ns: bins.width_ns,
            bins: count,
            protocols: packets.into_iter().collect(),
            wire_bytes: bytes.map(|map| map.into_iter().collect()),
        })
    }

    pub fn retry(&mut self) {
        self.error = None;
        self.transient_retry_count = 0;
        self.transient_retry_after = None;
        self.facets_cooldown_due = None;
        self.analytics_cooldown_due = None;
        self.invalidate_local_queries_keep_visible(true);
        if self.is_remote_indexed() {
            self.worker.reset_remote_bridge();
        }
    }

    pub fn retry_remote(&mut self) {
        if self.is_remote_indexed() {
            self.retry();
        }
    }

    pub fn reset_remote_bridge(&mut self) {
        self.worker.reset_remote_bridge();
    }
    pub fn advance_remote(
        &mut self,
        bounds: TimeBounds,
        count: u64,
        stopped: bool,
        ordered_after: Option<u64>,
    ) -> Result<bool, String> {
        if !self.is_remote_indexed()||count<self.through_id||bounds.first_ns>self.bounds.first_ns
            ||bounds.last_ns<self.bounds.last_ns||self.active_stopped&&count!=self.through_id{
            return Err("远端录制的已确认范围发生了变化，请重新选择录制".into())
        }
        // Mirror `advance_active`: never mutate `through_id`, `bounds`,
        // `frame.bounds`, or `active_stopped` while latched in error.
        if self.error.is_some() {
            return Ok(false);
        }
        if count==self.through_id{
            if stopped && !self.active_stopped {
                self.last_facets_completed = None;
                self.facets_cooldown_due = None;
                self.last_analytics_completed = None;
                self.analytics_cooldown_due = None;
            }
            self.active_stopped=stopped;
            return Ok(false)
        }
        // Let a complete set of pages arrive before taking the next
        // snapshot. Repeated status replies must never cancel a slow read.
        if self.inflight.is_some() || !self.queue.is_empty(){
            return Ok(false)
        }
        let earliest = append::remote_floor(self.through_id, self.bounds, bounds, ordered_after);
        self.advance_prefix(
            vec![crate::local_viewport::Section::remote(bounds, count)].into(),
            count,
            None,
            earliest,
        )?;
        if stopped && !self.active_stopped {
            self.last_facets_completed = None;
            self.facets_cooldown_due = None;
            self.last_analytics_completed = None;
            self.analytics_cooldown_due = None;
        }
        self.active_stopped=stopped;
        Ok(true)
    }

    fn advance_prefix(
        &mut self,
        sections: Arc<[crate::local_viewport::Section]>,
        count: u64,
        window: Option<crate::local_viewport::ActiveWindow>,
        remote_floor: Option<i128>,
    ) -> Result<(), String> {
        let bounds=sections.iter().find(|section|Some(section.id)==self.local_section)
            .ok_or("当前录制段未出现在新的已提交前缀")?.bounds;
        // Capture the previous scope before invalidation. Only the live
        // right edge may extend. A historical view keeps its original grid.
        let old_bounds_end = self.bounds.absolute().1;
        let new_bounds_end = bounds.absolute().1;
        let extend_detail = window.is_some() && self.viewport_scope.as_ref().is_some_and(|scope| {
            scope.filter == Filter::default() && scope.end_ns == old_bounds_end
        });
        let preserve_detached = self.detached_browsing
            && !self.replay_rows
            && !self.rows.is_empty()
            && self.visible_page_scope.is_some();
        let saved_visible_page_scope = preserve_detached.then(|| self.visible_page_scope.clone()).flatten();
        let saved_rows_scope = preserve_detached.then(|| self.rows_scope.clone()).flatten();
        let saved_next_before = self.next_before;
        let saved_has_newer = self.scroll.has_newer;
        if let Some(window) = &window {
            self.live_tail.push_batch(&window.tail_rows);
        }
        let pending = self
            .selected
            .and_then(|(_, id)| self.rows.iter().find(|row| row.packet_id == id).cloned());
        // Keep stale-while-revalidate histograms, context, facets, counts, analytics,
        // and rows visible while the new prefix re-queries so live capture never flashes.
        self.remote_append = remote_floor.map(|t| (self.through_id, t));
        let safe = window.as_ref()
            .and_then(|w| w.prefix.earliest_append_since(self.through_id))
            .or(remote_floor)
            .filter(|_|self.idle() && self.error.is_none() && self.filter_error.is_none()
                && bounds.first_ns==self.bounds.first_ns);
        if let Some(first)=safe{
            self.lift_completed(count,first);
        }else{
            self.invalidate_local_queries_keep_visible(false);
            self.context_scope=None;
        }
        self.through_id = count;
        self.local_sections = sections;
        self.active_window = window;
        self.bounds = bounds;
        if preserve_detached {
            let advance_scope = |mut scope: Scope| {
                if scope.end_ns == old_bounds_end && new_bounds_end > scope.end_ns {
                    scope.end_ns = new_bounds_end;
                }
                scope.through_id = count;
                scope
            };
            if let Some(scope) = saved_visible_page_scope {
                self.visible_page_scope = Some(advance_scope(scope));
            }
            if let Some(scope) = saved_rows_scope {
                self.rows_scope = Some(advance_scope(scope));
            }
            self.next_before = saved_next_before;
            self.scroll.has_newer = saved_has_newer
                || self.rows.first().is_some_and(|top| count > top.packet_id);
        }
        let duration = self.bounds.duration_seconds().max(0.000_000_001);
        let new_origin = i128::from(self.bounds.first_ns);
        if self.frame.origin_ns != new_origin {
            if let Some(bins) = self.overview.as_mut() {
                bins.origin_ns = new_origin;
            }
            if let Some(bins) = self.viewport.as_mut() {
                bins.origin_ns = new_origin;
            }
            if let Some(bins) = self.context_buckets.as_mut() {
                bins.origin_ns = new_origin;
            }
            if let Some(bins) = self.frame.context_buckets.as_mut() {
                bins.origin_ns = new_origin;
            }
            self.lanes.update_origin(new_origin);
            self.frame.origin_ns = new_origin;
        }
        self.frame.bounds = (0.0, duration);
        self.frame.latest = Some(duration);
        self.frame.is_local_paged = true;
        self.frame.overview = self.overview.clone();
        // Keep the published frame current between IPC arrival and the next
        // query. Only the frame carries a preview, never the authoritative bins.
        self.frame.detail = self.viewport.as_ref().map(|bins| {
            if extend_detail {
                if let Some(preview) = self.live_tail_histogram_overlay(bins, self.viewport_through_id) {
                    return preview;
                }
            }
            bins.clone()
        });
        if let Some((_, id)) = self.selected {
            self.selected = Some((self.through_id, id));
            self.queue.retain(|task| !matches!(task, Task::Detail(..)));
            if self.detail.is_none() {
                if let Some(row) = pending {
                    self.queue
                        .push_front(Task::Detail(Some(row), id, self.through_id));
                } else if self.local {
                    self.queue
                        .push_front(Task::Detail(None, id, self.through_id));
                }
            }
        }
        Ok(())
    }

    pub fn select_local_section(&mut self, id: u32) -> Result<(), String> {
        let section = self
            .local_sections
            .iter()
            .find(|section| section.id == id)
            .cloned()
            .ok_or("未找到本机录制段")?;
        if self.local_section == Some(id) {
            return Ok(());
        }
        self.reset_local_queries();
        self.clear_step();
        self.replay_limit = None;
        self.reveal_after_lookup = None;
        self.queue.clear();
        self.detail = None;
        self.selected = None;
        self.error = None;
        self.filter_error = None;
        self.transient_retry_count = 0;
        self.transient_retry_after = None;
        self.local_filter = None;
        self.local_facet_filter = None;
        self.protocol_facets = None;
        self.facets_scope = None;
        self.facets_cached_full_end = false;
        self.last_facets_completed = None;
        self.last_facets_duration = Duration::ZERO;
        self.facets_cooldown_due = None;
        self.facets_notice.clear();
        self.local_analytics = None;
        self.analytics_scope = None;
        self.analytics_cached_full_end = false;
        self.last_analytics_completed = None;
        self.last_analytics_duration = Duration::ZERO;
        self.analytics_cooldown_due = None;
        self.analytics_notice.clear();
        self.local_flow = None;
        self.flow_target = None;
        self.counted_rows = None;
        self.context_scope = None;
        self.context_ready_scope = None;
        self.context_buckets = None;
        self.lanes.clear_for_section();
        self.local_section = Some(id);
        self.bounds = section.bounds;
        let end = self.bounds.duration_seconds().max(0.000_000_001);
        self.frame =
            RemoteTimelineFrame::new(i128::from(self.bounds.first_ns), (0.0, end), Some(end));
        self.frame.is_local_paged = true;
        Ok(())
    }

    pub fn local_frame_count(&self) -> u64 {
        self.local_sections
            .iter()
            .find(|section| Some(section.id) == self.local_section)
            .map_or(self.through_id, |section| section.frames)
    }

    fn exact_local_packet_count(&self) -> Option<u64> {
        if self.filter_error.is_some() {
            return None;
        }
        let scope = self.count_scope.as_ref()?;
        if scope.start_ns >= scope.end_ns {
            return Some(0);
        }
        let entire_section = self.bounds.absolute() == (scope.start_ns, scope.end_ns);
        if self.replay_through.is_none() {
            if entire_section && scope.filter == Filter::default() {
                return Some(self.local_frame_count());
            }
            if let Some(count) = self
                .counted_rows
                .as_ref()
                .filter(|(counted, through, _)| counted == scope && through.is_none())
                .map(|(_, _, count)| *count)
            {
                return Some(count);
            }
            let bins = if self.overview_scope.as_ref() == Some(scope)
                && self.overview_ready_scope.as_ref() == Some(scope)
                && !self.histogram_pending(Chart::Overview)
            {
                self.overview.as_ref()
            } else if self.viewport_scope.as_ref() == Some(scope)
                && self.viewport_ready_scope.as_ref() == Some(scope)
                && !self.histogram_pending(Chart::Viewport)
            {
                self.viewport.as_ref()
            } else {
                None
            };
            if let Some(bins) = bins {
                return Some(
                    bins.protocols
                        .iter()
                        .flat_map(|(_, bins)| bins)
                        .map(|&n| n as u64)
                        .sum(),
                );
            }
        }
        self.counted_rows
            .as_ref()
            .filter(|(counted, through, _)| counted == scope && *through == self.replay_through)
            .map(|(_, _, count)| *count)
    }

    pub fn local_packet_count(&self) -> Option<u64> {
        if let Some(exact) = self.exact_local_packet_count() {
            return Some(exact);
        }
        if self.filter_error.is_some() {
            return None;
        }
        let scope = self.count_scope.as_ref()?;
        if scope.start_ns >= scope.end_ns {
            return Some(0);
        }
        // SWR: same section/filter/selection when only through_id or the live
        // right edge advanced; keep the previous valid count so the banner never
        // flashes "正在筛选…" or hides "查看报文 →".
        let (_, bounds_end) = self.bounds.absolute();
        self.counted_rows
            .as_ref()
            .filter(|(counted, through, _)| {
                counted.local_section == scope.local_section
                    && counted.filter == scope.filter
                    && *through == self.replay_through
                    && counted.through_id <= scope.through_id
                    && counted.start_ns == scope.start_ns
                    && (counted.end_ns == scope.end_ns
                        || (counted.end_ns <= scope.end_ns && scope.end_ns == bounds_end))
            })
            .map(|(_, _, count)| *count)
    }

    pub fn request_local_packet_count(&mut self, playing: bool) {
        if !self.local
            || playing
            || self.filter_error.is_some()
            || self.exact_local_packet_count().is_some()
        {
            return;
        }
        let Some(scope) = self.count_scope.as_ref() else {
            return;
        };
        let through = self.replay_through;
        let wanted = |task: &Task| matches!(task, Task::Count(other, tail) if other == scope && *tail == through);
        if self.has_inflight(wanted) || self.queue.iter().any(wanted) {
            return;
        }
        self.queue.retain(|task| !matches!(task, Task::Count(..)));
        self.queue.push_back(Task::Count(scope.clone(), through));
    }

    fn scope_is_live_swr(&self, cached: &Scope, wanted: &Scope, cached_full_end: bool) -> bool {
        if !(self.is_active_recording() || self.is_appending())
            || self.replay_limit.is_some()
            || self.replay_rows
            || wanted.through_id > self.through_id
            || cached.local_section != wanted.local_section
            || cached.filter != wanted.filter
            || cached.start_ns != wanted.start_ns
        {
            return false;
        }
        let live_end_advanced = cached_full_end
            && cached.end_ns < wanted.end_ns
            && wanted.end_ns == self.bounds.absolute().1;
        if cached.through_id < wanted.through_id {
            cached.end_ns == wanted.end_ns || live_end_advanced
        } else {
            cached.through_id == wanted.through_id && live_end_advanced
        }
    }

    fn summary_refresh_interval(&self, last_duration: Duration) -> Duration {
        let (base, cap) = if self.is_remote_indexed() {
            (REMOTE_LIVE_SUMMARY_REFRESH, REMOTE_LIVE_SUMMARY_REFRESH_MAX)
        } else {
            (LIVE_SUMMARY_REFRESH, LIVE_SUMMARY_REFRESH_MAX)
        };
        crate::swr::adaptive_interval(base, last_duration, 4, cap)
    }

    pub fn sync_local_facets(
        &mut self,
        selection: Option<(f64, f64)>,
        facet_filter: Filter,
    ) -> Result<(), String> {
        self.facets_cooldown_due = None;
        if !self.local {
            return Ok(());
        }
        let (start_ns, end_ns) = self.bounds.absolute();
        let raw_duration = self.bounds.duration_seconds();
        let scope = if let Some(range) = selection {
            let start = range.0.clamp(0.0, raw_duration);
            let end = range.1.clamp(0.0, raw_duration + 0.000_000_001);
            let mut scope = self.bounds.scope(
                self.through_id,
                start,
                end.max(start + 0.000_000_001),
                facet_filter,
            )?;
            scope.local_section = self.local_section;
            scope
        } else {
            Scope {
                local_section: self.local_section,
                through_id: self.through_id,
                start_ns,
                end_ns,
                filter: facet_filter,
            }
        };
        let scope = clip_replay(scope, self.replay_limit);
        if self
            .protocol_facets
            .as_ref()
            .is_some_and(|(cached, _)| cached == &scope)
        {
            self.facets_scope = Some(scope);
            self.facets_notice.clear();
            return Ok(());
        }
        let live_swr = self
            .protocol_facets
            .as_ref()
            .is_some_and(|(cached, _)| self.scope_is_live_swr(cached, &scope, self.facets_cached_full_end));
        if live_swr {
            let cooldown = self.summary_refresh_interval(self.last_facets_duration);
            if let Some(completed) = self.last_facets_completed {
                let due = completed + cooldown;
                if due.saturating_duration_since(Instant::now()) >= Duration::from_millis(1) {
                    self.facets_scope = Some(scope);
                    self.facets_cooldown_due = Some(due);
                    self.facets_notice.clear();
                    return Ok(());
                }
            }
        }
        let wanted = |task: &Task| matches!(task, Task::ProtocolFacets(other) if other == &scope);
        if self.facets_scope.as_ref() == Some(&scope)
            && (self.has_inflight(wanted) || self.queue.iter().any(wanted))
        {
            return Ok(());
        }
        self.facets_scope = Some(scope.clone());
        let now = Instant::now();
        if live_swr {
            self.facets_notice.arm(now);
        } else {
            self.facets_notice.restart(now);
        }
        self.queue
            .retain(|task| !matches!(task, Task::ProtocolFacets(..)));
        self.queue.push_back(Task::ProtocolFacets(scope));
        Ok(())
    }

    pub fn protocol_facets_snapshot(&self) -> (Option<&[(String, u64, u64)]>, bool) {
        let current_entry = self.protocol_facets.as_ref().filter(|(scope, _)| {
            self.replay_limit.is_none() || self.facets_scope.as_ref() == Some(scope)
        });
        let current = current_entry.map(|(_, facets)| facets.as_slice());
        let pending = match (&self.facets_scope, current_entry) {
            (Some(wanted), Some((cached, _))) => {
                if wanted == cached {
                    false
                } else if self.scope_is_live_swr(cached, wanted, self.facets_cached_full_end) {
                    let active = self.has_inflight(|t| matches!(t, Task::ProtocolFacets(..)))
                        || self
                            .queue
                            .iter()
                            .any(|t| matches!(t, Task::ProtocolFacets(..)));
                    active && self.facets_notice.elapsed_past(SUMMARY_NOTICE_DELAY)
                } else {
                    true
                }
            }
            (Some(_), None) => true,
            (None, _) => false,
        };
        (current, pending)
    }

    pub fn request_local_analytics(&mut self) {
        self.analytics_cooldown_due = None;
        if !self.local || self.filter_error.is_some() || self.error.is_some() {
            return;
        }
        let Some(scope) = self.count_scope.clone() else {
            return;
        };
        if scope.start_ns >= scope.end_ns {
            return;
        }
        if self
            .local_analytics
            .as_ref()
            .is_some_and(|(cached, _)| cached == &scope)
        {
            self.analytics_scope = Some(scope);
            self.analytics_notice.clear();
            return;
        }
        let live_swr = self.local_analytics.as_ref().is_some_and(|(cached, _)| {
            self.scope_is_live_swr(cached, &scope, self.analytics_cached_full_end)
        });
        if live_swr {
            let cooldown = self.summary_refresh_interval(self.last_analytics_duration);
            if let Some(completed) = self.last_analytics_completed {
                let due = completed + cooldown;
                if due.saturating_duration_since(Instant::now()) >= Duration::from_millis(1) {
                    self.analytics_scope = Some(scope);
                    self.analytics_cooldown_due = Some(due);
                    self.analytics_notice.clear();
                    return;
                }
            }
        }
        self.analytics_scope = Some(scope.clone());
        let wanted = |task: &Task| matches!(task, Task::LocalAnalytics(other) if other == &scope);
        if self.has_inflight(wanted) || self.queue.iter().any(wanted) {
            return;
        }
        let now = Instant::now();
        if live_swr {
            self.analytics_notice.arm(now);
        } else {
            self.analytics_notice.restart(now);
        }
        self.queue
            .retain(|task| !matches!(task, Task::LocalAnalytics(..)));
        self.queue.push_back(Task::LocalAnalytics(scope));
    }

    pub fn local_analytics_snapshot(&self) -> (Option<&PagedAnalytics>, bool) {
        if self.error.is_some() || self.filter_error.is_some() {
            return (None, false);
        }
        let Some(scope) = &self.count_scope else {
            return (None, false);
        };
        let exact = self
            .local_analytics
            .as_ref()
            .is_some_and(|(cached, _)| cached == scope);
        let current = self.local_analytics_for_scope(scope);
        if exact {
            return (current, false);
        }
        let wanted = self.analytics_scope.as_ref() == Some(scope);
        if !wanted {
            return (current, false);
        }
        let pending = match current {
            None => true,
            Some(_) => {
                let active = self.has_inflight(|t| matches!(t, Task::LocalAnalytics(..)))
                    || self
                        .queue
                        .iter()
                        .any(|t| matches!(t, Task::LocalAnalytics(..)));
                active && self.analytics_notice.elapsed_past(SUMMARY_NOTICE_DELAY)
            }
        };
        (current, pending)
    }

    /// Match the entire request, including its section, committed prefix, time range and filter.
    /// During live capture, retain the previous analytics as SWR when only `through_id`
    /// (or the live right edge) advanced on the same section/filter/selection.
    pub fn local_analytics_for_scope(&self, scope: &Scope) -> Option<&PagedAnalytics> {
        let (cached, analytics) = self.local_analytics.as_ref()?;
        if cached == scope {
            return Some(analytics);
        }
        self.scope_is_live_swr(cached, scope, self.analytics_cached_full_end)
            .then_some(analytics)
    }

    pub fn local_paged_reader_spec(&self, scope: &Scope) -> Result<LocalPagedReaderSpec, String> {
        self.check_scope(scope)?;
        if let Some(index) = &self.worker.index {
            return Ok(LocalPagedReaderSpec::Remote(index.clone(), scope.clone()));
        }
        if let Some(window) = &self.active_window {
            let recording = self
                .worker
                .local_active_recording()
                .ok_or("本机原始录制已关闭")?;
            return Ok(LocalPagedReaderSpec::Active {
                prefix: window.prefix.clone(),
                sections: window.sections.clone(),
                scope: scope.clone(),
                _recording: Some(recording),
            });
        }
        Ok(LocalPagedReaderSpec::Sealed {
            directory: self
                .local_store_dir()
                .ok_or("本机原始录制已关闭")?
                .to_path_buf(),
            sections: self.local_sections.clone(),
            frames: self.through_id,
            scope: scope.clone(),
            _owner: self.worker.local_frozen_owner(),
        })
    }

    /// Pin the requested prefix before handing the report off to a background thread.
    pub fn local_paged_report_handle(
        &self,
        scope: &Scope,
    ) -> Result<LocalPagedReportHandle, String> {
        self.check_scope(scope)?;
        if let Some(index)=&self.worker.index{
            return Ok(LocalPagedReportHandle::Remote(index.clone(),scope.clone()))
        }
        self.prepare_local_selection_export(scope.clone())
            .map(LocalPagedReportHandle::File)
    }

    pub fn request_local_flow(&mut self, packet_id: u64) {
        if !self.local || self.error.is_some() || packet_id == 0 || packet_id > self.through_id {
            return;
        }
        let key = (self.through_id, packet_id);
        self.flow_target = Some(key);
        if self
            .local_flow
            .as_ref()
            .is_some_and(|(snapshot, id, _)| (*snapshot, *id) == key)
        {
            return;
        }
        let wanted = |task: &Task| matches!(task, Task::LocalFlow(s, id) if (*s, *id) == key);
        if self.has_inflight(wanted)
            || self.queue.iter().any(wanted)
        {
            return;
        }
        self.queue
            .retain(|task| !matches!(task, Task::LocalFlow(..)));
        self.queue
            .push_back(Task::LocalFlow(self.through_id, packet_id));
    }

    // Flow evidence is anchored to a frame within one immutable prefix.
    // Appends may add later observations; never replace the visible rows
    // with a spinner while the user follows a link or reads the payload.
    pub fn local_flow_snapshot(&self, packet_id: u64) -> (Option<&[Row]>, bool) {
        let key = (self.through_id, packet_id);
        let pending = self.has_inflight(|task| matches!(task, Task::LocalFlow(s, id) if (*s, *id) == key),
        ) || self.queue.iter().any(|task| matches!(task, Task::LocalFlow(s, id) if (*s, *id) == key));
        if let Some((snapshot, id, rows)) = &self.local_flow {
            if *snapshot <= self.through_id && *id == packet_id {
                let n = rows.partition_point(|row| includes_frame(self.replay_limit, i128::from(row.time_ns), row.packet_id));
                return (Some(&rows[..n]), pending);
            }
        }
        (None, pending)
    }

    pub fn flow_can_refresh(&self, packet_id: u64) -> bool {
        self.replay_limit.is_none() && self.local_flow.as_ref().is_some_and(|(head, id, _)| *id == packet_id && *head < self.through_id)
    }

    pub fn supports_selection_export(&self)->bool {
        self.local && self.worker.index.as_ref().is_none_or(|i|i.supports_export)
    }
    pub fn confirmed_count(&self,scope:&Scope)->Option<u64> {
        (self.count_scope.as_ref()==Some(scope)).then(||self.exact_local_packet_count()).flatten()
    }

    pub fn selection_scope(
        &self,
        range: (f64, f64),
        filter: Filter,
        replay_end_ns: Option<i128>,
    ) -> Result<Scope, String> {
        let raw_duration = self.bounds.duration_seconds();
        let start = range.0.min(range.1).clamp(0.0, raw_duration);
        let end = range
            .0
            .max(range.1)
            .clamp(0.0, raw_duration + 0.000_000_001);
        let mut scope = self.bounds.scope(
            self.through_id,
            start,
            end.max(start + 0.000_000_001),
            filter,
        )?;
        scope.local_section = self.local_section;
        if let Some(playhead_ns) = replay_end_ns {
            scope.end_ns = scope.end_ns.min(playhead_ns.saturating_add(1));
        }
        self.check_scope(&scope)?;
        Ok(clip_replay(scope, self.replay_limit))
    }

    pub fn prepare_local_selection_export(
        &self,
        scope: Scope,
    ) -> Result<crate::local_viewport::LocalSelectionExportJob, String> {
        if !self.local {
            return Err("仅本机分页视图支持本机选区导出".into());
        }
        self.check_scope(&scope)?;
        self.worker
            .prepare_local_selection_export(scope, self.active_window.as_ref())
    }

    #[allow(dead_code)]
    pub fn export_local_selection(
        &self,
        scope: Scope,
        destination: &std::path::Path,
    ) -> Result<u64, String> {
        self.prepare_local_selection_export(scope)?
            .write_new(destination)
    }

    pub fn rows_pending(&self) -> bool {
        self.has_inflight(row_task) || self.queue.iter().any(row_task)
    }

    pub fn join_local_worker(&mut self) {
        self.pending_active = None;
        self.shutdown_catalog();
        self.worker.join_local_worker();
    }

    pub fn local_save_name(&self) -> Option<&'static str> {
        self.worker.local_save_name()
    }

    /// Pin the whole current local recording independently of section or filter.
    pub fn prepare_local_background_save(&self) -> Result<PagedSaveJob, String> {
        if !self.local {
            return Err("仅本机分页视图支持本机录制保存".into());
        }
        match self.active_window.as_ref() {
            Some(window) => Ok(PagedSaveJob::active(&window.prefix)),
            None => PagedSaveJob::sealed(&self.local_sections),
        }
    }

    #[cfg(test)]
    pub fn save_local_original(&self, destination: &std::path::Path) -> Result<(), String> {
        self.worker
            .save_local_original(destination, self.active_window.as_ref())
    }

    /// The facet base omits the selected protocol, so it must not evict the
    /// packet filter or invalidate any visible queries when it changes.
    pub fn local_facet_filter(
        &mut self,
        set: Result<PacketFilterSet, String>,
    ) -> Result<Filter, String> {
        if let Some((previous, compiled)) = &self.local_facet_filter {
            if previous == &set {
                return compiled.clone();
            }
        }
        let compiled = set
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|filters| crate::local_viewport::filter(filters, self.local_section));
        self.local_facet_filter = Some((set, compiled.clone()));
        compiled
    }

    pub fn local_filter(
        &mut self,
        filters: Result<PacketFilterSet, String>,
    ) -> Result<Filter, String> {
        if let Some((previous, compiled)) = &self.local_filter {
            if previous == &filters {
                return compiled.clone();
            }
        }
        // Before a protocol is selected both filters usually coincide. Share
        // the compiled expression without evicting a different facet base.
        let compiled = if self.local_facet_filter.as_ref().is_none_or(|(base, _)| base == &filters) {
            self.local_facet_filter(filters.clone())
        } else {
            filters.as_ref().map_err(Clone::clone)
                .and_then(|filters| crate::local_viewport::filter(filters, self.local_section))
        };
        self.invalidate_local_queries_keep_visible(true);
        self.filter_error = compiled.as_ref().err().cloned();
        self.local_filter = Some((filters, compiled.clone()));
        compiled
    }

    fn has_inflight(&self, mut predicate: impl FnMut(&Task) -> bool) -> bool {
        self.inflight
            .as_ref()
            .is_some_and(|flight| flight.items.iter().any(|(_, task)| predicate(task)))
    }

    fn histogram_pending(&self, chart: Chart) -> bool {
        self.has_inflight(|task| matches!(task, Task::Histogram(c, ..) if *c == chart))
            || self
                .queue
                .iter()
                .any(|task| matches!(task, Task::Histogram(c, ..) if *c == chart))
    }

    fn invalidate_local_queries_keep_visible(&mut self, keep_current_detail: bool) {
        // A click is bound to the prefix the user saw. Keep its lookup through
        // live appends; section and filter changes still invalidate the request.
        let keep_nearest = !keep_current_detail;
        let nearest_inflight =
            keep_nearest && self.has_inflight(|task| matches!(task, Task::Nearest(..)));
        if !nearest_inflight {
            self.worker.cancel();
        }
        let current_through = self.through_id;
        if keep_current_detail {
            let mut kept_detail = false;
            self.queue.retain(|task| {
                if matches!(task, Task::Detail(_, _, snapshot) if *snapshot == current_through)
                    && !kept_detail
                {
                    kept_detail = true;
                    true
                } else {
                    false
                }
            });
            if let Some(flight) = self.inflight.take() {
                for (_, task) in flight.items {
                    if !kept_detail
                        && matches!(task, Task::Detail(_, _, id) if id == current_through)
                    {
                        self.queue.push_front(task);
                        break;
                    }
                }
            }
        } else {
            self.queue.retain(|task| matches!(task, Task::Nearest(..)));
            if !nearest_inflight {
                self.inflight = None;
            }
        }
        self.next_before = None;
        self.overview_scope = None;
        self.viewport_scope = None;
        self.lanes.base = None;
        self.lanes.window = None;
        self.rows_scope = None;
        self.visible_page_scope = None;
        self.scroll.has_newer = false;
        self.count_scope = None;
        self.facets_scope = None;
        self.analytics_scope = None;
        self.cancel_step_request();
        if !keep_nearest {
            self.nearest_reply = None;
            self.local_reveal = None;
        }
    }

    fn reset_local_queries(&mut self) {
        // A picked frame is bound to the recording, independent of the filter.
        // Preserve that detail while invalidating results tied to the old plan.
        self.pending_active = None;
        self.invalidate_local_queries_keep_visible(true);
        self.detached_browsing = false;
        self.rows.clear();
        self.overview = None;
        self.overview_ready_scope = None;
        self.viewport = None;
        self.viewport_ready_scope = None;
        self.viewport_through_id = 0;
        self.frame.overview = None;
        self.frame.detail = None;
    }

    // Cancellation applies to the entire generation. Requeue unaffected
    // siblings unless a newer task already owns their slot.
    fn interrupt(&mut self, discard: impl Fn(&Task) -> bool) {
        let Some(flight) = self.inflight.take() else {
            return;
        };
        self.worker.cancel();
        for (_, task) in flight.items {
            if discard(&task) {
                continue;
            }
            let keep = match &task {
                Task::Histogram(chart, ..) => !self
                    .queue
                    .iter()
                    .any(|t| matches!(t, Task::Histogram(other, ..) if other == chart)),
                Task::Count(scope, through) => {
                    self.count_scope.as_ref() == Some(scope)
                        && *through == self.replay_through
                        && !self.queue.iter().any(|t| matches!(t, Task::Count(..)))
                }
                Task::ProtocolFacets(scope) => {
                    self.facets_scope.as_ref() == Some(scope)
                        && !self
                            .queue
                            .iter()
                            .any(|t| matches!(t, Task::ProtocolFacets(..)))
                }
                Task::LocalAnalytics(scope) => {
                    self.analytics_scope.as_ref() == Some(scope)
                        && !self
                            .queue
                            .iter()
                            .any(|t| matches!(t, Task::LocalAnalytics(..)))
                }
                Task::LocalFlow(snapshot, id) => {
                    self.flow_target == Some((*snapshot, *id))
                        && !self.queue.iter().any(|t| matches!(t, Task::LocalFlow(..)))
                }
                _ => row_task(&task) && !self.queue.iter().any(row_task),
            };
            if keep {
                self.queue.push_back(task);
            }
        }
    }

    fn yield_local_query(&mut self, viewport: bool, rows: bool) {
        let replaced = |task: &Task| {
            (viewport && matches!(task, Task::Histogram(Chart::Viewport, ..)))
                || (rows && row_task(task))
        };
        if self.local
            && self.has_inflight(|task| {
                replaced(task)
                    || matches!(task, Task::Histogram(Chart::Overview, ..))
                    || matches!(task, Task::ProtocolFacets(..)) && self.is_remote_indexed()
            })
        {
            self.interrupt(replaced);
        }
    }

    pub fn set_overview_span(&mut self, range: (f64, f64)) {
        self.overview_visible_ns = visible_ns(range);
    }

    fn compute_aligned_viewport_scope(
        &self,
        view: (f64, f64),
        filter: Filter,
        snap_live_stride: bool,
    ) -> Result<(Scope, Scope, i128), String> {
        let (start_ns, end_ns) = self.bounds.absolute();
        let raw_duration = self.bounds.duration_seconds();
        let duration = raw_duration.max(0.000_000_001);
        let raw_viewport = if self.local && view.0 <= 0.0 && view.1 >= duration {
            Scope {
                local_section: self.local_section,
                through_id: self.through_id,
                start_ns,
                end_ns,
                filter,
            }
        } else {
            let start = view.0.clamp(0.0, raw_duration);
            let end = view.1.clamp(0.0, raw_duration + 0.000_000_001);
            let mut scope = self.bounds.scope(
                self.through_id,
                start,
                end.max(start + 0.000_000_001),
                filter,
            )?;
            scope.local_section = self.local_section;
            scope
        };
        let (mut aligned, width_ns) = aligned_histogram(&raw_viewport, start_ns, visible_ns(view));
        if snap_live_stride {
            let stride = width_ns.saturating_mul(4);
            if stride > 0 {
                let offset = aligned.start_ns.saturating_sub(start_ns).max(0);
                let snapped_start = (start_ns + (offset / stride) * stride).max(start_ns);
                let span = aligned.end_ns.saturating_sub(snapped_start);
                if span > 0 && (span - 1) / width_ns + 1 <= 256 {
                    aligned.start_ns = snapped_start;
                }
            }
        }
        Ok((raw_viewport, aligned, width_ns))
    }

    pub(super) fn aligned_timeline_grid(
        &self,
        view: (f64, f64),
    ) -> Option<(super::plot_ui::StableGrid, Vec<i128>)> {
        let (_, aligned, viewport_width) = self
            .compute_aligned_viewport_scope(
                view,
                Filter::default(),
                self.is_appending() && self.replay_limit.is_none(),
            )
            .ok()?;
        let viewport = clip_replay(aligned, self.replay_limit);
        if viewport_width <= 0 || viewport.end_ns <= viewport.start_ns {
            return None;
        }
        let max_bins = protocol_analyzer_paged_history::topology::MAX_BINS as i128;
        let bins = (((viewport.end_ns - viewport.start_ns - 1) / viewport_width) + 1)
            .clamp(1, max_bins) as usize;
        let edges_ns: Vec<i128> = (0..=bins)
            .map(|i| viewport.start_ns + (i as i128) * viewport_width)
            .collect();
        let origin_ns = i128::from(self.bounds.first_ns);
        let grid = super::plot_ui::StableGrid {
            start: (viewport.start_ns - origin_ns) as f64 / 1e9,
            step: viewport_width as f64 / 1e9,
            bins,
        };
        Some((grid, edges_ns))
    }

    pub fn sync_scopes(
        &mut self,
        view: (f64, f64),
        selection: Option<(f64, f64)>,
        filter: Filter,
    ) -> Result<(), String> {
        self.sync_scopes_with_replay(view, selection, filter, None, false)
    }

    pub fn sync_scopes_with_replay(
        &mut self,
        view: (f64, f64),
        selection: Option<(f64, f64)>,
        filter: Filter,
        replay_position: Option<(i128, Option<ReplayPoint>)>,
        show_all: bool,
    ) -> Result<(), String> {
        let (start_ns, end_ns) = self.bounds.absolute();
        let unfiltered_overall = Scope {
            local_section: self.local_section,
            through_id: self.through_id,
            start_ns,
            end_ns,
            filter: Filter::default(),
        };
        let overall = Scope {
            local_section: self.local_section,
            through_id: self.through_id,
            start_ns,
            end_ns,
            filter: filter.clone(),
        };
        let raw_duration = self.bounds.duration_seconds();
        let to_scope = |range: (f64, f64), scope_filter: Filter| {
            let start = range.0.clamp(0.0, raw_duration);
            let end = range.1.clamp(0.0, raw_duration + 0.000_000_001);
            self.bounds
                .scope(
                    self.through_id,
                    start,
                    end.max(start + 0.000_000_001),
                    scope_filter,
                )
                .map(|mut scope| {
                    scope.local_section = self.local_section;
                    scope
                })
        };
        let (viewport, aligned_base, viewport_width) = self.compute_aligned_viewport_scope(
            view,
            filter.clone(),
            self.is_appending() && replay_position.is_none(),
        )?;
        let mut filtered_rows = if let Some(range) = selection {
            to_scope(range, filter.clone())?
        } else {
            overall.clone()
        };
        if self
            .step_scope
            .as_ref()
            .is_some_and(|scope| scope != &filtered_rows)
        {
            self.cancel_step_request();
        }
        let limit = replay_position.filter(|_|self.local).map(|(time_ns, point)| {
            point.filter(|p| Some(*p)==self.exact_step && p.time_ns==time_ns)
                .unwrap_or(ReplayPoint{ time_ns, packet_id:self.through_id })
        });
        let replay = limit.is_some();
        let replay_through = limit.filter(|p| p.packet_id < self.through_id && p.time_ns < filtered_rows.end_ns);
        if limit != self.replay_limit {
            if self.local_reveal.is_some_and(|p| !includes_frame(limit,p.time_ns,p.packet_id)) {
                self.local_reveal = None;
            }
            if self.detail.as_ref().is_some_and(|d| !includes_frame(limit,i128::from(d.row.time_ns),d.row.packet_id)) {
                self.detail=None;
                self.selected=None;
            }
            self.replay_limit=limit;
        }
        filtered_rows = clip_replay(filtered_rows, limit);
        let rows = if self.local && show_all {
            clip_replay(unfiltered_overall, limit)
        } else {
            filtered_rows.clone()
        };
        let (overview, overall_width) = aligned_histogram(&overall, start_ns, self.overview_visible_ns);
        self.lanes.window = Some(viewport);
        self.lanes.base = Some(aligned_base.clone());
        let aligned_overall = clip_replay(overview,limit);
        let aligned_viewport = clip_replay(aligned_base.clone(),limit);
        if self.overview_scope.as_ref() != Some(&aligned_overall) || self.overview_width_ns != overall_width {
            self.histogram(Chart::Overview, aligned_overall.clone(), overall_width)?;
            self.overview_scope = Some(aligned_overall);
            self.overview_width_ns = overall_width;
        }
        let mut keep_inflight_viewport = false;
        if self.viewport_scope.as_ref() != Some(&aligned_viewport)
            || self.viewport_width_ns != viewport_width
        {
            keep_inflight_viewport = self.is_appending()
                && self.inflight.as_ref().is_some_and(|flight| {
                    flight.items.iter().any(|(req, task)| {
                        matches!(task, Task::Histogram(Chart::Viewport, _, _, w) if *w == viewport_width)
                            && matches!(
                                req,
                                Request::ProtocolBuckets { scope, .. }
                                    | Request::Buckets { scope, .. }
                                if scope.filter == aligned_viewport.filter
                                    && scope.local_section == aligned_viewport.local_section
                            )
                    })
                });
            if !keep_inflight_viewport {
                self.yield_local_query(true, false);
            }
            self.histogram(Chart::Viewport, aligned_viewport.clone(), viewport_width)?;
            self.viewport_scope = Some(aligned_viewport.clone());
            self.viewport_width_ns = viewport_width;
        }
        let context = self.local.then(|| {
            let mut scope = aligned_base;
            scope.filter = Filter::default();
            (clip_replay(scope,limit), viewport_width)
        });
        if self.context_scope != context {
            self.queue
                .retain(|task| !matches!(task, Task::Histogram(Chart::ViewportContext, ..)));
            if !keep_inflight_viewport
                && self.has_inflight(|task| {
                    matches!(task, Task::Histogram(Chart::ViewportContext, ..))
                })
            {
                self.interrupt(|task| matches!(task, Task::Histogram(Chart::ViewportContext, ..)));
            }
            self.context_scope = context;
        }
        let show_context = self.local && filter != Filter::default();
        self.frame.context_buckets = if show_context {
            self.context_buckets.clone()
        } else {
            None
        };
        let context_current =
            self.context_buckets.is_some() && self.context_ready_scope == self.context_scope;
        if show_context
            && !context_current
            && !self.histogram_pending(Chart::ViewportContext)
        {
            if let Some((scope, width)) = self.context_scope.clone() {
                self.histogram(Chart::ViewportContext, scope, width)?;
            }
        }
        if self.count_scope.as_ref() != Some(&filtered_rows)
            || self.replay_through != replay_through
        {
            self.queue.retain(|task| !matches!(task, Task::Count(..)));
            self.count_scope = Some(filtered_rows);
        }
        if self.rows_scope.as_ref() != Some(&rows)
            || self.replay_rows != replay
            || self.replay_through != replay_through
        {
            let detached_live_advance = self.detached_browsing
                && !replay
                && !self.replay_rows
                && self.replay_through == replay_through
                && self.local_reveal.is_none()
                && !self.rows.is_empty()
                && self.visible_page_scope.is_some()
                && self.rows_scope.as_ref().is_some_and(|old| {
                    old.local_section == rows.local_section
                        && old.filter == rows.filter
                        && old.start_ns == rows.start_ns
                        && old.through_id <= rows.through_id
                        && old.end_ns <= rows.end_ns
                });
            if detached_live_advance {
                self.queue.retain(|task| !matches!(task, Task::Rows(..)));
                let prev_rows_end = self.rows_scope.as_ref().map(|s| s.end_ns);
                if let Some(vp) = self.visible_page_scope.as_mut() {
                    if prev_rows_end == Some(vp.end_ns) && rows.end_ns > vp.end_ns {
                        vp.end_ns = rows.end_ns;
                    }
                    vp.through_id = rows.through_id;
                }
                if self
                    .rows
                    .first()
                    .is_some_and(|top| rows.through_id > top.packet_id)
                {
                    self.scroll.has_newer = true;
                }
                self.rows_scope = Some(rows);
                return Ok(());
            }
            let extends_replay = replay
                && self.replay_rows
                && self.rows_scope.as_ref().is_some_and(|old| {
                    old.start_ns == rows.start_ns
                        && old.filter == rows.filter
                        && (old.end_ns < rows.end_ns
                            || (old.end_ns == rows.end_ns
                                && replay_includes(self.replay_through, replay_through)))
                });
            let live_extends_rows = (self.is_active_recording()
                || self.is_appending()
                || self.remote_append.is_some())
                && !replay
                && !self.replay_rows
                && (self.rows_scope.is_none()
                    || self.rows_scope.as_ref().is_some_and(|old| {
                        old.local_section == rows.local_section
                            && old.filter == rows.filter
                            && old.start_ns == rows.start_ns
                            && old.through_id <= rows.through_id
                            && old.end_ns <= rows.end_ns
                    }));
            let keep_stale_rows = extends_replay || live_extends_rows;
            let stale_edge = self.has_inflight(|task| matches!(task, Task::PageEdge(..) | Task::Reveal(..)));
            self.yield_local_query(false, !keep_stale_rows || stale_edge);
            if !keep_stale_rows {
                self.rows.clear();
                self.scroll = LocalScroll {
                    reset: true,
                    ..Default::default()
                };
            }
            self.next_before = None;
            self.visible_page_scope = None;
            self.scroll.has_newer = false;
            self.replay_rows = replay;
            self.replay_through = replay_through;
            self.rows_scope = Some(rows.clone());
            if let Some(point) = self.local_reveal {
                self.queue_local_reveal(point)?;
            } else if replay {
                self.queue.retain(|task| !row_task(task));
                if rows.end_ns > rows.start_ns {
                    self.queue.push_back(Task::ReplayRows(rows, replay_through));
                }
            } else {
                // Fill the empty first screen while the canonical page is in
                // flight. Its scroll cursor is installed only by install_rows.
                if self.rows.is_empty() && self.is_active_recording() && selection.is_none() {
                    if let Some(section) = rows.local_section {
                        if let Some(preview) = self.live_tail_newest_rows_for_active_filter(section, 64) {
                            self.rows = preview;
                        }
                    }
                }
                self.page(rows, None)?;
            }
        }
        Ok(())
    }

    pub fn histogram(&mut self, chart: Chart, scope: Scope, width_ns: i128) -> Result<(), String> {
        self.check_scope(&scope)?;
        let start = scope.start_ns;
        let bins = ProtocolBuckets::new(scope, width_ns, self.worker.supports_protocol_buckets())?;
        self.queue
            .retain(|task| !matches!(task, Task::Histogram(c, ..) if *c == chart));
        self.queue
            .push_back(Task::Histogram(chart, bins, start, width_ns));
        Ok(())
    }

    pub fn local_scroll_position(&mut self, pitch: f32) -> (f32, bool) {
        let shift = std::mem::take(&mut self.scroll.shift_rows);
        let reset = std::mem::take(&mut self.scroll.reset);
        let offset = if reset {
            0.0
        } else {
            (self.scroll.offset + shift as f32 * pitch).max(0.0)
        };
        (offset, reset || shift != 0)
    }

    pub fn update_local_scroll(
        &mut self,
        offset: f32,
        baseline: f32,
        visible: std::ops::Range<usize>,
        wheel: f32,
    ) -> Result<(), String> {
        self.update_local_scroll_bounded(offset, baseline, visible, wheel, true)
    }

    pub fn update_local_scroll_bounded(
        &mut self,
        offset: f32,
        baseline: f32,
        visible: std::ops::Range<usize>,
        wheel: f32,
        allow_newer: bool,
    ) -> Result<(), String> {
        if !self.local || self.visible_page_scope.is_none() {
            return Ok(());
        }
        self.scroll.offset = offset;
        if self.rows.is_empty()
            || self.has_inflight(row_task)
            || self.queue.iter().any(row_task)
        {
            return Ok(());
        }
        let movement = offset - baseline;
        // egui can apply a wheel delta after the visible-row callback. Carry
        // the user's direction into that next frame until a page is requested.
        if wheel.abs() > 0.5 {
            self.scroll.intent = if wheel < 0.0 { 1 } else { -1 };
        } else if movement.abs() > 0.5 {
            self.scroll.intent = if movement > 0.0 { 1 } else { -1 };
        }
        let edge = if self.scroll.intent > 0
            && visible.end >= self.rows.len().saturating_sub(LOCAL_SCROLL_PREFETCH_ROWS)
        {
            self.next_before.map(PacketEdge::Older)
        } else if allow_newer
            && self.scroll.intent < 0
            && visible.start <= LOCAL_SCROLL_PREFETCH_ROWS
            && self.scroll.has_newer
        {
            if self.detached_browsing && self.splice_newer_from_live_tail(64) > 0 {
                self.scroll.intent = 0;
                return Ok(());
            }
            if !self.scroll.has_newer {
                self.scroll.intent = 0;
                return Ok(());
            }
            self.rows
                .first()
                .map(|row| PacketEdge::Newer(row.packet_id))
        } else {
            None
        };
        if let (Some(scope), Some(edge)) = (self.visible_page_scope.clone(), edge) {
            self.scroll.intent = 0;
            self.yield_local_query(false, false);
            self.queue.push_back(Task::PageEdge(scope, edge));
        }
        Ok(())
    }

    pub fn exact_step(&self) -> Option<ReplayPoint> {
        self.exact_step
    }

    pub(super) fn restore_step(&mut self, point: Option<ReplayPoint>){
        self.clear_step();
        let (lo, hi) = self.bounds.absolute();
        self.exact_step = point.filter(|p|p.time_ns>=lo && p.time_ns<hi && p.packet_id>0 && p.packet_id<=self.through_id);
    }
    pub fn take_step(&mut self) -> Option<ReplayPoint> {
        self.step_reply.take()
    }

    pub fn step_pending(&self) -> bool {
        self.has_inflight(|task| matches!(task, Task::Step(..)))
            || self.queue.iter().any(|task| matches!(task, Task::Step(..)))
    }

    pub fn clear_step(&mut self) {
        self.exact_step = None;
        self.cancel_step_request();
    }

    // A scope change cancels a pending seek, not the committed playhead.
    // Losing the ID here would include later frames at the same timestamp.
    fn cancel_step_request(&mut self) {
        self.queue.retain(|task| !matches!(task, Task::Step(..)));
        if self.has_inflight(|task| matches!(task, Task::Step(..))) {
            self.worker.cancel();
            self.inflight = None;
        }
        self.step_reply = None;
        self.step_scope = None;
    }

    pub fn step(
        &mut self,
        range: Option<(f64, f64)>,
        filter: Filter,
        playhead_ns: i128,
        forward: bool,
    ) -> Result<(), String> {
        if !self.local || self.step_pending() {
            return Ok(());
        }
        let scope = if let Some((from, to)) = range {
            let mut scope = self.bounds.scope(self.through_id, from, to, filter)?;
            scope.local_section = self.local_section;
            scope
        } else {
            let (start_ns, end_ns) = self.bounds.absolute();
            Scope {
                local_section: self.local_section,
                through_id: self.through_id,
                start_ns,
                end_ns,
                filter,
            }
        };
        self.yield_local_query(false, false);
        self.step_scope = Some(scope.clone());
        self.queue
            .push_front(Task::Step(scope, playhead_ns, self.exact_step, forward));
        Ok(())
    }

    /// Queue a nearest-frame lookup using the same filter as the local detail histogram.
    pub fn request_local_nearest(
        &mut self,
        click: LocalNearest,
        filter: Filter,
    ) -> Result<(), String> {
        if !self.local {
            return Err("仅本机分页支持定位最近报文".into());
        }
        self.nearest_reply = None;
        if self.local_reveal.take().is_some() && self.visible_page_scope.is_none() {
            self.rows_scope = None;
        }
        self.queue
            .retain(|task| !matches!(task, Task::Nearest(..) | Task::Reveal(..)));
        if self.has_inflight(|task| matches!(task, Task::Nearest(..) | Task::Reveal(..)))
        {
            self.worker.cancel();
            self.inflight = None;
        }
        let (first, end) = self.bounds.absolute();
        let scope = Scope {
            local_section: self.local_section,
            through_id: self.through_id,
            start_ns: click.min_ns.max(first),
            end_ns: click.max_ns.saturating_add(1).min(end),
            filter,
        };
        if scope.start_ns >= scope.end_ns {
            self.nearest_reply = Some(None);
            return Ok(());
        }
        let scope=clip_replay(scope,self.replay_limit);
        self.check_scope(&scope)?;
        if self.has_inflight(|task| matches!(task, Task::Histogram(..))) {
            self.interrupt(|_| false);
        }
        self.queue.push_front(Task::Nearest(
            scope,
            NearestStep::Successor(click.target_ns),
            self.active_window.clone(),
        ));
        Ok(())
    }

    /// Outer None means no completed lookup. Inner None means the window had no match.
    pub fn take_local_nearest_result(&mut self) -> Option<Option<ReplayPoint>> {
        self.nearest_reply.take()
    }

    pub fn reveal_selected_on_ready(&mut self, packet_id: u64) {
        if self.local && self.is_packet_selected(packet_id)
            && !self.local_reveal.is_some_and(|p|p.packet_id==packet_id) {
            self.reveal_after_lookup=Some(packet_id);
        }
    }

    pub fn resolve_selected_jump(&mut self) -> Result<(),String> {
        let Some(id)=self.reveal_after_lookup else {return Ok(())};
        if self.selected!=Some((self.through_id,id)) || self.error.is_some()
            || self.filter_error.is_some() {
            self.reveal_after_lookup=None;
            return Ok(());
        }
        let Some(d)=self.detail.as_ref().filter(|d|d.row.packet_id==id) else {return Ok(())};
        let Some(scope)=self.rows_scope.as_ref() else{return Ok(())};
        self.reveal_after_lookup=None;
        // Never widen an investigation to fetch evidence from outside its range.
        if Self::row_in_scope(&d.row,scope) && !self.revealing_local_frame(id) {
            return self.reveal_local_frame(ReplayPoint{packet_id:id,time_ns:i128::from(d.row.time_ns)});
        }
        Ok(())
    }

    pub fn revealing_local_frame(&self, packet_id: u64) -> bool {
        self.error.is_none() && (self.reveal_after_lookup==Some(packet_id)
            || self.local_reveal.is_some_and(|point|point.packet_id==packet_id))
    }

    pub fn reveal_local_frame(&mut self, point: ReplayPoint) -> Result<(), String> {
        if self.rows.iter().any(|row| row.packet_id == point.packet_id) {
            if self.local_reveal.take().is_some() {
                self.yield_local_query(false, true);
                self.queue.retain(|task| !row_task(task));
            }
            return Ok(());
        }
        self.queue_local_reveal(point)
    }

    fn queue_local_reveal(&mut self, point: ReplayPoint) -> Result<(), String> {
        let before = point.packet_id.checked_add(1).ok_or("报文帧号无效")?;
        if !includes_frame(self.replay_limit, point.time_ns, point.packet_id) {
            return Err("该报文还未回放到".into());
        }
        let mut scope = match self.rows_scope.clone() {
            Some(scope) => scope,
            None => {
                let (start_ns, end_ns) = self.bounds.absolute();
                let filter = self
                    .viewport_scope
                    .as_ref()
                    .map(|s| s.filter.clone())
                    .or_else(|| {
                        self.local_filter
                            .as_ref()
                            .and_then(|(_, compiled)| compiled.as_ref().ok().cloned())
                    })
                    .unwrap_or_default();
                clip_replay(
                    Scope {
                        local_section: self.local_section,
                        through_id: self.through_id,
                        start_ns,
                        end_ns,
                        filter,
                    },
                    self.replay_limit,
                )
            }
        };
        // An explicit timeline hit can be outside the list selection,
        // but it must never advance the replay.
        if point.time_ns < scope.start_ns || point.time_ns >= scope.end_ns {
            (scope.start_ns, scope.end_ns) = self.bounds.absolute();
            if let Some(viewport) = &self.viewport_scope {
                scope.filter = viewport.filter.clone();
            }
            scope = clip_replay(scope, self.replay_limit);
        }
        self.check_scope(&scope)?;
        self.yield_local_query(false, true);
        self.queue.retain(|task| !row_task(task));
        self.queue.push_back(Task::Reveal(scope, point, before));
        self.local_reveal = Some(point);
        Ok(())
    }

    pub fn page(&mut self, scope: Scope, before: Option<u64>) -> Result<(), String> {
        self.check_scope(&scope)?;
        self.queue.retain(|task| !row_task(task));
        self.queue.push_back(Task::Rows(scope, before));
        Ok(())
    }

    pub fn is_packet_selected(&self, packet_id: u64) -> bool {
        self.selected == Some((self.through_id, packet_id))
    }

    pub fn select(&mut self, row: &Row) -> Result<(), String> {
        if row.packet_id > self.through_id {
            return Err("所选帧不在当前快照中".into());
        }
        if !self.rows.iter().any(|candidate| candidate == row) {
            // The visible IPC preview can precede the SQLite page. Verify its
            // identity against the current section before requesting raw bytes.
            if self.live_tail_row(row.packet_id).is_some_and(|tail| Row::from(tail) == *row) {
                return self.select_local_packet_id(row.packet_id);
            }
            return Err("所选帧不在当前快照中".into());
        }
        let local_file = self.local && !self.is_remote_indexed();
        self.yield_local_query(false, false);
        self.selected = Some((self.through_id, row.packet_id));
        self.detail = None;
        self.queue.retain(|task| !matches!(task, Task::Detail(..)));
        self.queue.push_front(Task::Detail(
            (!local_file).then(|| row.clone()),
            row.packet_id,
            self.through_id,
        ));
        Ok(())
    }

    /// Test a fresh detail request against the final prefix after reconnect.
    #[cfg(feature="qa-resident")]
    pub fn recheck_indexed_remote_detail(&mut self, packet_id:u64) {
        assert!(self.is_remote_indexed() && self.idle() && (1..=self.through_id).contains(&packet_id));
        self.selected=Some((self.through_id,packet_id));
        self.detail=None;
        self.queue.push_front(Task::Detail(None,packet_id,self.through_id));
    }

    pub fn select_local_packet_id(&mut self, packet_id: u64) -> Result<(), String> {
        if !self.local || packet_id == 0 || packet_id > self.through_id {
            return Err("所选帧不在当前快照中".into());
        }
        if self.selected == Some((self.through_id, packet_id))
            && self
                .detail
                .as_ref()
                .is_some_and(|detail| detail.row.packet_id == packet_id)
        {
            return Ok(());
        }
        let local_file = self.local && !self.is_remote_indexed();
        let expected = if local_file {
            None
        } else {
            self.rows
                .iter()
                .find(|candidate| candidate.packet_id == packet_id)
                .cloned()
        };
        self.yield_local_query(false, false);
        self.selected = Some((self.through_id, packet_id));
        self.detail = None;
        self.queue.retain(|task| !matches!(task, Task::Detail(..)));
        self.queue
            .push_front(Task::Detail(expected, packet_id, self.through_id));
        Ok(())
    }

    fn check_scope(&self, scope: &Scope) -> Result<(), String> {
        let (start, end) = self.bounds.absolute();
        if scope.local_section != self.local_section
            || scope.through_id != self.through_id
            || scope.start_ns < start
            || scope.end_ns > end
            || scope.start_ns >= scope.end_ns
        {
            return Err("远端查询不属于当前来源快照".into());
        }
        Ok(())
    }

    fn clear_cancelled_task_scope(&mut self, task: &Task) {
        match task {
            Task::Histogram(Chart::Overview, _, _, width) => {
                if self.overview_ready_scope != self.overview_scope
                    || self.overview.as_ref().map(|b| b.width_ns) != Some(*width)
                {
                    self.overview_scope = None;
                    self.overview_width_ns = 0;
                }
            }
            Task::Histogram(Chart::Viewport, _, _, width) => {
                if self.viewport_ready_scope != self.viewport_scope
                    || self.viewport.as_ref().map(|b| b.width_ns) != Some(*width)
                {
                    self.viewport_scope = None;
                    self.viewport_width_ns = 0;
                }
            }
            Task::Histogram(Chart::ViewportContext, ..) => {
                if self.context_ready_scope != self.context_scope {
                    self.context_scope = None;
                }
            }
            Task::Rows(scope, _) | Task::ReplayRows(scope, _) => {
                if self.rows_scope.as_ref() == Some(scope)
                    && self.visible_page_scope.as_ref() != Some(scope)
                {
                    self.rows_scope = None;
                }
            }
            Task::Reveal(scope, point, _) => {
                if self.local_reveal == Some(*point) {
                    self.local_reveal = None;
                }
                if self.rows_scope.as_ref() == Some(scope)
                    && self.visible_page_scope.as_ref() != Some(scope)
                {
                    self.rows_scope = None;
                }
            }
            Task::Detail(expected, packet_id, snapshot) => {
                if self.selected == Some((*snapshot, *packet_id)) && self.detail.is_none() {
                    if *snapshot == self.through_id {
                        if !self.queue.iter().any(|t| matches!(t, Task::Detail(..))) {
                            self.queue.push_front(Task::Detail(
                                expected.clone(),
                                *packet_id,
                                *snapshot,
                            ));
                        }
                    } else {
                        self.selected = None;
                    }
                }
            }
            Task::ProtocolFacets(scope) => {
                if self.facets_scope.as_ref() == Some(scope) {
                    self.facets_scope = None;
                }
            }
            Task::LocalAnalytics(scope) => {
                if self.analytics_scope.as_ref() == Some(scope) {
                    self.analytics_scope = None;
                }
            }
            Task::Step(scope, ..) => {
                if self.step_scope.as_ref() == Some(scope) {
                    self.step_scope = None;
                }
            }
            _ => {}
        }
    }

    pub fn poll(&mut self, ctx: &egui::Context) {
        // egui identifies each row by frame ID. Until mouse-up, keep the
        // actual row that was pressed. Only defer the page swap in this list.
        if self.is_appending()
            && !self.rows.is_empty()
            && self.has_inflight(row_task)
            && self.packet_area.is_some_and(|rect| {
                ctx.input(|i| {
                    (i.pointer.primary_down() || i.pointer.primary_released())
                        && i.pointer
                            .press_origin()
                            .or(i.pointer.interact_pos())
                            .is_some_and(|p| rect.contains(p))
                })
            })
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(32));
            return;
        }
        if let Some(results) = self.worker.take_batch() {
            let Some(flight) = self.inflight.take() else {
                self.pending_active = None;
                self.error = Some("收到未请求的远端结果".into());
                return;
            };
            if results.len() != flight.items.len()
                || results
                    .iter()
                    .zip(&flight.items)
                    .any(|(page, (request, _))| {
                        page.source != self.source
                            || page.generation != flight.generation
                            || page.request != *request
                    })
            {
                self.pending_active = None;
                self.error = Some("远端结果来源或请求代数不匹配".into());
                return;
            }
            let elapsed = flight.started.elapsed();
            let mut transient_failed: Vec<(Option<u64>, Task, String)> = Vec::new();
            let mut any_succeeded = false;
            for (result, (request, task)) in results.into_iter().zip(flight.items) {
                if matches!(&task, Task::Detail(_, _, snapshot) if *snapshot < self.through_id) {
                    continue;
                }
                let result = result.result.map_err(|e| match e {
                    Failure::Unsupported => "远端不支持此查询".to_owned(),
                    Failure::Failed(s) => s,
                });
                let lane = if let Task::Histogram(Chart::Lane(ticket), ..) = &task {
                    Some(*ticket)
                } else {
                    None
                };
                match result {
                    Ok(data) => {
                        if let Err(error) = self.accept(task, &request, data, elapsed) {
                            if is_benign_cancel_error(&error) {
                                ctx.request_repaint();
                                continue;
                            }
                            if let Some(ticket) = lane {
                                self.lanes.accept(ticket, Err(error));
                                ctx.request_repaint();
                                continue;
                            }
                            self.pending_active = None;
                            self.error = Some(error);
                            self.queue.clear();
                            return;
                        }
                        any_succeeded = true;
                    }
                    Err(error) => {
                        if is_benign_cancel_error(&error) {
                            self.clear_cancelled_task_scope(&task);
                            ctx.request_repaint();
                            continue;
                        }
                        if is_transient_busy_error(&error) {
                            transient_failed.push((lane, task, error));
                            continue;
                        }
                        if let Some(ticket) = lane {
                            self.lanes.accept(ticket, Err(error));
                            ctx.request_repaint();
                            continue;
                        }
                        self.pending_active = None;
                        self.error = Some(error);
                        self.queue.clear();
                        return;
                    }
                }
            }
            if !transient_failed.is_empty() {
                if self.transient_retry_count < MAX_TRANSIENT_RETRIES {
                    self.transient_retry_count = self.transient_retry_count.saturating_add(1);
                    for (_, task, _) in transient_failed.into_iter().rev() {
                        self.queue.push_front(task);
                    }
                    let delay = Duration::from_millis(60 * u64::from(self.transient_retry_count));
                    self.transient_retry_after = Some(Instant::now() + delay);
                    ctx.request_repaint_after(delay);
                    return;
                }
                let mut fatal_error: Option<String> = None;
                for (lane, _, error) in transient_failed {
                    if let Some(ticket) = lane {
                        self.lanes.accept(ticket, Err(error));
                        ctx.request_repaint();
                    } else if fatal_error.is_none() {
                        fatal_error = Some(error);
                    }
                }
                if let Some(error) = fatal_error {
                    self.pending_active = None;
                    self.error = Some(error);
                    self.queue.clear();
                    return;
                }
            } else if any_succeeded {
                self.transient_retry_count = 0;
                self.transient_retry_after = None;
            }
        }
        if self.is_appending() && self.error.is_none() {
            let now = Instant::now();
            if self.facets_cooldown_due.is_some_and(|due| due <= now) {
                self.facets_cooldown_due = None;
            }
            if self.analytics_cooldown_due.is_some_and(|due| due <= now) {
                self.analytics_cooldown_due = None;
            }
            let next_due = [self.facets_cooldown_due, self.analytics_cooldown_due]
                .into_iter()
                .flatten()
                .min();
            if let Some(due) = next_due {
                ctx.request_repaint_after(due.saturating_duration_since(now));
            }
        }
        if self.worker.supports_local_batch() && self.inflight.is_some() {
            let priority = self.queue.iter().map(|task| task.priority(false)).min();
            if priority.is_some_and(|p| p <= 3 && !self.has_inflight(|t| t.priority(false) <= p)) {
                self.interrupt(|_| false);
            }
        }
        if self.inflight.is_some() || self.error.is_some() {
            return;
        }
        if let Some(deadline) = self.transient_retry_after {
            let now = Instant::now();
            if now < deadline {
                ctx.request_repaint_after(deadline.saturating_duration_since(now));
                return;
            }
            self.transient_retry_after = None;
        }
        // Drop any obsolete detail tasks targeting an older live prefix before dispatch.
        let current_through = self.through_id;
        self.queue.retain(
            |task| !matches!(task, Task::Detail(_, _, snapshot) if *snapshot < current_through),
        );
        if self.queue.is_empty() {
            if self.nearest_reply.is_some() {
                if self.pending_active.is_some() {
                    ctx.request_repaint();
                }
            } else if let Some(window) = self.pending_active.take() {
                let frames = window.prefix.frames();
                let sections = window.sections.clone();
                if let Err(error) = self.advance_prefix(sections, frames, Some(window), None) {
                    self.error = Some(error);
                    self.queue.clear();
                    return;
                }
                ctx.request_repaint();
            }
        }
        let mut items: Vec<(Request, Task)> = Vec::new();
        let local_batch = self.worker.supports_local_batch();
        let indexed = self.is_remote_indexed();
        while !self.queue.is_empty() && items.len() < LOCAL_BATCH_LIMIT {
            let index = if self.local {
                self.queue
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, task)| task.priority(indexed))
                    .unwrap()
                    .0
            } else {
                0
            };
            if !items.is_empty() && !self.queue[index].batchable() {
                break;
            }
            let task = self.queue.remove(index).unwrap();
            let request = match &task {
                Task::Histogram(_, bins, ..) => match bins.next_request() {
                    Some(r) => r,
                    None => continue,
                },
                Task::Rows(scope, before_id) => Request::Rows {
                    scope: scope.clone(),
                    before_id: *before_id,
                    limit: 128,
                },
                Task::Reveal(scope, _, before) => Request::Rows {
                    scope: scope.clone(),
                    before_id: Some(*before),
                    limit: 128,
                },
                Task::PageEdge(scope, edge) => Request::LocalAdjacent {
                    scope: scope.clone(),
                    edge: *edge,
                },
                Task::ReplayRows(scope, through) => Request::ReplayRows {
                    scope: scope.clone(),
                    through: *through,
                },
                Task::Count(scope, through) => Request::LocalCount {
                    scope: scope.clone(),
                    through: *through,
                },
                Task::ProtocolFacets(scope) => Request::LocalProtocolFacets {
                    scope: scope.clone(),
                },
                Task::LocalAnalytics(scope) => Request::LocalAnalytics {
                    scope: scope.clone(),
                },
                Task::LocalFlow(through_id, packet_id) => Request::LocalFlow {
                    through_id: *through_id,
                    packet_id: *packet_id,
                },
                Task::Step(scope, playhead_ns, cursor, forward) => Request::LocalStep {
                    scope: scope.clone(),
                    playhead_ns: *playhead_ns,
                    cursor: *cursor,
                    forward: *forward,
                },
                Task::Nearest(scope, step, _) => step.request(scope),
                Task::Detail(_, packet_id, through_id) => Request::Detail {
                    through_id: *through_id,
                    packet_id: *packet_id,
                },
            };
            // The viewport completion also installs an identical overview.
            // Leave the queued copy in place until acceptance in case we yield.
            if matches!(task, Task::Histogram(Chart::Overview, ..))
                && self.overview_scope == self.viewport_scope
                && self.overview_width_ns == self.viewport_width_ns
                && items.iter().any(|(r, t)| {
                    *r == request && matches!(t, Task::Histogram(Chart::Viewport, ..))
                })
            {
                self.queue.push_front(task);
                break;
            }
            #[cfg(all(target_os = "macos", feature = "qa-resident"))]
            if std::env::var_os("PROTOCOL_ANALYZER_QA_VIEW").is_some() {
                let kind = match &task {
                    Task::Histogram(Chart::Viewport, ..) => "viewport",
                    Task::Histogram(Chart::ViewportContext, ..) => "context",
                    Task::Histogram(Chart::Overview, ..) => "overview",
                    Task::Histogram(Chart::Lane(_), ..) => "track",
                    Task::LocalFlow(..) => "flow",
                    Task::Detail(..) => "detail",
                    Task::Count(..) => "count",
                    t if row_task(t) => "rows",
                    _ => "other",
                };
                eprintln!("MENU_QUERY kind={kind} through={}", self.through_id);
            }
            let batchable = local_batch && task.batchable();
            items.push((request, task));
            if !batchable {
                break;
            }
        }
        let Some((_, first)) = items.first() else {
            return;
        };
        let window = match first {
            Task::Nearest(_, _, window) => window.clone(),
            _ => self.active_window.clone(),
        };
        let requests = items.iter().map(|(request, _)| request.clone()).collect();
        match self.worker.submit_batch(requests, ctx, window) {
            Ok(generation) => {
                self.inflight = Some(Flight {
                    generation,
                    started: Instant::now(),
                    items,
                })
            }
            Err(error) => {
                self.pending_active = None;
                self.error = Some(error);
            }
        }
    }

    fn accept(
        &mut self,
        task: Task,
        request: &Request,
        data: Data,
        elapsed: Duration,
    ) -> Result<(), String> {
        match (task, data) {
            (Task::Histogram(chart, mut bins, start, width), data) => {
                let has_newer_queued = self
                    .queue
                    .iter()
                    .any(|task| matches!(task, Task::Histogram(next, ..) if *next == chart));
                let allow_live_progress = has_newer_queued
                    && self.is_appending()
                    && chart == Chart::Viewport
                    && matches!(
                        request,
                        Request::ProtocolBuckets { scope, width_ns, .. }
                            | Request::Buckets { scope, width_ns, .. }
                        if *width_ns == self.viewport_width_ns
                            && self.viewport_scope.as_ref().is_some_and(|cur| {
                                cur.filter == scope.filter
                                    && cur.local_section == scope.local_section
                            })
                    );
                // A newer viewport request supersedes an in-flight response;
                // never publish the old geometry while its replacement waits,
                // except monotonic live-follow progress on the same grid & filter.
                if has_newer_queued && !allow_live_progress {
                    return Ok(());
                }
                if chart == Chart::ViewportContext
                    && !matches!(request, Request::ProtocolBuckets { scope, width_ns, .. }
                        if self.context_scope.as_ref().is_some_and(|(expected, expected_width)| scope == expected && width_ns == expected_width))
                {
                    return Ok(());
                }
                bins.accept(request, &data)?;
                if let Some(protocols) = bins.bins()? {
                    let scope = match request {
                        Request::Buckets { scope, .. } | Request::ProtocolBuckets { scope, .. } => scope,
                        _ => return Err("时间轴收到了错误类型的查询结果".into()),
                    };
                    let end_ns = scope.end_ns;
                    let count = protocols.first().map_or_else(
                        || ((end_ns - start - 1) / width + 1) as usize,
                        |(_, counts)| counts.len(),
                    );
                    let result = TimelineProtocolBins {
                        end_ns,
                        origin_ns: i128::from(self.bounds.first_ns),
                        start_ns: start,
                        width_ns: width,
                        bins: count,
                        protocols: Arc::from(protocols),
                        wire_bytes: bins.wire_bins()?.map(Arc::from),
                    };
                    match chart {
                        Chart::Overview => {
                            if self.replay_through.is_none()
                                && self.count_scope.as_ref() == Some(scope)
                            {
                                let total: u64 = result
                                    .protocols
                                    .iter()
                                    .flat_map(|(_, values)| values)
                                    .map(|&n| n as u64)
                                    .sum();
                                self.counted_rows = Some((scope.clone(), None, total));
                            }
                            self.overview_ready_scope = Some(scope.clone());
                            self.overview = Some(result);
                        }
                        Chart::Lane(ticket) => self.lanes.accept(ticket, Ok(result)),
                        Chart::Viewport => {
                            if self.replay_through.is_none()
                                && self.count_scope.as_ref() == Some(scope)
                            {
                                let total: u64 = result
                                    .protocols
                                    .iter()
                                    .flat_map(|(_, values)| values)
                                    .map(|&n| n as u64)
                                    .sum();
                                self.counted_rows = Some((scope.clone(), None, total));
                            }
                            if self.local
                                && self.overview_scope.as_ref() == Some(scope)
                                && self.overview_width_ns == width
                            {
                                self.overview_ready_scope = Some(scope.clone());
                                self.overview = Some(result.clone());
                                self.queue.retain(|task| {
                                    !matches!(task, Task::Histogram(Chart::Overview, ..))
                                });
                            }
                            self.viewport_through_id = scope.through_id;
                            self.viewport_ready_scope = Some(scope.clone());
                            self.viewport = Some(result);
                        }
                        Chart::ViewportContext => {
                            self.context_ready_scope = Some((scope.clone(), width));
                            if self
                                .viewport_scope
                                .as_ref()
                                .is_some_and(|scope| scope.filter != Filter::default())
                            {
                                self.frame.context_buckets = Some(result.clone());
                            }
                            self.context_buckets = Some(result);
                        }
                    }
                } else if !has_newer_queued {
                    self.queue
                        .push_front(Task::Histogram(chart, bins, start, width));
                }
            }
            (Task::Rows(scope, before), Data::Rows(page)) if page.snapshot == scope.through_id => {
                if scope.through_id != self.through_id
                    || (self.local
                        && (self.replay_rows || self.rows_scope.as_ref() != Some(&scope)))
                    || (self.detached_browsing
                        && before.is_none()
                        && self.visible_page_scope.is_some())
                    || self.queue.iter().any(row_task)
                {
                    return Ok(());
                }
                self.install_rows(scope, page, None)?;
            }
            (Task::Reveal(scope, point, _), Data::Rows(page))
                if page.snapshot == scope.through_id =>
            {
                if scope.through_id != self.through_id || self.local_reveal != Some(point) {
                    return Ok(());
                }
                self.install_rows(scope, page, Some(point))?;
                self.local_reveal = None;
            }
            (
                Task::PageEdge(scope, edge),
                Data::LocalAdjacent {
                    rows,
                    more,
                    snapshot,
                },
            ) if snapshot == self.through_id => {
                if self.visible_page_scope.as_ref() != Some(&scope) {
                    return Ok(());
                }
                if rows.iter().any(|row| !Self::row_in_scope(row, &scope)) {
                    return Err("本机报文续页不属于当前查询范围".into());
                }
                self.accept_adjacent(edge, rows, more)?;
            }
            (Task::ReplayRows(scope, through), Data::Rows(page))
                if page.snapshot == self.through_id =>
            {
                if !self.replay_rows
                    || !self.rows_scope.as_ref().is_some_and(|current| {
                        current.local_section == scope.local_section
                            && current.start_ns == scope.start_ns
                            && current.filter == scope.filter
                            && (current.end_ns > scope.end_ns
                                || (current.end_ns == scope.end_ns
                                    && replay_includes(through, self.replay_through)))
                    })
                {
                    return Ok(());
                }
                if page.rows.len() > 64
                    || page
                        .rows
                        .iter()
                        .any(|row| row.local_section != self.local_section)
                    || page.next_before_id.is_some()
                    || page.rows.windows(2).any(|rows| {
                        (rows[0].time_ns, rows[0].packet_id) >= (rows[1].time_ns, rows[1].packet_id)
                    })
                {
                    return Err("回放报文页的时序或范围无效".into());
                }
                self.rows = page.rows;
                self.next_before = None;
                self.visible_page_scope = None;
            }
            (Task::Count(scope, through), Data::LocalCount { count, snapshot })
                if snapshot == self.through_id =>
            {
                if self.count_scope.as_ref() == Some(&scope) && through == self.replay_through {
                    if count > self.local_frame_count() {
                        return Err("本机报文计数超过当前录制段".into());
                    }
                    self.counted_rows = Some((scope, through, count));
                }
            }
            (Task::ProtocolFacets(scope), Data::LocalProtocolFacets { facets, snapshot })
                if snapshot == self.through_id =>
            {
                if self.facets_scope.as_ref() == Some(&scope) {
                    self.facets_cached_full_end = scope.end_ns == self.bounds.absolute().1;
                    self.protocol_facets = Some((scope, facets));
                    self.last_facets_completed = Some(Instant::now());
                    self.last_facets_duration = elapsed;
                    self.facets_cooldown_due = None;
                    self.facets_notice.clear();
                }
            }
            (
                Task::LocalAnalytics(scope),
                Data::LocalAnalytics {
                    analytics,
                    snapshot,
                },
            ) if snapshot == self.through_id => {
                if self.analytics_scope.as_ref() == Some(&scope)
                    && self.count_scope.as_ref() == Some(&scope)
                {
                    self.analytics_cached_full_end = scope.end_ns == self.bounds.absolute().1;
                    self.local_analytics = Some((scope, analytics));
                    self.last_analytics_completed = Some(Instant::now());
                    self.last_analytics_duration = elapsed;
                    self.analytics_cooldown_due = None;
                    self.analytics_notice.clear();
                }
            }
            (
                Task::LocalFlow(expected_snapshot, expected_id),
                Data::LocalFlow {
                    packet_id,
                    rows,
                    snapshot,
                },
            ) if snapshot == self.through_id
                && expected_snapshot == snapshot
                && packet_id == expected_id =>
            {
                if self.flow_target == Some((snapshot, packet_id)) {
                    if rows
                        .iter()
                        .any(|row| row.local_section != self.local_section)
                    {
                        return Err("同流报文不属于当前本机录制段".into());
                    }
                    self.local_flow = Some((snapshot, packet_id, rows));
                }
            }
            (Task::Nearest(scope, step, window), Data::LocalStep { frame, snapshot })
                if snapshot == scope.through_id =>
            {
                let Request::LocalStep {
                    scope: queried,
                    playhead_ns,
                    forward,
                    ..
                } = request
                else {
                    return Err("最近报文查询类型不匹配".into());
                };
                if frame.is_some_and(|point| {
                    point.packet_id == 0
                        || point.packet_id > snapshot
                        || point.time_ns < queried.start_ns
                        || point.time_ns >= queried.end_ns
                        || if *forward {
                            point.time_ns < *playhead_ns
                        } else {
                            point.time_ns > *playhead_ns
                        }
                }) {
                    return Err("最近报文查询返回了范围外的报文".into());
                }
                match step.accept(frame) {
                    std::ops::ControlFlow::Continue(step) => {
                        self.queue.push_front(Task::Nearest(scope, step, window))
                    }
                    std::ops::ControlFlow::Break(frame) => self.nearest_reply = Some(frame),
                }
            }
            (Task::Step(scope, _, cursor, forward), Data::LocalStep { frame, snapshot })
                if snapshot == self.through_id =>
            {
                if let Some(point) = frame {
                    if point.packet_id == 0
                        || point.packet_id > snapshot
                        || point.time_ns < scope.start_ns
                        || point.time_ns >= scope.end_ns
                        || cursor.is_some_and(|cursor| {
                            let current = (point.time_ns, point.packet_id);
                            let prior = (cursor.time_ns, cursor.packet_id);
                            if forward {
                                current <= prior
                            } else {
                                current >= prior
                            }
                        })
                    {
                        return Err("回放步进返回了范围外的报文".into());
                    }
                    self.exact_step = Some(point);
                    self.step_reply = Some(point);
                }
            }
            (Task::Detail(expected, packet_id, snapshot), Data::Detail(detail)) => {
                if self.selected != Some((snapshot, packet_id)) {
                    return Ok(());
                }
                let local_file = self.local && !self.is_remote_indexed();
                let matches_expected = match expected {
                    Some(expected) if !local_file => detail_matches_row(&detail, &expected),
                    Some(expected) => {
                        detail_matches_row(&detail, &expected)
                            || (detail.row.packet_id == expected.packet_id
                                && detail.row.captured_len == expected.captured_len
                                && detail.raw.len() == expected.captured_len as usize)
                    }
                    None => {
                        detail.row.packet_id == packet_id
                            && detail.raw.len() == detail.row.captured_len as usize
                    }
                };
                if snapshot != self.through_id
                    || !matches_expected
                    || (self.local
                        && detail.local_clock.map(|clock| clock.section) != self.local_section)
                {
                    return Err("远端详情与所选行不匹配".into());
                }
                if includes_frame(self.replay_limit,i128::from(detail.row.time_ns),packet_id) {
                    self.detail = Some(detail);
                } else {
                    self.selected=None;
                }
            }
            _ => return Err("远端响应类型或快照不匹配".into()),
        }
        Ok(())
    }

    fn row_in_scope(row: &Row, scope: &Scope) -> bool {
        let time = i128::from(row.time_ns);
        row.local_section == scope.local_section
            && (scope.start_ns..scope.end_ns).contains(&time)
            && (1..=scope.through_id).contains(&row.packet_id)
    }

    fn install_rows(
        &mut self,
        scope: Scope,
        page: crate::remote::range_view::Rows,
        reveal: Option<ReplayPoint>,
    ) -> Result<(), String> {
        if self.local && page.rows.iter().any(|row| !Self::row_in_scope(row, &scope)) {
            return Err("报文页不属于当前本机查询范围".into());
        }
        if let Some(point) = reveal {
            let found = page.rows.iter().any(|row| {
                (row.packet_id, i128::from(row.time_ns)) == (point.packet_id, point.time_ns)
            });
            if !found {
                self.local_reveal = None;
            }
            self.scroll = LocalScroll {
                reset: true,
                has_newer: page
                    .rows
                    .first()
                    .is_some_and(|row| row.packet_id < scope.through_id),
                ..Default::default()
            };
        } else {
            self.scroll.has_newer = false;
        }
        self.rows = page.rows;
        self.next_before = page.next_before_id;
        self.visible_page_scope = self.local.then_some(scope);
        Ok(())
    }

    fn accept_adjacent(
        &mut self,
        edge: PacketEdge,
        mut rows: Vec<Row>,
        more: bool,
    ) -> Result<(), String> {
        if rows.len() > 64
            || rows
                .iter()
                .any(|row| row.local_section != self.local_section)
            || (rows.is_empty() && more)
            || rows
                .windows(2)
                .any(|rows| rows[0].packet_id <= rows[1].packet_id)
        {
            return Err("本机报文的续页大小或顺序不匹配".into());
        }
        match edge {
            PacketEdge::Older(before) => {
                if self.next_before != Some(before)
                    || self.rows.last().map(|row| row.packet_id) != Some(before)
                {
                    return Ok(());
                }
                if rows.first().is_some_and(|row| row.packet_id >= before) {
                    return Err("本机报文续页与当前页尾不匹配".into());
                }
                let evict = (self.rows.len() + rows.len()).saturating_sub(LOCAL_ROW_LIMIT);
                if evict > 0 {
                    self.rows.drain(..evict);
                    self.scroll.shift_rows -= evict as i32;
                    self.scroll.has_newer = true;
                }
                self.rows.extend(rows);
                self.next_before = self.rows.last().filter(|_| more).map(|row| row.packet_id);
            }
            PacketEdge::Newer(after) => {
                if !self.scroll.has_newer
                    || self.rows.first().map(|row| row.packet_id) != Some(after)
                {
                    return Ok(());
                }
                if rows.last().is_some_and(|row| row.packet_id <= after) {
                    return Err("本机报文续页与当前页首不匹配".into());
                }
                let added = rows.len();
                let evict = (self.rows.len() + added).saturating_sub(LOCAL_ROW_LIMIT);
                self.rows.truncate(self.rows.len() - evict);
                rows.append(&mut self.rows);
                self.rows = rows;
                self.scroll.shift_rows += added as i32;
                if evict > 0 {
                    self.next_before = self.rows.last().map(|row| row.packet_id);
                }
                self.scroll.has_newer = more;
            }
        }
        Ok(())
    }

    pub fn idle(&self) -> bool {
        self.inflight.is_none() && self.queue.is_empty()
    }
}

impl Drop for ViewportProvider {
    fn drop(&mut self) {
        self.join_local_worker();
    }
}

#[cfg(test)]
mod aligned_grid_tests {
    use super::*;

    #[test]
    fn local_batch_publishes_four_pages_together_and_interrupt_preserves_siblings() {
        use std::time::Duration;
        let root = crate::source::background_save_tests::TestDirectory::new();
        let path = root.0.join("batch.pcap");
        let fixture = include_bytes!("../../../fixtures/demo_traffic.pcap");
        let mut bytes = fixture[..24].to_vec();
        for second in 1u32..=10 {
            bytes.extend_from_slice(&second.to_le_bytes());
            bytes.extend_from_slice(&fixture[28..82]);
        }
        std::fs::write(&path, bytes).unwrap();
        let recording = crate::local_viewport::Recording::open_cached(&path, None).unwrap();
        let sections = recording.sections.clone();
        let mut p = ViewportProvider::new_local(RangeView::local(recording).unwrap(), sections, 10)
            .unwrap();
        let ctx = egui::Context::default();
        let selection = Some((0., 4.));
        p.sync_scopes((0., 2.), selection, Filter::default())
            .unwrap();
        p.sync_local_facets(None, Filter::default()).unwrap();
        p.request_local_analytics();
        p.request_local_packet_count(false);
        p.poll(&ctx);
        let priorities = |p: &ViewportProvider| {
            p.inflight
                .as_ref()
                .unwrap()
                .items
                .iter()
                .map(|(_, t)| t.priority(false))
                .collect::<Vec<_>>()
        };
        assert_eq!(priorities(&p), [1, 2, 3, 4]);
        assert!(p.rows_pending() && p.histogram_pending(Chart::Viewport));
        assert!(p.histogram_pending(Chart::Overview));
        p.request_local_packet_count(false);
        assert!(!p.queue.iter().any(|t| matches!(t, Task::Count(..))));
        // A new zoom supersedes only the viewport in the first batch.
        p.sync_scopes((0., 3.), selection, Filter::default())
            .unwrap();
        assert!(p.inflight.is_none());
        let ctx = egui::Context::default();
        for _ in 0..3 {
            let _ = ctx.run(Default::default(), |_| {});
        }
        let (wakeup, rx) = std::sync::mpsc::channel();
        ctx.set_request_repaint_callback(move |_| {
            let _ = wakeup.send(());
        });
        p.poll(&ctx);
        assert_eq!(priorities(&p), [1, 2, 3, 4]);
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(rx.try_recv().is_err());
        p.poll(&ctx);
        assert!(p.error.is_none(), "{:?}", p.error);
        assert_eq!(p.rows.len(), 4);
        assert_eq!(p.local_packet_count(), Some(4));
        assert_eq!(p.viewport_through_id, 10);
        assert!(p.viewport.is_some() && p.overview.is_some());
        assert_eq!(priorities(&p), [5]);
        assert!(matches!(p.queue.front(), Some(Task::LocalAnalytics(..))));
        p.join_local_worker();
    }

    #[test]
    fn live_tail_projects_sections_ports_and_only_uncovered_packets_and_wire_bytes() {
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "tail".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected query"))).unwrap();
        let bounds = TimeBounds::new(100, 5000).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 12);
        p.local_section = Some(1);
        let row = |packet_id, time_ns, local_section, protocol: &str| LiveTailRow {
            packet_id,
            time_ns,
            local_section,
            protocol: protocol.into(),
            linktype: 1,
            captured_len: 40,
            original_len: 80,
            summary: "tail".into(),
            source_mac: None,
            destination_mac: None,
            source_ip: Some("::1".into()),
            destination_ip: Some("192.0.2.1".into()),
            source_port: Some(443),
            destination_port: Some(1234),
            l7_badge: Some("TLS".into()),
            smart_tag: None,
            severity: 1,
        };
        p.live_tail.push_batch(&[
            row(1, 100, 1, "TCP"),
            row(2, 104, 1, "UDP"),
            row(5, 120, 1, "TCP"),
            row(6, 110, 1, "UDP"),
            row(7, 99, 1, "ARP"),
            row(8, 200, 2, "UDP"),
            row(10, 100, 1, "TCP"),
            row(10, 100, 1, "TCP"),
        ]);
        assert_eq!(p.live_tail_row(5).unwrap().l7_badge.as_deref(), Some("TLS"));
        assert_eq!(p.live_tail_row(10).unwrap().severity, 1);
        assert!(p.live_tail_row(4).is_none() && p.live_tail_row(8).is_none());
        let newest = p.live_tail_newest_rows(1, 3);
        assert_eq!(
            newest.iter().map(|r| r.packet_id).collect::<Vec<_>>(),
            [10, 7, 6]
        );
        assert_eq!(
            (newest[0].source_port, newest[0].destination_port),
            (Some(443), Some(1234))
        );
        assert_eq!(p.live_tail_newest_rows(2, 8)[0].packet_id, 8);
        assert!(p.live_tail_newest_rows(1, 0).is_empty());
        let bins = TimelineProtocolBins {
            origin_ns: 100,
            start_ns: 100,
            end_ns: 105,
            width_ns: 10,
            bins: 1,
            protocols: Arc::from([("TCP".into(), vec![1]), ("UDP".into(), vec![1])]),
            wire_bytes: Some(Arc::from([
                ("TCP".into(), vec![80]),
                ("UDP".into(), vec![80]),
            ])),
        };
        let result = p.live_tail_histogram_overlay(&bins, 2).unwrap();
        assert_eq!((result.bins, result.end_ns), (3, 121));
        assert_eq!(
            result.protocols.as_ref(),
            &[("TCP".into(), vec![2, 0, 1]), ("UDP".into(), vec![1, 1, 0])]
        );
        assert_eq!(result.wire_bytes.as_ref().unwrap()[0].1, [160, 0, 80]);
        assert_eq!(bins.protocols[0].1, [1]);
        // Once `result` covers [100, 121) through packet 10, no uncovered tail rows remain.
        assert!(p.live_tail_histogram_overlay(&result, 10).is_none());
        p.live_tail.push_batch(&[row(11, 5000, 1, "ICMP")]);
        let rolled = p.live_tail_histogram_overlay(&bins, 10).unwrap();
        assert_eq!(
            (rolled.start_ns, rolled.end_ns, rolled.bins),
            (2450, 5001, 256)
        );
        assert_eq!(
            rolled
                .protocols
                .iter()
                .find(|(name, _)| name == "ICMP")
                .unwrap()
                .1[255],
            1
        );
        p.replay_limit = Some(ReplayPoint {
            time_ns: 150,
            packet_id: 2,
        });
        assert!(p.live_tail_histogram_overlay(&bins, 2).is_none());

        // Horizon padding and filter-aware tail overlay via live_tail_histogram_overlay_until.
        p.replay_limit = None;
        let tcp_filter = {
            use crate::source::packet_filter::{
                FilterCondition, FilterMode, FilterPredicate, FilterRelation,
            };
            PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("TCP".into()),
                }],
            )
            .unwrap()
        };
        let filtered_overlay = p
            .live_tail_histogram_overlay_until(&bins, 2, Some(150), Some(&tcp_filter))
            .unwrap();
        assert_eq!((filtered_overlay.bins, filtered_overlay.end_ns), (5, 150));
        // Only TCP tail rows (id 5 @ 120, id 10 @ 100) added; UDP (id 6 @ 110) excluded;
        // quiet buckets beyond 120 padded with 0 up to horizon 150.
        assert_eq!(
            filtered_overlay
                .protocols
                .iter()
                .find(|(name, _)| name == "TCP")
                .unwrap()
                .1,
            [2, 0, 1, 0, 0]
        );
        assert_eq!(
            filtered_overlay
                .protocols
                .iter()
                .find(|(name, _)| name == "UDP")
                .unwrap()
                .1,
            [1, 0, 0, 0, 0]
        );
        // Quiet horizon extension when no tail packets sit past bins.end_ns or after_packet_id.
        let quiet_bins = TimelineProtocolBins {
            origin_ns: 100,
            start_ns: 5000,
            end_ns: 5005,
            width_ns: 10,
            bins: 1,
            protocols: Arc::from([("ICMP".into(), vec![1])]),
            wire_bytes: None,
        };
        let quiet_extended = p
            .live_tail_histogram_overlay_until(&quiet_bins, 12, Some(5035), None)
            .unwrap();
        assert_eq!((quiet_extended.bins, quiet_extended.end_ns), (4, 5035));
        assert_eq!(quiet_extended.protocols[0].1, [1, 0, 0, 0]);
    }

    #[test]
    fn detached_browsing_preserves_page_and_splices_contiguous_live_tail_rows() {
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "detached".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected query"))).unwrap();
        let bounds = TimeBounds::new(1_000, 10_000).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 100);
        p.local = true;
        p.local_section = Some(0);
        let mk_tail = |id: u64, t: u64, proto: &str| LiveTailRow {
            packet_id: id,
            time_ns: t,
            local_section: 0,
            protocol: proto.into(),
            linktype: 1,
            captured_len: 60,
            original_len: 60,
            summary: format!("pkt {id}"),
            source_mac: None,
            destination_mac: None,
            source_ip: Some("10.0.0.1".into()),
            destination_ip: Some("10.0.0.2".into()),
            source_port: Some(12345),
            destination_port: Some(443),
            l7_badge: None,
            smart_tag: None,
            severity: 0,
        };
        let initial_rows: Vec<Row> = (96..=100)
            .rev()
            .map(|id| Row::from(&mk_tail(id, 1_000 + id * 10, "TCP")))
            .collect();
        let initial_scope = Scope {
            local_section: Some(0),
            through_id: 100,
            start_ns: 1_000,
            end_ns: 10_001,
            filter: Filter::default(),
        };
        p.rows = initial_rows;
        p.rows_scope = Some(initial_scope.clone());
        p.visible_page_scope = Some(initial_scope);
        p.set_detached_browsing(true);

        // Simulate new live frames arriving (101..=105) while user is detached.
        let tail_batch: Vec<LiveTailRow> = (100..=105)
            .map(|id| mk_tail(id, 1_000 + id * 10, "TCP"))
            .collect();
        p.live_tail.push_batch(&tail_batch);
        p.through_id = 105;
        p.bounds = TimeBounds::new(1_000, 11_000).unwrap();
        p.sync_scopes((0.0, 10.0), None, Filter::default()).unwrap();
        // Detached browsing must NOT queue Task::Rows(None) or clobber rows.
        assert!(!p.queue.iter().any(|t| matches!(t, Task::Rows(_, None))));
        assert_eq!(p.rows.first().unwrap().packet_id, 100);
        assert!(p.scroll.has_newer);
        assert_eq!(p.visible_page_scope.as_ref().unwrap().through_id, 105);

        // Splice 3 newer rows first (101, 102, 103 -> descending [103, 102, 101]).
        assert_eq!(p.splice_newer_from_live_tail(3), 3);
        assert_eq!(
            p.rows.iter().take(4).map(|r| r.packet_id).collect::<Vec<_>>(),
            [103, 102, 101, 100]
        );
        assert!(p.scroll.has_newer);
        assert_eq!(p.scroll.shift_rows, 3);

        // Splice remaining newer rows up to through_id 105 -> has_newer becomes false.
        assert_eq!(p.splice_newer_from_live_tail(64), 2);
        assert_eq!(
            p.rows.iter().take(6).map(|r| r.packet_id).collect::<Vec<_>>(),
            [105, 104, 103, 102, 101, 100]
        );
        assert!(!p.scroll.has_newer);
        assert_eq!(LOCAL_ROW_LIMIT, 2048);
    }

    #[test]
    fn scoped_sample_scrolls_to_its_original_page_once_and_preserves_replay() {
        let root = crate::source::background_save_tests::TestDirectory::new();
        let path = root.0.join("paged-jump.pcap");
        let bytes = include_bytes!("../../../fixtures/demo_traffic.pcap");
        let mut capture=bytes[..24].to_vec();
        for second in 1u32..=170 {
            capture.extend_from_slice(&second.to_le_bytes());
            capture.extend_from_slice(&bytes[28..82]);
        }
        std::fs::write(&path,capture).unwrap();
        let recording=crate::local_viewport::Recording::open_cached(&path,None).unwrap();
        let sections=recording.sections.clone();
        let mut p=ViewportProvider::new_local(RangeView::local(recording).unwrap(),sections,170).unwrap();
        let ctx=egui::Context::default();
        let drain=|p:&mut ViewportProvider|{
            let deadline=std::time::Instant::now()+std::time::Duration::from_secs(3);
            loop {
                p.poll(&ctx);
                p.resolve_selected_jump().unwrap();
                assert!(p.error.is_none(),"{:?}",p.error);
                if p.idle() {break}
                assert!(std::time::Instant::now()<deadline);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };
        p.sync_scopes((0.,170.),None,Filter::default()).unwrap();
        drain(&mut p);
        assert!(p.rows.iter().all(|r|r.packet_id>10));
        p.select_local_packet_id(10).unwrap();
        p.reveal_selected_on_ready(10);
        p.sync_scopes((0.,170.),Some((4.,155.)),Filter::default()).unwrap();
        assert!(p.revealing_local_frame(10));
        drain(&mut p);
        assert_eq!(p.rows.first().unwrap().packet_id,10);
        assert!(!p.revealing_local_frame(10));
        assert_eq!(p.detail.as_ref().unwrap().raw,bytes[40..82]);
        p.select_local_packet_id(60).unwrap();
        p.reveal_selected_on_ready(60);
        p.sync_scopes_with_replay((0.,170.),None,Filter::default(),Some((8_000_000_000,None)),false).unwrap();
        drain(&mut p);
        assert!(!p.revealing_local_frame(60));
        assert!(p.rows.iter().all(|r|r.packet_id<=8));
        assert!(p.detail.is_none());
        p.join_local_worker();
    }

    #[test]
    fn sealed_background_save_outlives_paged_provider() {
        let root = crate::source::background_save_tests::TestDirectory::new();
        let input = root.0.join("original.pcap");
        let output = root.0.join("saved.pcap");
        let bytes = include_bytes!("../../../fixtures/demo_traffic.pcap");
        std::fs::write(&input, bytes).unwrap();
        let recording = crate::local_viewport::Recording::open_cached(&input, None).unwrap();
        let sections = Arc::clone(&recording.sections);
        let count = recording.frames;
        let worker = RangeView::local(recording).unwrap();
        let mut provider = ViewportProvider::new_local(worker, sections, count).unwrap();
        let job = provider.prepare_local_background_save().unwrap();
        let collision = provider.prepare_local_background_save().unwrap();

        provider.join_local_worker();
        drop(provider);
        std::fs::remove_file(&input).unwrap();
        std::thread::spawn(move || {
            let receipt = crate::local_viewport::execute_paged_save_job(job, &output).unwrap();
            assert_eq!(std::fs::read(&receipt.path).unwrap(), bytes);
            assert_eq!(receipt.bytes, bytes.len() as u64);
            let error = crate::local_viewport::execute_paged_save_job(collision, &output)
                .err()
                .unwrap();
            assert_eq!(error, "目标文件已存在，未覆盖原文件");
            assert_eq!(std::fs::read(&output).unwrap(), bytes);
        })
        .join()
        .unwrap();
        assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 1);
    }

    #[test]
    fn local_viewport_nearest_and_context_use_the_paged_recording_and_filter() {
        use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("pa-vp-nearest-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("nearest.pcap");
        let original = include_bytes!("../../../fixtures/demo_traffic.pcap");
        let payload = &original[40..82]; // first fixture packet, a 42-byte ARP frame
        let mut capture = original[..24].to_vec();
        for seconds in [10u32, 10, 14, 14] {
            capture.extend_from_slice(&seconds.to_le_bytes());
            capture.extend_from_slice(&[0; 4]);
            capture.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            capture.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            capture.extend_from_slice(payload);
        }
        std::fs::write(&path, capture).unwrap();
        let recording = crate::local_viewport::Recording::open_cached(&path, None).unwrap();
        let sections = recording.sections.clone();
        let through_id = recording.frames;
        let worker = RangeView::local(recording).unwrap();
        let mut provider = ViewportProvider::new_local(worker, sections, through_id).unwrap();
        let ctx = egui::Context::default();
        let drain = |provider: &mut ViewportProvider| {
            let deadline = Instant::now() + Duration::from_secs(3);
            while !provider.idle() && provider.error.is_none() && Instant::now() < deadline {
                provider.poll(&ctx);
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(
                provider.idle() && provider.error.is_none(),
                "{:?}",
                provider.error
            );
        };
        let click = |target_ns, min_ns, max_ns| LocalNearest {
            target_ns,
            min_ns,
            max_ns,
        };
        let arp = Filter {
            protocol: Some("ARP".into()),
            ..Filter::default()
        };
        let tcp = Filter {
            protocol: Some("TCP".into()),
            ..Filter::default()
        };
        let start = 10_000_000_000;
        let end = 14_000_000_000;
        for (window, filter, expected) in [
            (click(start, start, start), arp.clone(), Some((start, 1))), // exact-time duplicate
            (
                click(12_000_000_000, start, end),
                arp.clone(),
                Some((start, 1)),
            ), // equidistant timestamps
            (click(end, end - 100, end), arp.clone(), Some((end, 3))),   // inclusive right edge
            (click(end - 101, end - 201, end - 1), arp.clone(), None),   // one ns outside
            (click(end, start, end), tcp.clone(), None),                 // only ARP on disk
        ] {
            provider.request_local_nearest(window, filter).unwrap();
            drain(&mut provider);
            let result = provider.take_local_nearest_result().unwrap();
            assert_eq!(
                result.map(|point| (point.time_ns, point.packet_id)),
                expected
            );
        }

        let filter = |name| {
            use crate::source::packet_filter::{
                FilterCondition, FilterMode, FilterPredicate, FilterRelation,
            };
            Ok(PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol(name),
                }],
            )
            .unwrap())
        };
        let first = provider.local_facet_filter(filter("TCP".into())).unwrap();
        let second = provider.local_facet_filter(filter("TCP".into())).unwrap();
        assert!(Arc::ptr_eq(first.local_expression.as_ref().unwrap(), second.local_expression.as_ref().unwrap()));
        assert!(provider.local_facet_filter(Err("不可用".into())).is_err());
        assert!(provider.filter_error.is_none());
        let view = (0.0, 4.0);
        provider.sync_scopes(view, None, arp.clone()).unwrap();
        provider.request_local_analytics();
        assert_eq!(provider.local_analytics_snapshot(), (None, true));
        drain(&mut provider);
        let report_scope = provider.count_scope.clone().unwrap();
        let expected = provider.local_analytics_snapshot().0.unwrap().clone();
        assert_eq!(
            provider.local_analytics_for_scope(&report_scope),
            Some(&expected)
        );
        for mismatched in [
            Scope {
                local_section: None,
                ..report_scope.clone()
            },
            Scope {
                through_id: through_id + 1,
                ..report_scope.clone()
            },
            Scope {
                start_ns: report_scope.start_ns + 1,
                ..report_scope.clone()
            },
            Scope {
                end_ns: report_scope.end_ns - 1,
                ..report_scope.clone()
            },
            Scope {
                filter: tcp.clone(),
                ..report_scope.clone()
            },
        ] {
            assert_eq!(provider.local_analytics_for_scope(&mismatched), None);
        }
        let report = provider.local_paged_report_handle(&report_scope).unwrap();
        provider.sync_scopes(view, None, tcp.clone()).unwrap();
        assert_eq!(provider.local_analytics_snapshot().0, None);
        provider.request_local_analytics();
        assert_eq!(provider.local_analytics_snapshot(), (None, true));
        assert_eq!(
            std::thread::spawn(move || report.query_analytics())
                .join()
                .unwrap()
                .unwrap(),
            expected
        );
        drain(&mut provider);

        let compiled = provider.local_filter(filter("TCP".into())).unwrap();
        provider.sync_scopes(view, None, compiled).unwrap();
        drain(&mut provider);
        let detail = provider.viewport.as_ref().unwrap();
        let context = provider.frame.context_buckets.as_ref().unwrap();
        assert!(detail.protocols.is_empty());
        assert_eq!(
            (detail.start_ns, detail.width_ns, detail.bins),
            (context.start_ns, context.width_ns, context.bins)
        );
        assert_eq!(context.protocols[0].1.iter().sum::<usize>(), 4);
        let cached = context.protocols.clone();
        // Independent ARP lane on a packet pane showing only TCP.
        let key=super::super::TrackScope::Custom(79);
        let pin=filter("ARP".into()).unwrap();
        let lane=provider.lane_bins(&key,&pin,&ctx).unwrap().unwrap();
        assert_eq!(lane.protocols[0].1.iter().sum::<usize>(),4);
        assert_eq!(lane.wire_bytes.as_ref().unwrap()[0].1.iter().sum::<usize>(),4*42);
        assert!(provider.idle());

        let unfiltered = provider
            .local_filter(Ok(PacketFilterSet::default()))
            .unwrap();
        provider.sync_scopes(view, None, unfiltered).unwrap();
        drain(&mut provider);
        assert!(provider.frame.context_buckets.is_none());

        let compiled = provider.local_filter(filter("ARP".into())).unwrap();
        provider.sync_scopes(view, None, compiled).unwrap();
        drain(&mut provider);
        assert!(!provider.viewport.as_ref().unwrap().protocols.is_empty());
        assert!(Arc::ptr_eq(
            &cached,
            &provider.frame.context_buckets.as_ref().unwrap().protocols
        ));
        provider.begin_tracks();
        provider.end_tracks();
        let lane=provider.lane_bins(&key,&pin,&ctx).unwrap().unwrap();
        assert!(Arc::ptr_eq(&lane.protocols,&provider.viewport.as_ref().unwrap().protocols));
        // Replay clips timelines, facets, export, and nearest-frame navigation,
        // including tied timestamps. Leaving replay restores off-page navigation.
        let selected = Some((0.0, 1.0));
        let cursor=ReplayPoint{time_ns:i128::from(start),packet_id:1};
        provider.exact_step=Some(cursor);
        provider.step_scope=provider.rows_scope.clone();
        assert!(provider.step_scope.is_some());
        provider.sync_scopes_with_replay(view, selected, arp.clone(), Some((cursor.time_ns,Some(cursor))), false).unwrap();
        assert_eq!(provider.exact_step(),Some(cursor));
        assert!(provider.step_scope.is_none());
        provider.reset_local_queries();
        assert_eq!(provider.exact_step(),Some(cursor));
        provider.sync_scopes_with_replay(view, selected, arp.clone(), Some((cursor.time_ns,Some(cursor))), false).unwrap();
        provider.sync_local_facets(selected,Filter::default()).unwrap();
        drain(&mut provider);
        assert_eq!(provider.rows.len(),1);
        assert_eq!(provider.overview.as_ref().unwrap().protocols[0].1.iter().sum::<usize>(),1);
        let _ = provider.lane_bins(&key,&pin,&ctx).unwrap();
        drain(&mut provider);
        let replay_lane=provider.lane_bins(&key,&pin,&ctx).unwrap().unwrap();
        assert_eq!(replay_lane.protocols[0].1.iter().sum::<usize>(),1);
        provider.begin_tracks();
        provider.end_tracks();
        assert_eq!(provider.viewport.as_ref().unwrap().protocols[0].1.iter().sum::<usize>(),1);
        assert_eq!(provider.frame.context_buckets.as_ref().unwrap().protocols[0].1.iter().sum::<usize>(),1);
        let scoped=provider.selection_scope((0.0,5.0),arp.clone(),None).unwrap();
        assert!(scoped.filter.local_expression.is_some());
        assert_eq!(scoped.end_ns,cursor.time_ns+1);
        let target=ReplayPoint{time_ns:i128::from(end),packet_id:3};
        assert!(provider.reveal_local_frame(target).is_err());
        provider.request_local_nearest(click(end,end-1,end),arp.clone()).unwrap();
        drain(&mut provider);
        assert_eq!(provider.take_local_nearest_result(),Some(None));
        provider.sync_scopes(view,selected,arp).unwrap();
        drain(&mut provider);
        let rows_scope=provider.rows_scope.clone().unwrap();
        provider.reveal_local_frame(target).unwrap();
        drain(&mut provider);
        assert_eq!(provider.rows_scope.as_ref(), Some(&rows_scope));
        let page_scope = provider.visible_page_scope.clone().unwrap();
        assert_ne!(page_scope, rows_scope);
        assert_eq!(page_scope.through_id, through_id);
        assert_eq!(provider.rows[0].packet_id, 3);
        provider.update_local_scroll(0.0, 0.0, 0..3, 20.0).unwrap();
        assert!(
            matches!(provider.queue.front(), Some(Task::PageEdge(scope, PacketEdge::Newer(3))) if scope == &page_scope)
        );
        drain(&mut provider);
        assert_eq!(provider.rows[0].packet_id, 4);
        assert_eq!(provider.visible_page_scope.as_ref(), Some(&page_scope));

        provider.join_local_worker();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn snap_bin_width_uses_clean_1_2_5_steps() {
        assert_eq!(snap_bin_width_ns(1), 1);
        assert_eq!(snap_bin_width_ns(2), 2);
        assert_eq!(snap_bin_width_ns(3), 5);
        assert_eq!(snap_bin_width_ns(6), 10);
        assert_eq!(snap_bin_width_ns(39_215_687), 50_000_000);
        assert_eq!(snap_bin_width_ns(50_000_000), 50_000_000);
        assert_eq!(snap_bin_width_ns(50_000_001), 100_000_000);
    }

    #[test]
    fn first_packets_use_the_visible_time_scale_instead_of_subpixel_buckets() {
        let origin = 1_700_000_000_000_000_000;
        let span = visible_ns((-23.988, 6.012));
        for elapsed_ms in [1, 420, 3_000, 5_200, 24_000, 30_000] {
            let scope = Scope {
                local_section: Some(0),
                through_id: 42,
                start_ns: origin,
                end_ns: origin + elapsed_ms * 1_000_000 + 1,
                filter: Filter::default(),
            };
            let (query, width) = aligned_histogram(&scope, origin, span);
            assert_eq!(width, 200_000_000);
            assert_eq!(query.end_ns, scope.end_ns, "do not ask for future frames");
            let (_, overview_width) = aligned_histogram(&scope, origin, visible_ns((-240., 60.)));
            assert_eq!(overview_width, 2_000_000_000);
            let (_, zoomed) = aligned_histogram(&scope, origin, 0);
            if elapsed_ms < 420 { assert!(zoomed < width); }
        }
    }

    #[test]
    fn aligned_histogram_keeps_stable_bin_edges_within_protocol_limits() {
        let bounds_start: i128 = 1_700_000_000_000_000_000;
        let scope_a = Scope {
            local_section: Some(0),
            through_id: 100,
            start_ns: bounds_start + 5_300_000_000,
            end_ns: bounds_start + 10_300_000_000,
            filter: Filter::default(),
        };
        let scope_b = Scope {
            local_section: Some(0),
            through_id: 110,
            start_ns: bounds_start + 5_313_000_000,
            end_ns: bounds_start + 10_313_000_000,
            filter: Filter::default(),
        };
        let (aligned_a, width_a) = aligned_histogram(&scope_a, bounds_start, 0);
        let (aligned_b, width_b) = aligned_histogram(&scope_b, bounds_start, 0);
        assert_eq!(width_a, 20_000_000);
        assert_eq!(width_b, 20_000_000);
        assert_eq!(aligned_a.start_ns, aligned_b.start_ns);
        assert!((aligned_a.start_ns - bounds_start) % width_a == 0);
        for (aligned, width) in [(aligned_a, width_a), (aligned_b, width_b)] {
            assert!(aligned.start_ns >= bounds_start);
            let bins = (aligned.end_ns - aligned.start_ns - 1) / width + 1;
            assert!(bins <= 256, "bins={bins} exceeded 256 limit");
        }
    }

    #[test]
    fn late_stale_prefix_detail_error_does_not_poison_provider() {
        let ctx = egui::Context::default();
        let source = SourceId {
            host: "fixture".into(),
            profile: "远端",
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "s1".into(),
            interface: "eth0".into(),
        };
        let rpc: Arc<dyn Fn(serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync> =
            Arc::new(|_| Err("此本机视窗请求超出支持范围".into()));
        let worker = RangeView::mock_with_capabilities(source, rpc, true, true).unwrap();
        let bounds = TimeBounds::new(1_000_000_000, 2_000_000_000).unwrap();
        let mut provider = ViewportProvider::new(worker, bounds, 5);
        provider.selected = Some((5, 1));
        provider.queue.push_front(Task::Detail(None, 1, 5));
        // Dispatch the prefix-5 detail request so it becomes in-flight.
        provider.poll(&ctx);
        assert!(provider.inflight.is_some());
        // Simulate the provider having advanced to prefix 6 before the late error arrives.
        provider.through_id = 6;
        provider.selected = Some((6, 1));
        provider.queue.push_back(Task::Detail(None, 1, 4));
        for _ in 0..200 {
            provider.poll(&ctx);
            if provider.inflight.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(
            provider.error.is_none(),
            "stale prefix detail error must not poison provider: {:?}",
            provider.error
        );
        assert!(
            provider.queue.is_empty(),
            "obsolete prefix-4 detail task should have been discarded before dispatch"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn advance_active_preserves_nearest_and_replaces_stale_detail() {
        use protocol_analyzer_core::{FileCaptureStream, ObservedFrame, SourceMetadata};
        use std::io::Write;
        use std::time::{SystemTime, UNIX_EPOCH};

        let fixture = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("pa-vp-active-race-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();

        // Parse observed frames from the fixture to build an incremental live PCAPNG file.
        let mut all_frames: Vec<ObservedFrame> = Vec::new();
        let mut stream = FileCaptureStream::new(std::io::Cursor::new(fixture.as_slice())).unwrap();
        while let Some(frame) = stream.next_frame().unwrap() {
            all_frames.push(frame);
        }
        assert!(all_frames.len() >= 3);

        // Write a full PCAPNG copy so the active index can commit prefix N then prefix N+1.
        let rec_path = root.join("live.pcapng");
        {
            let mut f = std::fs::File::create(&rec_path).unwrap();
            f.write_all(fixture).unwrap();
            f.sync_all().unwrap();
        }
        let writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&rec_path)
            .unwrap();
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "active-race".into(),
            interface: "en0".into(),
        };
        let (active_rec, mut index) = crate::local_viewport::ActiveRecording::prepare_for_test(
            &rec_path,
            writer,
            source,
            SourceMetadata {
                backend: "test".into(),
                interface: Some("en0".into()),
                clock: None,
            },
        )
        .unwrap();

        let prefix_1 = index.commit(vec![all_frames[0].clone()]).unwrap();
        let prefix_bytes = prefix_1.bytes() as usize;
        let tail = |i: usize| crate::live_tail::extract_live_tail_row(i as u64 + 1, &all_frames[i].observation).unwrap();
        let window_1 = crate::local_viewport::ActiveWindow::new(prefix_1).unwrap()
            .with_tail_rows(Arc::from([tail(0)]));
        let worker = RangeView::local_active(Arc::clone(&active_rec), window_1.clone()).unwrap();
        let mut provider = ViewportProvider::new_active(worker, window_1).unwrap();
        assert_eq!(provider.live_tail_row(1), Some(&tail(0)));
        let mut preview = provider.live_tail_newest_rows(tail(0).local_section, 1).pop().unwrap();
        provider.select(&preview).unwrap();
        preview.summary.push('!');
        assert!(provider.select(&preview).is_err());
        let save_job = provider.prepare_local_background_save().unwrap();
        let ctx = egui::Context::default();
        let (start_ns, end_ns) = provider.bounds.absolute();
        let report_scope = Scope {
            local_section: provider.local_section,
            through_id: provider.through_id,
            start_ns,
            end_ns,
            filter: Filter::default(),
        };
        let report = provider.local_paged_report_handle(&report_scope).unwrap();
        let expected = provider
            .local_paged_report_handle(&report_scope)
            .unwrap()
            .query_analytics()
            .unwrap();

        provider.sync_scopes((0., 30.), None, Filter::default()).unwrap();
        assert_eq!(provider.rows[0].packet_id, 1);
        assert!(provider.visible_page_scope.is_none());
        provider.selected = None;
        provider.queue.retain(|task| !matches!(task, Task::Detail(..)));
        for _ in 0..500 {
            provider.poll(&ctx);
            if provider.idle() || provider.error.is_some() { break; }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(provider.error.is_none(), "{:?}", provider.error);
        assert!(provider.visible_page_scope.is_some());
        assert_eq!(provider.viewport_through_id, 1);

        // Select frame #1 while at prefix 1, enqueue and start its Detail task,
        // plus add a second queued Detail task for prefix 1 to simulate overlap.
        provider.select_local_packet_id(1).unwrap();
        provider.poll(&ctx);
        assert!(provider.inflight.is_some());
        provider.queue.push_back(Task::Detail(None, 1, 1));

        let clicked = i128::from(provider.bounds.first_ns);
        provider
            .request_local_nearest(
                LocalNearest {
                    target_ns: clicked,
                    min_ns: clicked,
                    max_ns: clicked,
                },
                Filter::default(),
            )
            .unwrap();

        // Advance active prefix from 1 -> 2 while prefix-1 detail is in-flight/queued.
        // Live commits must defer instead of cancelling the in-flight query batch,
        // while immediately buffering tail_rows.
        let prefix_2 = index.commit(vec![all_frames[1].clone()]).unwrap();
        let window_2 = crate::local_viewport::ActiveWindow::new(prefix_2).unwrap()
            .with_tail_rows(Arc::from([tail(0), tail(1)]));
        let inflight_gen_before = provider.inflight.as_ref().unwrap().generation;
        provider.advance_active(window_2).unwrap();
        assert_eq!(provider.live_tail.len(), 2);
        assert_eq!(
            provider.inflight.as_ref().map(|f| f.generation),
            Some(inflight_gen_before),
            "advance_active while busy must not cancel in-flight query"
        );
        assert!(provider.pending_active.is_some());
        assert_eq!(provider.through_id, 1);
        assert_eq!(provider.viewport_through_id, 1);
        let total = |bins: &TimelineProtocolBins| bins.protocols.iter()
            .flat_map(|(_, values)| values).sum::<usize>();
        assert_eq!(total(provider.viewport.as_ref().unwrap()), 1);
        let prefix_path = root.join("saved-prefix.pcapng");
        std::thread::spawn(move || {
            let receipt =
                crate::local_viewport::execute_paged_save_job(save_job, &prefix_path).unwrap();
            assert_eq!(receipt.bytes, prefix_bytes as u64);
            assert_eq!(
                std::fs::read(&receipt.path).unwrap(),
                &fixture[..prefix_bytes]
            );
            assert_eq!(
                protocol_analyzer_core::Capture::open(&receipt.path)
                    .unwrap()
                    .packets
                    .len(),
                1
            );
        })
        .join()
        .unwrap();

        assert_eq!(
            std::thread::spawn(move || report.query_analytics())
                .join()
                .unwrap()
                .unwrap(),
            expected
        );

        for _ in 0..500 {
            provider.poll(&ctx);
            if provider.idle() || provider.error.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }

        assert!(
            provider.error.is_none(),
            "stale prefix detail must never poison worker: {:?}",
            provider.error
        );
        // pending_active must stay deferred until the caller consumes nearest_reply so
        // reveal_local_frame never races against a prefix invalidation.
        assert!(provider.pending_active.is_some());
        assert_eq!(provider.through_id, 1);
        assert_eq!(
            provider.take_local_nearest_result(),
            Some(Some(ReplayPoint {
                time_ns: clicked,
                packet_id: 1
            })),
            "the click completes against the exact prefix and section it saw"
        );
        for _ in 0..500 {
            provider.poll(&ctx);
            if (provider.idle() && provider.pending_active.is_none()) || provider.error.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(
            provider.error.is_none(),
            "draining pending_active after consuming nearest_reply must succeed: {:?}",
            provider.error
        );
        assert!(provider.pending_active.is_none());
        assert_eq!(provider.through_id, 2);
        assert_eq!(provider.live_tail_row(2), Some(&tail(1)));
        assert_eq!(total(provider.frame.detail.as_ref().unwrap()), 2);
        assert!(provider.local_paged_report_handle(&report_scope).is_err());
        assert_eq!(
            provider.detail.as_ref().map(|d| d.row.packet_id),
            Some(1),
            "selected frame detail should load cleanly on the new prefix"
        );
        let view = provider.frame.bounds;
        let replay = Some((clicked, None));
        provider
            .sync_scopes_with_replay(view, None, Filter::default(), replay, false)
            .unwrap();
        let target = ReplayPoint {
            time_ns: clicked,
            packet_id: 1,
        };
        provider.reveal_local_frame(target).unwrap();
        assert!(provider.revealing_local_frame(1));
        provider.poll(&ctx);
        let prefix_3 = index.commit(vec![all_frames[2].clone()]).unwrap();
        let window_3 = crate::local_viewport::ActiveWindow::new(prefix_3).unwrap();
        provider.advance_active(window_3).unwrap();
        assert!(provider.revealing_local_frame(1));
        for _ in 0..500 {
            provider.poll(&ctx);
            if provider.idle() || provider.error.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(provider.idle(), "{:?}", provider.error);
        assert_eq!(provider.through_id, 3);
        provider
            .sync_scopes_with_replay(
                provider.frame.bounds,
                None,
                Filter::default(),
                replay,
                false,
            )
            .unwrap();
        for _ in 0..500 {
            provider.poll(&ctx);
            if provider.idle() || provider.error.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(provider.idle(), "{:?}", provider.error);
        assert!(!provider.revealing_local_frame(1));
        assert!(provider.rows.iter().any(|row| row.packet_id == 1));
        assert_eq!(provider.visible_page_scope.as_ref().unwrap().through_id, 3);

        // The recorder may still be saving, but there can be no new
        // observations after the last committed prefix. A live clock here
        // would requery a receding 30 s window and eventually show nothing.
        let mut app = crate::analyzer::Analyzer::new_dormant();
        app.remote_appending = true; // active controller during final flush
        app.viewport_provider = Some(provider);
        assert!(app.live_clock_moving());
        if all_frames.len() > 3 {
            let remaining = index.commit(all_frames[3..].to_vec()).unwrap();
            app.viewport_provider.as_mut().unwrap()
                .advance_active(crate::local_viewport::ActiveWindow::new(remaining).unwrap())
                .unwrap();
        }
        let sealed = index.finish(&stream.metadata().unwrap()).unwrap();
        app.viewport_provider.as_mut().unwrap()
            .advance_active(crate::local_viewport::ActiveWindow::new(sealed).unwrap())
            .unwrap();
        assert!(app.is_actively_streaming());
        assert!(!app.live_clock_moving());
        app.begin_live_follow(30.0, 300.0);
        app.live_wall_anchor = Some((std::time::Instant::now() - std::time::Duration::from_millis(500),
            app.captured_latest_endpoint().unwrap()));
        let stationary = app.view;
        app.publish_live_frame();
        assert_eq!(app.view, stationary);
        assert!(app.live_wall_anchor.is_none());
        let mut provider = app.viewport_provider.take().unwrap();
        provider.join_local_worker();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_summary_refresh_throttles_facets_and_analytics_without_pending_strobe() {
        use protocol_analyzer_core::{FileCaptureStream, ObservedFrame, SourceMetadata};
        use std::io::Write;
        use std::time::{SystemTime, UNIX_EPOCH};

        let fixture = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir()
            .join(format!("pa-vp-summary-throttle-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();

        let mut all_frames: Vec<ObservedFrame> = Vec::new();
        let mut stream = FileCaptureStream::new(std::io::Cursor::new(fixture.as_slice())).unwrap();
        while let Some(frame) = stream.next_frame().unwrap() {
            all_frames.push(frame);
        }
        assert!(all_frames.len() >= 3);

        let rec_path = root.join("live-summary.pcapng");
        {
            let mut f = std::fs::File::create(&rec_path).unwrap();
            f.write_all(fixture).unwrap();
            f.sync_all().unwrap();
        }
        let writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&rec_path)
            .unwrap();
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "summary-throttle".into(),
            interface: "en0".into(),
        };
        let (active_rec, mut index) = crate::local_viewport::ActiveRecording::prepare_for_test(
            &rec_path,
            writer,
            source,
            SourceMetadata {
                backend: "test".into(),
                interface: Some("en0".into()),
                clock: None,
            },
        )
        .unwrap();

        let prefix_1 = index.commit(vec![all_frames[0].clone()]).unwrap();
        let window_1 = crate::local_viewport::ActiveWindow::new(prefix_1).unwrap();
        let worker = RangeView::local_active(Arc::clone(&active_rec), window_1.clone()).unwrap();
        let mut provider = ViewportProvider::new_active(worker, window_1).unwrap();
        let ctx = egui::Context::default();
        let drain = |p: &mut ViewportProvider| {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                p.poll(&ctx);
                assert!(p.error.is_none(), "{:?}", p.error);
                if p.idle() {
                    break;
                }
                assert!(Instant::now() < deadline, "active provider did not settle");
                std::thread::sleep(Duration::from_millis(2));
            }
        };

        // Initial load: no cached snapshot yet -> pending = true so spinner works immediately.
        provider
            .sync_scopes((0.0, 30.0), None, Filter::default())
            .unwrap();
        provider.sync_local_facets(None, Filter::default()).unwrap();
        provider.request_local_analytics();
        assert_eq!(provider.protocol_facets_snapshot(), (None, true));
        assert_eq!(provider.local_analytics_snapshot(), (None, true));

        drain(&mut provider);
        assert!(provider.protocol_facets_snapshot().0.is_some());
        assert!(!provider.protocol_facets_snapshot().1);
        assert!(provider.local_analytics_snapshot().0.is_some());
        assert!(!provider.local_analytics_snapshot().1);
        assert!(provider.last_facets_completed.is_some());
        assert!(provider.last_analytics_completed.is_some());

        // Rapid live commit within adaptive cooldown: must NOT re-queue or strobe pending = true,
        // and must record cooldown deadlines for wakeup scheduling.
        let prefix_2 = index.commit(vec![all_frames[1].clone()]).unwrap();
        let window_2 = crate::local_viewport::ActiveWindow::new(prefix_2).unwrap();
        provider.advance_active(window_2).unwrap();
        provider
            .sync_scopes((0.0, 30.0), None, Filter::default())
            .unwrap();
        provider.sync_local_facets(None, Filter::default()).unwrap();
        provider.request_local_analytics();
        assert!(
            !provider
                .queue
                .iter()
                .any(|t| matches!(t, Task::ProtocolFacets(..))),
            "ProtocolFacets must respect adaptive live cooldown"
        );
        assert!(
            !provider
                .queue
                .iter()
                .any(|t| matches!(t, Task::LocalAnalytics(..))),
            "LocalAnalytics must respect adaptive live cooldown"
        );
        assert!(provider.facets_cooldown_due.is_some());
        assert!(provider.analytics_cooldown_due.is_some());
        // While appending with a pending cooldown due, poll() must schedule a wakeup repaint
        // so deferred summary updates never stall if traffic pauses.
        let wakeup_ctx = egui::Context::default();
        let (wakeup_tx, wakeup_rx) = std::sync::mpsc::channel();
        wakeup_ctx.set_request_repaint_callback(move |_| {
            let _ = wakeup_tx.send(());
        });
        assert!(provider.is_appending());
        provider.poll(&wakeup_ctx);
        assert!(
            wakeup_rx.try_recv().is_ok(),
            "poll() must schedule a repaint wakeup for pending summary cooldowns while appending"
        );
        // An already-expired cooldown deadline must be cleared in poll() instead of requesting
        // a Duration::ZERO spin-loop repaint.
        let past_due = Instant::now() - Duration::from_millis(50);
        provider.facets_cooldown_due = Some(past_due);
        provider.analytics_cooldown_due = Some(past_due);
        while wakeup_rx.try_recv().is_ok() {}
        provider.poll(&wakeup_ctx);
        assert!(provider.facets_cooldown_due.is_none());
        assert!(provider.analytics_cooldown_due.is_none());
        assert!(
            wakeup_rx.try_recv().is_err(),
            "poll() must never schedule a zero-delay spin repaint for expired summary cooldowns"
        );
        assert!(provider.protocol_facets_snapshot().0.is_some());
        assert!(!provider.protocol_facets_snapshot().1);
        assert!(provider.local_analytics_snapshot().0.is_some());
        assert!(!provider.local_analytics_snapshot().1);

        // Once adaptive cooldown elapses, tasks re-queue, but SWR stays calm until >= 450ms.
        let facets_expired = Instant::now()
            - provider.summary_refresh_interval(provider.last_facets_duration)
            - Duration::from_millis(50);
        let analytics_expired = Instant::now()
            - provider.summary_refresh_interval(provider.last_analytics_duration)
            - Duration::from_millis(50);
        provider.last_facets_completed = Some(facets_expired);
        provider.last_analytics_completed = Some(analytics_expired);
        provider.sync_local_facets(None, Filter::default()).unwrap();
        provider.request_local_analytics();
        assert!(provider.facets_cooldown_due.is_none());
        assert!(provider.analytics_cooldown_due.is_none());
        assert!(provider
            .queue
            .iter()
            .any(|t| matches!(t, Task::ProtocolFacets(..))));
        assert!(provider
            .queue
            .iter()
            .any(|t| matches!(t, Task::LocalAnalytics(..))));
        assert!(provider.protocol_facets_snapshot().0.is_some());
        assert!(!provider.protocol_facets_snapshot().1);
        assert!(provider.local_analytics_snapshot().0.is_some());
        assert!(!provider.local_analytics_snapshot().1);

        let delayed = Instant::now() - SUMMARY_NOTICE_DELAY - Duration::from_millis(20);
        provider.facets_notice.restart(delayed);
        provider.analytics_notice.restart(delayed);
        assert!(provider.protocol_facets_snapshot().1);
        assert!(provider.local_analytics_snapshot().1);

        drain(&mut provider);
        assert!(!provider.protocol_facets_snapshot().1);
        assert!(!provider.local_analytics_snapshot().1);

        // Incompatible filter change bypasses the live cooldown immediately in 0ms.
        let tcp_set = PacketFilterSet::new(
            crate::source::packet_filter::FilterMode::All,
            vec![crate::source::packet_filter::FilterCondition {
                relation: crate::source::packet_filter::FilterRelation::Is,
                predicate: crate::source::packet_filter::FilterPredicate::Protocol("TCP".into()),
            }],
        )
        .unwrap();
        let tcp_filter = provider.local_facet_filter(Ok(tcp_set)).unwrap();
        provider.sync_local_facets(None, tcp_filter).unwrap();
        assert!(provider
            .queue
            .iter()
            .any(|t| matches!(t, Task::ProtocolFacets(..))));
        assert!(provider.protocol_facets_snapshot().1);

        provider.join_local_worker();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn splice_newer_from_live_tail_never_advances_past_committed_through_id() {
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "detached-cap".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected query"))).unwrap();
        let bounds = TimeBounds::new(1_000, 10_500).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 103);
        p.local = true;
        p.local_section = Some(0);
        let mk_tail = |id: u64, t: u64| LiveTailRow {
            packet_id: id,
            time_ns: t,
            local_section: 0,
            protocol: "TCP".into(),
            linktype: 1,
            captured_len: 60,
            original_len: 60,
            summary: format!("pkt {id}"),
            source_mac: None,
            destination_mac: None,
            source_ip: Some("10.0.0.1".into()),
            destination_ip: Some("10.0.0.2".into()),
            source_port: Some(12345),
            destination_port: Some(443),
            l7_badge: None,
            smart_tag: None,
            severity: 0,
        };
        let initial_rows: Vec<Row> = (98..=100)
            .rev()
            .map(|id| Row::from(&mk_tail(id, 1_000 + id * 10)))
            .collect();
        let initial_scope = Scope {
            local_section: Some(0),
            through_id: 103,
            start_ns: 1_000,
            end_ns: 10_501,
            filter: Filter::default(),
        };
        p.rows = initial_rows;
        p.rows_scope = Some(initial_scope.clone());
        p.visible_page_scope = Some(initial_scope);
        p.scroll.has_newer = true;
        p.set_detached_browsing(true);

        // live_tail contains committed frames 101..=103 AND uncommitted frames 104..=107.
        let tail_batch: Vec<LiveTailRow> = (100..=107)
            .map(|id| mk_tail(id, 1_000 + id * 10))
            .collect();
        p.live_tail.push_batch(&tail_batch);

        // Splice must stop at committed through_id=103 and never leak 104..=107.
        assert_eq!(p.splice_newer_from_live_tail(64), 3);
        assert_eq!(
            p.rows.iter().map(|r| r.packet_id).collect::<Vec<_>>(),
            [103, 102, 101, 100, 99, 98]
        );
        assert_eq!(p.visible_page_scope.as_ref().unwrap().through_id, 103);
        assert_eq!(
            p.visible_page_scope.as_ref().unwrap().end_ns,
            p.bounds.absolute().1
        );
        assert!(!p.scroll.has_newer);
        // Subsequent splice attempt at through_id=103 must splice 0 rows.
        assert_eq!(p.splice_newer_from_live_tail(64), 0);
        assert_eq!(p.rows.first().unwrap().packet_id, 103);
    }

    #[test]
    fn lane_error_in_batch_does_not_drop_sibling_replies() {
        let root = crate::source::background_save_tests::TestDirectory::new();
        let path = root.0.join("lane-err-batch.pcap");
        let fixture = include_bytes!("../../../fixtures/demo_traffic.pcap");
        let mut bytes = fixture[..24].to_vec();
        for second in 1u32..=10 {
            bytes.extend_from_slice(&second.to_le_bytes());
            bytes.extend_from_slice(&fixture[28..82]);
        }
        std::fs::write(&path, bytes).unwrap();
        let recording = crate::local_viewport::Recording::open_cached(&path, None).unwrap();
        let sections = recording.sections.clone();
        let mut provider =
            ViewportProvider::new_local(RangeView::local(recording).unwrap(), sections, 10)
                .unwrap();
        let ctx = egui::Context::default();
        let (start_ns, end_ns) = provider.bounds.absolute();
        let good_scope = Scope {
            local_section: provider.local_section,
            through_id: 10,
            start_ns,
            end_ns,
            filter: Filter::default(),
        };
        let bad_lane_scope = Scope {
            through_id: 999,
            ..good_scope.clone()
        };
        let width_ns = 1_000_000_000;
        let bad_lane_req = Request::ProtocolBuckets {
            scope: bad_lane_scope.clone(),
            width_ns,
            after_id: None,
        };
        let good_count_req = Request::LocalCount {
            scope: good_scope.clone(),
            through: None,
        };
        provider.count_scope = Some(good_scope.clone());
        let bins = ProtocolBuckets::new(bad_lane_scope, width_ns, true).unwrap();
        let lane_task = Task::Histogram(Chart::Lane(7), bins, start_ns, width_ns);
        let count_task = Task::Count(good_scope.clone(), None);
        let generation = provider
            .worker
            .submit_batch(vec![bad_lane_req.clone(), good_count_req.clone()], &ctx, None)
            .unwrap();
        provider.inflight = Some(Flight {
            generation,
            started: Instant::now(),
            items: vec![(bad_lane_req, lane_task), (good_count_req, count_task)],
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while provider.inflight.is_some() && Instant::now() < deadline {
            provider.poll(&ctx);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(provider.inflight.is_none());
        assert!(
            provider.error.is_none(),
            "lane error must stay isolated to the lane: {:?}",
            provider.error
        );
        assert_eq!(
            provider.counted_rows,
            Some((good_scope, None, 10)),
            "sibling Count reply after a lane error in the same batch must still be processed"
        );
        provider.join_local_worker();
    }

    #[test]
    fn detached_browsing_installs_canonical_rows_over_preview_and_resets_on_reset() {
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "detached-preview".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected query"))).unwrap();
        let bounds = TimeBounds::new(1_000, 5_000).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 10);
        p.local = true;
        p.local_section = Some(0);
        let scope = Scope {
            local_section: Some(0),
            through_id: 10,
            start_ns: 1_000,
            end_ns: 5_001,
            filter: Filter::default(),
        };
        let mk_row = |id: u64| Row {
            local_section: Some(0),
            packet_id: id,
            time_ns: 1_000 + id * 10,
            linktype: 1,
            captured_len: 60,
            original_len: 60,
            protocol: "TCP".into(),
            summary: format!("pkt {id}"),
            source_mac: None,
            destination_mac: None,
            source_ip: None,
            destination_ip: None,
            source_port: None,
            destination_port: None,
        };
        // Simulate live_tail_newest_rows preview installed before canonical Task::Rows returns:
        // self.rows is non-empty, but visible_page_scope is still None.
        p.rows = vec![mk_row(10)];
        p.rows_scope = Some(scope.clone());
        p.visible_page_scope = None;
        p.set_detached_browsing(true);

        let page = crate::remote::range_view::Rows {
            snapshot: 10,
            rows: vec![mk_row(10), mk_row(9), mk_row(8)],
            next_before_id: Some(8),
        };
        let req = Request::Rows {
            scope: scope.clone(),
            before_id: None,
            limit: 128,
        };
        p.accept(
            Task::Rows(scope.clone(), None),
            &req,
            Data::Rows(page),
            Duration::from_millis(5),
        )
        .unwrap();
        assert_eq!(p.rows.len(), 3, "canonical page must replace preview rows");
        assert_eq!(p.visible_page_scope.as_ref(), Some(&scope));
        assert_eq!(p.next_before, Some(8));

        // Once visible_page_scope IS installed, a detached top-page refresh is ignored.
        let newer_page = crate::remote::range_view::Rows {
            snapshot: 10,
            rows: vec![mk_row(10)],
            next_before_id: None,
        };
        p.accept(
            Task::Rows(scope.clone(), None),
            &req,
            Data::Rows(newer_page),
            Duration::from_millis(5),
        )
        .unwrap();
        assert_eq!(p.rows.len(), 3, "detached canonical page must stay protected");

        // reset_local_queries must clear detached_browsing so it never leaks across resets/sections.
        p.reset_local_queries();
        assert!(!p.detached_browsing);
    }

    #[test]
    fn adaptive_summary_cooldown_scales_and_schedules_wakeup_while_appending() {
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "adaptive-cooldown".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected query"))).unwrap();
        let bounds = TimeBounds::new(1_000, 5_000).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 10);
        p.local = true;
        p.local_section = Some(0);

        // Local SQLite adaptive pacing: base 300ms, 4x duty cycle, cap 2000ms.
        assert_eq!(
            p.summary_refresh_interval(Duration::from_millis(20)),
            LIVE_SUMMARY_REFRESH
        );
        assert_eq!(
            p.summary_refresh_interval(Duration::from_millis(200)),
            Duration::from_millis(800)
        );
        assert_eq!(
            p.summary_refresh_interval(Duration::from_millis(900)),
            LIVE_SUMMARY_REFRESH_MAX
        );

        // When not appending, a pending cooldown due does not spuriously request repaints.
        let ctx = egui::Context::default();
        let (tx, rx) = std::sync::mpsc::channel();
        ctx.set_request_repaint_callback(move |_| {
            let _ = tx.send(());
        });
        let due = Instant::now() + Duration::from_millis(180);
        p.facets_cooldown_due = Some(due);
        // Not appending yet -> no wakeup scheduled.
        p.poll(&ctx);
        assert!(rx.try_recv().is_err());

        // Remote indexed provider is appending when !active_stopped; simulate via remote_append or
        // active check: verify with mock remote indexed would require IndexHandle, so verify
        // directly using adaptive remote constants too.
        assert_eq!(
            crate::swr::adaptive_interval(
                REMOTE_LIVE_SUMMARY_REFRESH,
                Duration::from_millis(50),
                4,
                REMOTE_LIVE_SUMMARY_REFRESH_MAX
            ),
            REMOTE_LIVE_SUMMARY_REFRESH
        );
        assert_eq!(
            crate::swr::adaptive_interval(
                REMOTE_LIVE_SUMMARY_REFRESH,
                Duration::from_millis(500),
                4,
                REMOTE_LIVE_SUMMARY_REFRESH_MAX
            ),
            Duration::from_millis(2000)
        );
        assert_eq!(
            crate::swr::adaptive_interval(
                REMOTE_LIVE_SUMMARY_REFRESH,
                Duration::from_millis(1500),
                4,
                REMOTE_LIVE_SUMMARY_REFRESH_MAX
            ),
            REMOTE_LIVE_SUMMARY_REFRESH_MAX
        );
    }

    #[test]
    fn live_commit_after_lift_completed_keeps_filtered_rows_without_blank_strobe() {
        use crate::source::{
            packet_filter::{FilterCondition, FilterMode, FilterPredicate, FilterRelation},
            Address, AddressDirection, AddressMatcher,
        };

        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "filtered-swr-strobe".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected sync query"))).unwrap();
        let bounds = TimeBounds::new(1_000_000_000, 2_000_000_000).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 10);
        p.local = true;
        p.local_section = Some(0);
        p.remote_append = Some((10, 2_000_000_000));

        let mac = [0x14, 0x14, 0x4b, 0x7d, 0x49, 0x25];
        let filter_set = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Address {
                    direction: AddressDirection::Either,
                    matcher: AddressMatcher::Exact(Address::Mac(mac)),
                },
            }],
        )
        .unwrap();
        assert!(live_tail_filter_supported(&filter_set));
        let paged_filter = crate::local_viewport::filter(&filter_set, Some(0)).unwrap();
        p.local_filter = Some((Ok(filter_set.clone()), Ok(paged_filter.clone())));

        let existing_row = Row {
            local_section: Some(0),
            packet_id: 10,
            time_ns: 1_900_000_000,
            linktype: 1,
            captured_len: 66,
            original_len: 66,
            protocol: "TCP".into(),
            summary: "ACK".into(),
            source_mac: Some("14:14:4b:7d:49:25".into()),
            destination_mac: Some("aa:bb:cc:dd:ee:ff".into()),
            source_ip: Some("10.0.0.1".into()),
            destination_ip: Some("10.0.0.2".into()),
            source_port: Some(12345),
            destination_port: Some(443),
        };
        p.rows = vec![existing_row];
        p.rows_scope = Some(Scope {
            local_section: Some(0),
            through_id: 10,
            start_ns: 1_000_000_000,
            end_ns: 2_000_000_001,
            filter: paged_filter.clone(),
        });
        // Simulate idle live commit lifted by `lift_completed` (through_id -> 12 while end_ns stays old).
        p.bounds = TimeBounds::new(1_000_000_000, 3_000_000_000).unwrap();
        p.remote_append = Some((10, 2_500_000_000));
        p.lift_completed(12, 2_500_000_000);
        p.through_id = 12;
        assert!(p.rows_scope.is_some());

        p.sync_scopes((0.0, 3.0), None, paged_filter).unwrap();
        assert_eq!(
            p.rows.len(),
            1,
            "monotonic live commit under an active MAC filter must retain SWR rows instead of wiping to blank"
        );
    }

    #[test]
    fn expired_summary_cooldown_clears_on_early_return() {
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "cooldown-early-return".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected query"))).unwrap();
        let bounds = TimeBounds::new(1_000, 5_000).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 10);
        let expired = Instant::now() - Duration::from_millis(50);

        // request_local_analytics early return on count_scope == None must clear stale due.
        p.analytics_cooldown_due = Some(expired);
        p.count_scope = None;
        p.request_local_analytics();
        assert!(p.analytics_cooldown_due.is_none());

        // request_local_analytics early return on filter_error must clear stale due.
        p.analytics_cooldown_due = Some(expired);
        p.filter_error = Some("invalid filter".into());
        p.request_local_analytics();
        assert!(p.analytics_cooldown_due.is_none());
        p.filter_error = None;

        // request_local_analytics early return on start_ns >= end_ns must clear stale due.
        p.analytics_cooldown_due = Some(expired);
        p.count_scope = Some(Scope {
            local_section: Some(0),
            through_id: 10,
            start_ns: 5_000,
            end_ns: 5_000,
            filter: Filter::default(),
        });
        p.request_local_analytics();
        assert!(p.analytics_cooldown_due.is_none());

        // sync_local_facets early return on !local must clear stale due.
        p.local = false;
        p.facets_cooldown_due = Some(expired);
        p.sync_local_facets(None, Filter::default()).unwrap();
        assert!(p.facets_cooldown_due.is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn advance_active_defers_prefix_while_query_inflight_and_applies_latest_window() {
        use protocol_analyzer_core::{FileCaptureStream, ObservedFrame, SourceMetadata};
        use std::io::Write;
        use std::time::{SystemTime, UNIX_EPOCH};

        let fixture = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "pa-vp-active-defer-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let mut all_frames: Vec<ObservedFrame> = Vec::new();
        let mut stream = FileCaptureStream::new(std::io::Cursor::new(fixture.as_slice())).unwrap();
        while let Some(frame) = stream.next_frame().unwrap() {
            all_frames.push(frame);
        }
        assert!(all_frames.len() >= 3);

        let rec_path = root.join("live.pcapng");
        {
            let mut f = std::fs::File::create(&rec_path).unwrap();
            f.write_all(fixture).unwrap();
            f.sync_all().unwrap();
        }
        let writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&rec_path)
            .unwrap();
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "active-defer".into(),
            interface: "en0".into(),
        };
        let (active_rec, mut index) = crate::local_viewport::ActiveRecording::prepare_for_test(
            &rec_path,
            writer,
            source,
            SourceMetadata {
                backend: "test".into(),
                interface: Some("en0".into()),
                clock: None,
            },
        )
        .unwrap();

        let tail = |i: usize| {
            crate::live_tail::extract_live_tail_row(i as u64 + 1, &all_frames[i].observation)
                .unwrap()
        };
        let prefix_1 = index.commit(vec![all_frames[0].clone()]).unwrap();
        let window_1 = crate::local_viewport::ActiveWindow::new(prefix_1)
            .unwrap()
            .with_tail_rows(Arc::from([tail(0)]));
        let worker = RangeView::local_active(Arc::clone(&active_rec), window_1.clone()).unwrap();
        let mut provider = ViewportProvider::new_active(worker, window_1).unwrap();
        let ctx = egui::Context::default();

        // Start a real SQLite query batch so `provider.inflight` is active.
        provider
            .sync_scopes((0., 30.), None, Filter::default())
            .unwrap();
        provider.poll(&ctx);
        let inflight_gen = provider
            .inflight
            .as_ref()
            .expect("query batch should be in flight")
            .generation;

        // Two rapid live IPC commits arrive while SQLite is busy.
        let prefix_2 = index.commit(vec![all_frames[1].clone()]).unwrap();
        let window_2 = crate::local_viewport::ActiveWindow::new(prefix_2)
            .unwrap()
            .with_tail_rows(Arc::from([tail(1)]));
        let prefix_3 = index.commit(vec![all_frames[2].clone()]).unwrap();
        let window_3 = crate::local_viewport::ActiveWindow::new(prefix_3)
            .unwrap()
            .with_tail_rows(Arc::from([tail(2)]));

        assert!(provider.advance_active(window_2).unwrap());
        assert!(provider.advance_active(window_3).unwrap());

        // In-flight query must NOT have been cancelled; both tail batches must be buffered.
        assert_eq!(
            provider.inflight.as_ref().map(|f| f.generation),
            Some(inflight_gen)
        );
        assert_eq!(provider.through_id, 1);
        assert_eq!(provider.live_tail.len(), 3);
        assert_eq!(
            provider
                .pending_active
                .as_ref()
                .map(|w| w.prefix.frames()),
            Some(3)
        );

        // Once the in-flight query drains, poll() must apply the latest stashed ActiveWindow.
        for _ in 0..500 {
            provider.poll(&ctx);
            if provider.idle() || provider.error.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(provider.error.is_none(), "{:?}", provider.error);
        assert!(provider.pending_active.is_none());
        assert_eq!(provider.through_id, 3);
        assert_eq!(provider.live_tail_row(2), Some(&tail(1)));
        assert_eq!(provider.live_tail_row(3), Some(&tail(2)));
        assert_eq!(provider.viewport_through_id, 1);

        provider.join_local_worker();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn live_tail_context_overlay_bypasses_viewport_filter_and_uses_context_ready_scope() {
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "context-overlay".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected query"))).unwrap();
        let bounds = TimeBounds::new(100, 150).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 5);
        p.local_section = Some(0);
        // Active viewport has a protocol filter (which previously blocked live_tail_histogram_overlay_until(..., None)).
        let filtered_scope = Scope {
            local_section: Some(0),
            through_id: 5,
            start_ns: 100,
            end_ns: 150,
            filter: Filter {
                protocol: Some("DNS".into()),
                ..Default::default()
            },
        };
        p.viewport_scope = Some(filtered_scope.clone());
        p.viewport_ready_scope = Some(filtered_scope);
        // Context buckets were computed unfiltered through packet 2.
        p.context_ready_scope = Some((
            Scope {
                local_section: Some(0),
                through_id: 2,
                start_ns: 100,
                end_ns: 120,
                filter: Filter::default(),
            },
            10,
        ));
        let row = |id: u64, time_ns: u64, protocol: &str| LiveTailRow {
            packet_id: id,
            time_ns,
            linktype: 1,
            captured_len: 60,
            original_len: 60,
            protocol: protocol.into(),
            summary: String::new(),
            source_mac: None,
            destination_mac: None,
            source_ip: None,
            destination_ip: None,
            source_port: None,
            destination_port: None,
            local_section: 0,
            l7_badge: None,
            smart_tag: None,
            severity: 0,
        };
        p.live_tail.push_batch(&[
            row(2, 115, "TCP"),
            row(3, 125, "TCP"),
            row(4, 135, "UDP"),
        ]);
        let ctx_bins = TimelineProtocolBins {
            origin_ns: 100,
            start_ns: 100,
            end_ns: 120,
            width_ns: 10,
            bins: 2,
            protocols: Arc::from([("TCP".to_owned(), vec![1, 1])]),
            wire_bytes: None,
        };
        // Passing filter=None to live_tail_histogram_overlay_until is blocked by scope_has_filter,
        // while live_tail_context_overlay_until overlays unfiltered tail rows past context_ready_scope (id > 2).
        let overlaid = p
            .live_tail_context_overlay_until(&ctx_bins, Some(150))
            .expect("context overlay must bypass viewport filter guard");
        assert_eq!(overlaid.end_ns, 150);
        assert_eq!(overlaid.bins, 5);
        let total: usize = overlaid
            .protocols
            .iter()
            .flat_map(|(_, counts)| counts)
            .sum();
        assert_eq!(total, 4, "2 base packets + packets #3 and #4 from live tail");
    }

    #[test]
    fn nearest_with_pending_active_and_missing_rows_scope_does_not_latch_error() {
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "nearest-fallback".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected query"))).unwrap();
        let bounds = TimeBounds::new(1_000, 5_000).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 10);
        p.local = true;
        p.local_section = Some(0);
        let tcp = Filter {
            protocol: Some("TCP".into()),
            ..Filter::default()
        };
        p.viewport_scope = Some(Scope {
            local_section: Some(0),
            through_id: 10,
            start_ns: 1_000,
            end_ns: 5_001,
            filter: tcp.clone(),
        });
        // Even if rows_scope was invalidated right before reveal_local_frame runs,
        // queue_local_reveal builds a valid fallback scope instead of returning Err.
        p.rows_scope = None;
        let target = ReplayPoint {
            time_ns: 2_500,
            packet_id: 4,
        };
        p.reveal_local_frame(target).unwrap();
        assert!(p.error.is_none());
        assert_eq!(p.local_reveal, Some(target));
        assert!(matches!(
            p.queue.back(),
            Some(Task::Reveal(scope, point, 5))
                if *point == target
                    && scope.local_section == Some(0)
                    && scope.through_id == 10
                    && (scope.start_ns, scope.end_ns) == (1_000, 5_001)
                    && scope.filter == tcp
        ));
    }

    #[test]
    fn live_tail_splice_skips_during_page_edge_and_stale_adjacent_is_benign() {
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "page-edge-race".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected query"))).unwrap();
        let bounds = TimeBounds::new(1_000, 12_000).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 105);
        p.local = true;
        p.local_section = Some(0);
        let mk_tail = |id: u64| LiveTailRow {
            packet_id: id,
            time_ns: 1_000 + id * 10,
            local_section: 0,
            protocol: "TCP".into(),
            linktype: 1,
            captured_len: 60,
            original_len: 60,
            summary: format!("pkt {id}"),
            source_mac: None,
            destination_mac: None,
            source_ip: None,
            destination_ip: None,
            source_port: None,
            destination_port: None,
            l7_badge: None,
            smart_tag: None,
            severity: 0,
        };
        let tail_rows: Vec<LiveTailRow> = (95..=105).map(mk_tail).collect();
        p.live_tail.push_batch(&tail_rows);
        let scope = Scope {
            local_section: Some(0),
            through_id: 105,
            start_ns: 1_000,
            end_ns: 12_001,
            filter: Filter::default(),
        };
        p.rows = (98..=100).rev().map(|id| Row::from(&mk_tail(id))).collect();
        p.rows_scope = Some(scope.clone());
        p.visible_page_scope = Some(scope.clone());
        p.next_before = Some(98);
        p.scroll.has_newer = true;

        // Queued Task::PageEdge blocks live_tail splicing at both ends.
        p.queue
            .push_back(Task::PageEdge(scope.clone(), PacketEdge::Newer(100)));
        assert_eq!(p.splice_newer_from_live_tail(64), 0);
        assert_eq!(p.extend_older_from_live_tail(64), 0);
        p.queue.clear();

        // In-flight Task::PageEdge also blocks live_tail splicing at both ends.
        let edge_req = Request::LocalAdjacent {
            scope: scope.clone(),
            edge: PacketEdge::Older(98),
        };
        p.inflight = Some(Flight {
            generation: 1,
            started: Instant::now(),
            items: vec![(edge_req, Task::PageEdge(scope.clone(), PacketEdge::Older(98)))],
        });
        assert_eq!(p.splice_newer_from_live_tail(64), 0);
        assert_eq!(p.extend_older_from_live_tail(64), 0);
        p.inflight = None;

        // Stale PacketEdge::Older anchor mismatch is ignored cleanly without error.
        let older_rows = vec![Row::from(&mk_tail(96))];
        p.accept_adjacent(PacketEdge::Older(97), older_rows, false)
            .unwrap();
        assert!(p.error.is_none());
        assert_eq!(
            p.rows.iter().map(|r| r.packet_id).collect::<Vec<_>>(),
            [100, 99, 98]
        );

        // Stale PacketEdge::Newer anchor mismatch is ignored cleanly without error.
        let newer_rows = vec![Row::from(&mk_tail(103))];
        p.accept_adjacent(PacketEdge::Newer(101), newer_rows.clone(), true)
            .unwrap();
        assert!(p.error.is_none());
        assert_eq!(
            p.rows.iter().map(|r| r.packet_id).collect::<Vec<_>>(),
            [100, 99, 98]
        );

        // PacketEdge::Newer arriving after has_newer became false is also ignored cleanly.
        p.scroll.has_newer = false;
        p.accept_adjacent(PacketEdge::Newer(100), newer_rows, false)
            .unwrap();
        assert!(p.error.is_none());
        assert_eq!(
            p.rows.iter().map(|r| r.packet_id).collect::<Vec<_>>(),
            [100, 99, 98]
        );
    }

    #[test]
    fn reveal_filter_mismatch_clears_reveal_without_latching_error() {
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "reveal-mismatch".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected query"))).unwrap();
        let bounds = TimeBounds::new(1_000, 5_000).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 10);
        p.local = true;
        p.local_section = Some(0);
        let scope = Scope {
            local_section: Some(0),
            through_id: 10,
            start_ns: 1_000,
            end_ns: 5_001,
            filter: Filter {
                protocol: Some("TCP".into()),
                ..Filter::default()
            },
        };
        let target = ReplayPoint {
            time_ns: 2_000,
            packet_id: 5,
        };
        let filtered_row = Row {
            local_section: Some(0),
            packet_id: 4,
            time_ns: 1_800,
            linktype: 1,
            captured_len: 60,
            original_len: 60,
            protocol: "TCP".into(),
            summary: "tcp #4".into(),
            source_mac: None,
            destination_mac: None,
            source_ip: None,
            destination_ip: None,
            source_port: None,
            destination_port: None,
        };
        p.rows_scope = Some(scope.clone());
        p.local_reveal = Some(target);
        let req = Request::Rows {
            scope: scope.clone(),
            before_id: Some(6),
            limit: 128,
        };
        let page = crate::remote::range_view::Rows {
            snapshot: 10,
            rows: vec![filtered_row.clone()],
            next_before_id: None,
        };
        p.accept(
            Task::Reveal(scope.clone(), target, 6),
            &req,
            Data::Rows(page),
            Duration::from_millis(2),
        )
        .unwrap();
        assert!(p.error.is_none());
        assert!(p.local_reveal.is_none());
        assert_eq!(p.rows, vec![filtered_row]);
        assert_eq!(p.visible_page_scope.as_ref(), Some(&scope));
    }

    #[test]
    fn benign_cancel_and_transient_busy_do_not_latch_error_and_retry_recovers() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        assert!(is_benign_cancel_error("视窗查询已取消"));
        assert!(is_benign_cancel_error("query cancelled"));
        assert!(is_benign_cancel_error("track query canceled"));
        assert!(is_benign_cancel_error("SQLite 9: interrupted"));
        assert!(!is_benign_cancel_error("远端连接断开"));

        assert!(is_transient_busy_error("SQLite 5: database is locked"));
        assert!(is_transient_busy_error("SQLite 6: database table is locked"));
        assert!(is_transient_busy_error("database is locked"));
        assert!(is_transient_busy_error("database table is locked"));
        assert!(!is_transient_busy_error("远端连接断开"));

        let ctx = egui::Context::default();
        let mk_source = |session: &str| SourceId {
            host: "fixture".into(),
            profile: "远端",
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: session.into(),
            interface: "eth0".into(),
        };
        let bounds = TimeBounds::new(1_000, 2_000).unwrap();
        let scope = Scope {
            local_section: None,
            through_id: 10,
            start_ns: 1_000,
            end_ns: 2_001,
            filter: Filter::default(),
        };

        // 1. Benign cancel ignores error without clearing queued sibling tasks.
        let cancel_calls = Arc::new(AtomicUsize::new(0));
        let cancel_calls_rpc = Arc::clone(&cancel_calls);
        let cancel_rpc: Arc<
            dyn Fn(serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync,
        > = Arc::new(move |_| {
            cancel_calls_rpc.fetch_add(1, Ordering::AcqRel);
            Err("SQLite 9: interrupted".into())
        });
        let cancel_worker =
            RangeView::mock_with_capabilities(mk_source("benign-cancel"), cancel_rpc, true, true)
                .unwrap();
        let mut cancel_p = ViewportProvider::new(cancel_worker, bounds, 10);
        cancel_p.rows_scope = Some(scope.clone());
        cancel_p.queue.push_back(Task::Rows(scope.clone(), None));
        cancel_p.queue.push_back(Task::Rows(scope.clone(), Some(5)));
        let deadline = Instant::now() + Duration::from_secs(3);
        while !cancel_p.idle() && Instant::now() < deadline {
            cancel_p.poll(&ctx);
            assert!(
                cancel_p.error.is_none(),
                "benign cancel must not latch error: {:?}",
                cancel_p.error
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(cancel_p.idle());
        assert!(cancel_p.error.is_none());
        assert_eq!(
            cancel_calls.load(Ordering::Acquire),
            2,
            "benign cancel must not drop queued sibling tasks"
        );
        assert!(cancel_p.rows_scope.is_none());

        // 2. Transient SQLITE_BUSY retries with bounded backoff and recovers cleanly.
        let busy_calls = Arc::new(AtomicUsize::new(0));
        let busy_calls_rpc = Arc::clone(&busy_calls);
        let busy_rpc: Arc<
            dyn Fn(serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync,
        > = Arc::new(move |_| match busy_calls_rpc.fetch_add(1, Ordering::AcqRel) {
            0 | 1 => Err("SQLite 5: database is locked".into()),
            _ => Ok(serde_json::json!({
                "rows": [{
                    "packet_id": "10",
                    "time_ns": "1500",
                    "linktype": 1,
                    "captured_len": 2,
                    "original_len": 2,
                    "protocol": "UDP",
                    "summary": "recovered",
                    "source_mac": null,
                    "destination_mac": null,
                    "source_ip": null,
                    "destination_ip": null
                }],
                "next_before_id": null,
                "snapshot_last_id": "10"
            })),
        });
        let busy_worker =
            RangeView::mock_with_capabilities(mk_source("transient-busy"), busy_rpc, true, true)
                .unwrap();
        let mut p = ViewportProvider::new(busy_worker, bounds, 10);
        p.rows_scope = Some(scope.clone());
        p.queue.push_back(Task::Rows(scope.clone(), None));
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_retry = false;
        while (!p.idle() || p.transient_retry_after.is_some()) && Instant::now() < deadline {
            p.poll(&ctx);
            assert!(
                p.error.is_none(),
                "transient busy must retry instead of latching: {:?}",
                p.error
            );
            if p.transient_retry_count > 0 {
                saw_retry = true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(saw_retry, "expected transient retry count to increment");
        assert_eq!(busy_calls.load(Ordering::Acquire), 3);
        assert!(p.error.is_none());
        assert_eq!(p.transient_retry_count, 0);
        assert!(p.transient_retry_after.is_none());
        assert_eq!(p.rows.len(), 1);
        assert_eq!(p.rows[0].packet_id, 10);

        // 3. Exhausted transient retries latch error, and retry() clears & resumes.
        let fail_rpc: Arc<
            dyn Fn(serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync,
        > = Arc::new(|_| Err("SQLite 5: database is locked".into()));
        let fail_worker =
            RangeView::mock_with_capabilities(mk_source("retry-exhausted"), fail_rpc, true, true)
                .unwrap();
        let mut exhausted = ViewportProvider::new(fail_worker, bounds, 10);
        exhausted.transient_retry_count = MAX_TRANSIENT_RETRIES;
        exhausted.rows_scope = Some(scope.clone());
        exhausted.queue.push_back(Task::Rows(scope, None));
        let deadline = Instant::now() + Duration::from_secs(3);
        while exhausted.error.is_none() && Instant::now() < deadline {
            exhausted.poll(&ctx);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            exhausted
                .error
                .as_deref()
                .is_some_and(is_transient_busy_error),
            "exhausted retries must latch error: {:?}",
            exhausted.error
        );
        exhausted.retry();
        assert!(exhausted.error.is_none());
        assert_eq!(exhausted.transient_retry_count, 0);
        assert!(exhausted.transient_retry_after.is_none());
        assert!(exhausted.rows_scope.is_none());
        assert!(exhausted.viewport_scope.is_none());
    }

    #[test]
    fn benign_cancel_recovers_detail_replay_reveal_and_histogram_width_changes() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let ctx = egui::Context::default();
        let source = SourceId {
            host: "fixture".into(),
            profile: "远端",
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "cancel-recovery".into(),
            interface: "eth0".into(),
        };
        let bounds = TimeBounds::new(1_000, 2_000).unwrap();
        let scope = Scope {
            local_section: None,
            through_id: 10,
            start_ns: 1_000,
            end_ns: 2_001,
            filter: Filter::default(),
        };

        // 1. Task::Detail cancelled once on current snapshot re-queues and recovers automatically.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_rpc = Arc::clone(&calls);
        let detail_rpc: Arc<
            dyn Fn(serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync,
        > = Arc::new(move |_| match calls_rpc.fetch_add(1, Ordering::AcqRel) {
            0 => Err("SQLite 9: interrupted".into()),
            _ => Ok(serde_json::json!({
                "snapshot_last_id": "10",
                "row": {
                    "packet_id": "7",
                    "time_ns": "1500",
                    "linktype": 1,
                    "captured_len": 2,
                    "original_len": 2,
                    "protocol": "UDP",
                    "summary": "detail-ok",
                    "source_mac": null,
                    "destination_mac": null,
                    "source_ip": null,
                    "destination_ip": null
                },
                "raw_hex": "dead",
                "fields": [],
                "truncated_fields": false
            })),
        });
        let worker =
            RangeView::mock_with_capabilities(source, detail_rpc, true, true).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 10);
        p.selected = Some((10, 7));
        p.detail = None;
        p.queue.push_front(Task::Detail(None, 7, 10));
        let deadline = Instant::now() + Duration::from_secs(3);
        while p.detail.is_none() && Instant::now() < deadline {
            p.poll(&ctx);
            assert!(p.error.is_none(), "benign cancel must not latch error: {:?}", p.error);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(calls.load(Ordering::Acquire), 2);
        assert_eq!(p.detail.as_ref().map(|d| d.row.packet_id), Some(7));

        // 1b. Task::Detail cancelled for a mismatched snapshot clears `selected`.
        p.detail = None;
        p.selected = Some((9, 7));
        p.clear_cancelled_task_scope(&Task::Detail(None, 7, 9));
        assert!(p.selected.is_none());

        // 2. Task::ReplayRows cancelled clears `rows_scope` when not visible.
        p.rows_scope = Some(scope.clone());
        p.visible_page_scope = None;
        p.clear_cancelled_task_scope(&Task::ReplayRows(scope.clone(), None));
        assert!(p.rows_scope.is_none());

        // 3. Task::Reveal cancelled clears both `local_reveal` and `rows_scope`.
        let point = ReplayPoint {
            time_ns: 1_500,
            packet_id: 7,
        };
        p.local_reveal = Some(point);
        p.rows_scope = Some(scope.clone());
        p.visible_page_scope = None;
        p.clear_cancelled_task_scope(&Task::Reveal(scope.clone(), point, 8));
        assert!(p.local_reveal.is_none());
        assert!(p.rows_scope.is_none());

        // 4. Task::Histogram(Overview | Viewport) cancelled after a width-only change
        //    clears scope and width even when `ready_scope == scope`.
        let old_bins = TimelineProtocolBins {
            origin_ns: 1_000,
            start_ns: 1_000,
            end_ns: 2_001,
            width_ns: 500,
            bins: 2,
            protocols: Arc::from([("UDP".into(), vec![1, 1])]),
            wire_bytes: None,
        };
        p.overview = Some(old_bins.clone());
        p.overview_ready_scope = Some(scope.clone());
        p.overview_scope = Some(scope.clone());
        p.overview_width_ns = 100;
        let ov_buckets = ProtocolBuckets::new(scope.clone(), 100, true).unwrap();
        p.clear_cancelled_task_scope(&Task::Histogram(
            Chart::Overview,
            ov_buckets,
            scope.start_ns,
            100,
        ));
        assert!(p.overview_scope.is_none());
        assert_eq!(p.overview_width_ns, 0);

        p.viewport = Some(old_bins);
        p.viewport_ready_scope = Some(scope.clone());
        p.viewport_scope = Some(scope.clone());
        p.viewport_width_ns = 100;
        let vp_buckets = ProtocolBuckets::new(scope.clone(), 100, true).unwrap();
        p.clear_cancelled_task_scope(&Task::Histogram(
            Chart::Viewport,
            vp_buckets,
            scope.start_ns,
            100,
        ));
        assert!(p.viewport_scope.is_none());
        assert_eq!(p.viewport_width_ns, 0);
    }

    #[test]
    fn advance_remote_does_not_mutate_state_while_error_is_latched() {
        let generation = "00112233445566778899aabbccddeeff";
        let source = SourceId {
            host: "remote-host".into(),
            profile: "正式",
            profile_id: String::new(),
            generation: Some(generation.into()),
            started_ns: None,
            session: "remote-error-guard".into(),
            interface: "eth0".into(),
        };
        let worker = RangeView::mock_indexed(
            source,
            generation.into(),
            Arc::new(|_| Err("unexpected rpc".into())),
            crate::remote::range_view::IndexFeatures::default(),
        )
        .unwrap();
        let initial_bounds = TimeBounds::new(1_000_000_000, 2_000_000_000).unwrap();
        let section = crate::local_viewport::Section::remote(initial_bounds, 10);
        let mut p = ViewportProvider::new_local(worker, vec![section].into(), 10).unwrap();
        let initial_frame_bounds = p.frame.bounds;

        p.error = Some("remote connection lost".into());
        let newer_bounds = TimeBounds::new(1_000_000_000, 5_000_000_000).unwrap();
        assert!(
            !p.advance_remote(newer_bounds, 25, true, None).unwrap(),
            "advance_remote must be a no-op while latched in error"
        );
        assert_eq!(p.through_id, 10);
        assert_eq!(p.bounds, initial_bounds);
        assert_eq!(p.frame.bounds, initial_frame_bounds);
        assert!(!p.active_stopped);

        // Once retry() clears the error, advance_remote resumes advancing cleanly.
        p.retry();
        assert!(p.error.is_none());
        assert!(p.advance_remote(newer_bounds, 25, true, None).unwrap());
        assert_eq!(p.through_id, 25);
        assert_eq!(p.bounds, newer_bounds);
        assert!(p.active_stopped);
    }

    #[test]
    fn live_tail_overlay_fills_historical_pan_gap_and_respects_unsupported_filter() {
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "pan-gap-overlay".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected query"))).unwrap();
        let bounds = TimeBounds::new(100, 200).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 10);
        p.local = true;
        p.local_section = Some(0);
        let mk_tail = |id: u64, time_ns: u64, protocol: &str| LiveTailRow {
            packet_id: id,
            time_ns,
            local_section: 0,
            protocol: protocol.into(),
            linktype: 1,
            captured_len: 60,
            original_len: 60,
            summary: String::new(),
            source_mac: None,
            destination_mac: None,
            source_ip: Some("10.0.0.1".into()),
            destination_ip: Some("10.0.0.2".into()),
            source_port: Some(1234),
            destination_port: Some(443),
            l7_badge: None,
            smart_tag: None,
            severity: 0,
        };
        // Packets 1..=2 sit inside the historical [100, 120) bins; packets 6..=10 sit in [120, 200).
        p.live_tail.push_batch(&[
            mk_tail(1, 105, "TCP"),
            mk_tail(2, 115, "TCP"),
            mk_tail(6, 125, "TCP"),
            mk_tail(7, 145, "UDP"),
            mk_tail(8, 165, "TCP"),
            mk_tail(10, 185, "UDP"),
        ]);
        // Returning from a historical pan: bins cover [100, 120) while viewport_through_id == through_id (10).
        let historical_bins = TimelineProtocolBins {
            origin_ns: 100,
            start_ns: 100,
            end_ns: 120,
            width_ns: 10,
            bins: 2,
            protocols: Arc::from([("TCP".into(), vec![1, 1])]),
            wire_bytes: None,
        };
        let filled = p
            .live_tail_histogram_overlay_until(&historical_bins, 10, Some(200), None)
            .expect("historical pan gap must be filled from live_tail");
        assert_eq!((filled.start_ns, filled.end_ns, filled.bins), (100, 200, 10));
        // Bins 0..2 retain the exact base counts [1, 1] (no double-count of packets 1 & 2);
        // bins 2..10 are populated with packets 6, 7, 8, 10 instead of zeros.
        let tcp = &filled
            .protocols
            .iter()
            .find(|(name, _)| name == "TCP")
            .unwrap()
            .1;
        let udp = &filled
            .protocols
            .iter()
            .find(|(name, _)| name == "UDP")
            .unwrap()
            .1;
        assert_eq!(tcp.as_slice(), &[1, 1, 1, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(udp.as_slice(), &[0, 0, 0, 0, 1, 0, 0, 0, 1, 0]);

        // Unsupported live-tail filter must NOT zero-stretch bins across horizon_ns.
        let unsupported_filter = {
            use crate::source::{
                packet_filter::{FilterCondition, FilterMode, FilterPredicate, FilterRelation},
                Address, AddressDirection, AddressMatcher,
            };
            PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::IsNot,
                    predicate: FilterPredicate::Address {
                        direction: AddressDirection::Either,
                        matcher: AddressMatcher::Exact(Address::Ip("10.0.0.1".parse().unwrap())),
                    },
                }],
            )
            .unwrap()
        };
        assert!(!live_tail_filter_supported(&unsupported_filter));
        assert!(p
            .live_tail_histogram_overlay_until(
                &historical_bins,
                10,
                Some(200),
                Some(&unsupported_filter),
            )
            .is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_tail_overlay_includes_pending_active_and_live_scroll_keeps_inflight_viewport() {
        use protocol_analyzer_core::{FileCaptureStream, ObservedFrame, SourceMetadata};
        use std::io::Write;
        use std::time::{SystemTime, UNIX_EPOCH};

        let fixture = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "pa-vp-live-follow-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let mut all_frames: Vec<ObservedFrame> = Vec::new();
        let mut stream = FileCaptureStream::new(std::io::Cursor::new(fixture.as_slice())).unwrap();
        while let Some(frame) = stream.next_frame().unwrap() {
            all_frames.push(frame);
        }
        assert!(all_frames.len() >= 2);

        let rec_path = root.join("live-follow.pcapng");
        {
            let mut f = std::fs::File::create(&rec_path).unwrap();
            f.write_all(fixture).unwrap();
            f.sync_all().unwrap();
        }
        let writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&rec_path)
            .unwrap();
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "live-follow-keep-inflight".into(),
            interface: "en0".into(),
        };
        let (active_rec, mut index) = crate::local_viewport::ActiveRecording::prepare_for_test(
            &rec_path,
            writer,
            source,
            SourceMetadata {
                backend: "test".into(),
                interface: Some("en0".into()),
                clock: None,
            },
        )
        .unwrap();

        let tail = |i: usize| {
            crate::live_tail::extract_live_tail_row(i as u64 + 1, &all_frames[i].observation)
                .unwrap()
        };
        let prefix_1 = index.commit(vec![all_frames[0].clone()]).unwrap();
        let window_1 = crate::local_viewport::ActiveWindow::new(prefix_1)
            .unwrap()
            .with_tail_rows(Arc::from([tail(0)]));
        let worker = RangeView::local_active(Arc::clone(&active_rec), window_1.clone()).unwrap();
        let mut p = ViewportProvider::new_active(worker, window_1).unwrap();

        // 1. Committed rows waiting in pending_active are visible immediately in live_tail overlay.
        let prefix_2 = index.commit(vec![all_frames[1].clone()]).unwrap();
        let tail_1 = tail(1);
        let window_2 = crate::local_viewport::ActiveWindow::new(prefix_2)
            .unwrap()
            .with_tail_rows(Arc::from([tail_1.clone()]));
        let base_ns = i128::from(tail(0).time_ns);
        let base_bins = TimelineProtocolBins {
            origin_ns: base_ns,
            start_ns: base_ns,
            end_ns: base_ns + 1,
            width_ns: 1_000_000_000,
            bins: 1,
            protocols: Arc::from([(tail(0).protocol.clone(), vec![1])]),
            wire_bytes: None,
        };
        p.live_tail.push_batch(&[tail_1.clone()]);
        p.pending_active = Some(window_2);
        assert_eq!(p.through_id, 1);
        assert_eq!(p.live_tail_visible_through_id(), 2);
        let overlaid = p
            .live_tail_histogram_overlay_until(&base_bins, 1, None, None)
            .expect("pending_active frame must appear immediately in live_tail overlay");
        let overlaid_total: usize = overlaid
            .protocols
            .iter()
            .flat_map(|(_, counts)| counts)
            .sum();
        assert_eq!(overlaid_total, 2);
        p.pending_active = None;

        // 2. Live-follow scroll with same filter & viewport_width does NOT cancel in-flight Chart::Viewport.
        p.bounds = TimeBounds::new(1_000_000_000, 61_000_000_000).unwrap();
        p.sync_scopes((10.0, 40.0), None, Filter::default())
            .unwrap();
        let initial_scope = p.viewport_scope.clone().unwrap();
        let initial_width = p.viewport_width_ns;
        let inflight_req = Request::ProtocolBuckets {
            scope: initial_scope.clone(),
            width_ns: initial_width,
            after_id: None,
        };
        let inflight_bins = ProtocolBuckets::new(initial_scope.clone(), initial_width, true).unwrap();
        p.queue.clear();
        p.inflight = Some(Flight {
            generation: 42,
            started: Instant::now(),
            items: vec![(
                inflight_req,
                Task::Histogram(
                    Chart::Viewport,
                    inflight_bins,
                    initial_scope.start_ns,
                    initial_width,
                ),
            )],
        });

        // Shift live-follow window by 2s (same 30s span -> same viewport_width, same filter):
        // in-flight Chart::Viewport must NOT be cancelled; replacement is queued instead.
        p.sync_scopes((12.0, 42.0), None, Filter::default())
            .unwrap();
        assert_eq!(
            p.inflight.as_ref().map(|f| f.generation),
            Some(42),
            "live-follow drift with same filter & width must not cancel in-flight Chart::Viewport"
        );
        assert!(p
            .queue
            .iter()
            .any(|t| matches!(t, Task::Histogram(Chart::Viewport, ..))));

        // Zoom change (different viewport_width) DOES cancel in-flight Chart::Viewport.
        p.sync_scopes((12.0, 22.0), None, Filter::default())
            .unwrap();
        assert!(
            p.inflight.is_none(),
            "zoom change must cancel stale in-flight Chart::Viewport"
        );

        // Filter change ALSO cancels in-flight Chart::Viewport.
        let zoom_scope = p.viewport_scope.clone().unwrap();
        let zoom_width = p.viewport_width_ns;
        let zoom_req = Request::ProtocolBuckets {
            scope: zoom_scope.clone(),
            width_ns: zoom_width,
            after_id: None,
        };
        let zoom_bins = ProtocolBuckets::new(zoom_scope.clone(), zoom_width, true).unwrap();
        p.queue.clear();
        p.inflight = Some(Flight {
            generation: 43,
            started: Instant::now(),
            items: vec![(
                zoom_req,
                Task::Histogram(Chart::Viewport, zoom_bins, zoom_scope.start_ns, zoom_width),
            )],
        });
        let tcp_filter = Filter {
            protocol: Some("TCP".into()),
            ..Filter::default()
        };
        p.sync_scopes((12.0, 22.0), None, tcp_filter).unwrap();
        assert!(
            p.inflight.is_none(),
            "filter change must cancel stale in-flight Chart::Viewport"
        );

        p.join_local_worker();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn aligned_timeline_grid_matches_sync_scopes_with_replay_identically() {
        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "aligned-grid-identity".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected query"))).unwrap();
        let bounds = TimeBounds::new(1_000_000_000, 61_250_000_000).unwrap();
        let mut p = ViewportProvider::new(worker, bounds, 500);
        p.local = true;
        p.local_section = Some(0);

        let verify = |p: &mut ViewportProvider,
                      view: (f64, f64),
                      replay: Option<(i128, Option<ReplayPoint>)>| {
            p.sync_scopes_with_replay(view, None, Filter::default(), replay, false)
                .unwrap();
            let scope = p.viewport_scope.as_ref().expect("viewport_scope installed");
            let width_ns = p.viewport_width_ns;
            let expected_bins = ((scope.end_ns - scope.start_ns - 1) / width_ns + 1) as usize;
            let (grid, edges_ns) = p
                .aligned_timeline_grid(view)
                .expect("aligned_timeline_grid must succeed");
            assert_eq!(edges_ns.first().copied(), Some(scope.start_ns));
            assert_eq!(edges_ns.len(), expected_bins + 1);
            assert_eq!(grid.bins, expected_bins);
            for pair in edges_ns.windows(2) {
                assert_eq!(pair[1] - pair[0], width_ns);
            }
            let origin_ns = i128::from(p.bounds.first_ns);
            assert_eq!(grid.start, (scope.start_ns - origin_ns) as f64 / 1e9);
            assert_eq!(grid.step, width_ns as f64 / 1e9);
            let topo_view = protocol_analyzer_paged_history::topology::View {
                interval: (scope.start_ns, scope.end_ns),
                edges_ns,
                through: None,
                focus: None,
                rank: Default::default(),
                mode: Default::default(),
                cards: [8, 8],
                search: String::new(),
                page: 0,
            };
            assert!(topo_view.validate().is_ok());
        };

        // 1. Static recording across full duration and arbitrary zoomed sub-ranges.
        for view in [(0.0, 60.25), (3.17, 18.93), (12.004, 12.456)] {
            verify(&mut p, view, None);
        }

        // 2. Replay limit active: clipped bin count and start/step match identically.
        verify(&mut p, (3.17, 18.93), Some((11_500_000_000, None)));

        // 3. Live appending (`stride = width_ns * 4` snapping active).
        let live_source = SourceId {
            host: "remote-host".into(),
            profile: "正式",
            profile_id: String::new(),
            generation: Some("gen-live-grid".into()),
            started_ns: None,
            session: "aligned-grid-live".into(),
            interface: "eth0".into(),
        };
        let live_worker = RangeView::mock_indexed(
            live_source,
            "gen-live-grid".into(),
            Arc::new(|_| Err("unexpected rpc".into())),
            crate::remote::range_view::IndexFeatures::default(),
        )
        .unwrap();
        let live_section = crate::local_viewport::Section::remote(bounds, 500);
        let mut live_p =
            ViewportProvider::new_local(live_worker, vec![live_section].into(), 500).unwrap();
        assert!(live_p.is_appending());
        for view in [(30.15, 60.15), (45.33, 60.33), (0.0, 60.25)] {
            verify(&mut live_p, view, None);
        }
    }
}
