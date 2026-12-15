use super::*;

const RULER_HEIGHT: f32 = 20.0;
const RULER_BOUNDS_MIN_GAP: f32 = 7.0;
const RULER_LABEL_GAP: f32 = 16.0;
pub(super) const TRACK_ROW_HEIGHT: f32 = 42.0;
const MIN_TRACK_GUTTER: f32 = 84.0;
const TRACK_LABEL_INSET: f32 = 6.0;
const CHART_EDGE: Color32 = theme::HAIRLINE;
pub(super) const TIMELINE_HOVER_TIME_KEY: &str = "timeline-hover-time";
const TIMELINE_HOVER_SOURCE_RECT_KEY: &str = "timeline-hover-source-rect";
pub(super) const TIMELINE_JUMP_FRAME_KEY: &str = "timeline-jump-frame";
pub(super) const TIMELINE_MAGNETIC_LIVE_READY_KEY: &str = "timeline-magnetic-live-ready";

/// Shared y-axis quantity for every packet-rate view. Keep the selection in
/// egui context data so overview, detail, topology sparks and the multi-track
/// panel can read the same mode without keeping duplicate widget state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum TimelineMetric {
    #[default]
    PacketsPerSecond,
    BytesPerSecond,
}

const TIMELINE_METRIC_ID: &str = "workbench-timeline-metric";

pub(super) fn timeline_metric(ctx: &egui::Context) -> TimelineMetric {
    match ctx.data(|data| data.get_temp::<u8>(egui::Id::new(TIMELINE_METRIC_ID))) {
        Some(1) => TimelineMetric::BytesPerSecond,
        _ => TimelineMetric::PacketsPerSecond,
    }
}

pub(super) fn set_timeline_metric(ctx: &egui::Context, metric: TimelineMetric) {
    let value = u8::from(metric == TimelineMetric::BytesPerSecond);
    ctx.data_mut(|data| data.insert_temp(egui::Id::new(TIMELINE_METRIC_ID), value));
}

struct HoverBinGridCache {
    generation: u64,
    section: u32,
    revision: source::DataRevision,
    filter_hash: u64,
    grid: plot_ui::StableGrid,
    protocols: Vec<(String, Vec<usize>)>,
}

fn timeline_filter_hash(filter: &source::packet_filter::PacketFilterSet) -> u64 {
    if filter.is_empty() {
        return 0;
    }
    use std::fmt::Write;
    use std::hash::Hasher;
    struct HashWriter(std::collections::hash_map::DefaultHasher);
    impl Write for HashWriter {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0.write(s.as_bytes());
            Ok(())
        }
    }
    let mut writer = HashWriter(std::collections::hash_map::DefaultHasher::new());
    let _ = write!(writer, "{filter:?}");
    writer.0.finish().max(1)
}

fn set_shared_hover_time(
    ctx: &egui::Context,
    time: f64,
    source_rect: Rect,
    request_sync_repaint: bool,
) {
    let time_id = egui::Id::new(TIMELINE_HOVER_TIME_KEY);
    let rect_id = egui::Id::new(TIMELINE_HOVER_SOURCE_RECT_KEY);
    let changed = ctx.data_mut(|data| {
        let prev = data.get_temp::<Option<f64>>(time_id).flatten();
        data.insert_temp(time_id, Some(time));
        data.insert_temp(rect_id, Some(source_rect));
        prev != Some(time)
    });
    if request_sync_repaint && changed {
        ctx.request_repaint();
    }
}

fn shared_hover_time(ctx: &egui::Context) -> Option<f64> {
    let time_id = egui::Id::new(TIMELINE_HOVER_TIME_KEY);
    let rect_id = egui::Id::new(TIMELINE_HOVER_SOURCE_RECT_KEY);
    let (time, source_rect) = ctx.data(|data| {
        (
            data.get_temp::<Option<f64>>(time_id).flatten(),
            data.get_temp::<Option<Rect>>(rect_id).flatten(),
        )
    });
    let time = time?;
    if let Some(rect) = source_rect {
        let still_inside = ctx.input(|input| {
            !input.pointer.primary_down()
                && input
                    .pointer
                    .hover_pos()
                    .is_some_and(|p| rect.contains(p) && p.x < rect.right())
        });
        if !still_inside {
            ctx.data_mut(|data| {
                data.insert_temp(time_id, None::<f64>);
                data.insert_temp(rect_id, None::<Rect>);
            });
            return None;
        }
    }
    Some(time)
}

fn paint_synced_crosshair(
    painter: &egui::Painter,
    rect: Rect,
    range: (f64, f64),
    time: f64,
    ppp: f32,
    draw_dot: bool,
) {
    if let Some(x) = guide_x(rect, range, time, ppp) {
        painter.vline(
            x,
            rect.y_range(),
            Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 130)),
        );
        if draw_dot {
            painter.circle_filled(
                Pos2::new(x, rect.top() + 2.5),
                2.2,
                theme::with_alpha(theme::ACCENT, 190),
            );
        }
    }
}

pub(super) fn byte_mode(ctx:&egui::Context)->bool {
    timeline_metric(ctx) == TimelineMetric::BytesPerSecond
}

pub(super) fn volume(mut value:f64)->String {
    let mut unit="B";
    for suffix in ["kB","MB","GB","TB"] {
        if value < 1000.0 { break }
        unit=suffix;
        value/=1000.0;
    }
    if value>=100.0 || value.fract()==0.0 {format!("{value:.0} {unit}")} else {format!("{value:.1} {unit}")}
}

fn format_hud_rate_pill(lang: crate::i18n::Language, rate: f64, bytes: bool) -> String {
    if bytes {
        return format!(
            "{}{}",
            volume(rate.max(0.0)),
            crate::i18n::t(lang, "/s", "/秒")
        );
    }
    let unit = crate::i18n::t(lang, "pkt/s", "包/秒");
    if !rate.is_finite() || rate <= 0.0 {
        format!("0 {unit}")
    } else if rate < 10.0 {
        format!("{rate:.1} {unit}")
    } else {
        format!("{} {unit}", theme::grouped_u64(rate.round() as u64))
    }
}

fn track_edge() -> Color32 {
    theme::with_alpha(theme::HAIRLINE, 165)
}
const SELECTION_ALPHA: u8 = 72;

/// A complete, evenly spaced protocol histogram from one immutable snapshot.
/// Absolute timestamps remain integral until the origin is subtracted; this
/// avoids losing subsecond precision on modern Unix timestamps.
#[derive(Clone)]
pub(super) struct TimelineProtocolBins {
    pub origin_ns: i128,
    pub start_ns: i128,
    /// Last committed instant plus one nanosecond. A final bin may be partial.
    pub end_ns: i128,
    pub width_ns: i128,
    pub bins: usize,
    pub protocols: std::sync::Arc<[(String, Vec<usize>)]>,
    pub wire_bytes: Option<std::sync::Arc<[(String, Vec<usize>)]>>,
}

impl TimelineProtocolBins {
    fn series(&self,bytes:bool) -> Option<&std::sync::Arc<[(String, Vec<usize>)]>> {
        if bytes { self.wire_bytes.as_ref() } else { Some(&self.protocols) }
    }
}

/// The controller installs this only around the shared remote timeline pass.
/// Times in `bounds` and `latest` are seconds relative to `origin_ns`.
/// Reuse this value across passes and replace it when the source changes.
#[derive(Clone)]
pub(super) struct RemoteTimelineFrame {
    pub origin_ns: i128,
    pub bounds: (f64, f64),
    pub latest: Option<f64>,
    pub is_local_paged: bool,
    pub overview: Option<TimelineProtocolBins>,
    pub detail: Option<TimelineProtocolBins>,
    pub context_buckets: Option<TimelineProtocolBins>,
    pub overview_geometry: std::sync::Arc<std::sync::Mutex<TimelineProtocolGeometry>>,
    pub detail_geometry: std::sync::Arc<std::sync::Mutex<TimelineProtocolGeometry>>,
    context_geometry: std::sync::Arc<std::sync::Mutex<TimelineProtocolGeometry>>,
}

impl RemoteTimelineFrame {
    pub(super) fn new(origin_ns: i128, bounds: (f64, f64), latest: Option<f64>) -> Self {
        Self {
            origin_ns,
            bounds,
            latest,
            is_local_paged: false,
            overview: None,
            detail: None,
            context_buckets: None,
            overview_geometry: Default::default(),
            detail_geometry: Default::default(),
            context_geometry: Default::default(),
        }
    }
}

const CONTENT_CLICK_TOLERANCE: f64 = 12.0;

fn timeline_local_nearest(
    rect: Rect,
    x: f32,
    range: (f64, f64),
    origin_ns: i128,
) -> Option<crate::local_viewport::LocalNearest> {
    if !x.is_finite() || !rect.x_range().contains(x) || rect.width() <= 0.0 || range.1 <= range.0 {
        return None;
    }
    let target = if x == rect.right() {
        range.1
    } else {
        Analyzer::x_time(rect, x, range)
    };
    let tolerance =
        (range.1 - range.0) * CONTENT_CLICK_TOLERANCE / f64::from(rect.width().max(1.0));
    let min = ((target - tolerance).max(range.0) * 1e9).next_down().ceil();
    let max = ((target + tolerance).min(range.1) * 1e9).next_up().floor();
    Some(crate::local_viewport::LocalNearest {
        target_ns: capture_clock::relative_ns(Some(origin_ns), target)?,
        min_ns: origin_ns.checked_add(min as i128)?,
        max_ns: origin_ns.checked_add(max as i128)?,
    })
}

/// Set before drawing both shared axes; clear before any local timeline pass.
pub(super) fn set_remote_timeline_frame(ctx: &egui::Context, frame: Option<RemoteTimelineFrame>) {
    ctx.data_mut(|data| data.insert_temp(egui::Id::new("shared-remote-timeline"), frame));
}

pub(super) fn remote_timeline_frame(ctx: &egui::Context) -> Option<RemoteTimelineFrame> {
    ctx.data(|data| {
        data.get_temp::<Option<RemoteTimelineFrame>>(egui::Id::new("shared-remote-timeline"))
    })
    .flatten()
}

/// Own one instance per source and per chart (overview/detail). Source changes
/// must replace this cache. Only complete histogram responses belong here;
/// pending or partial responses should retain their explicit UI state.
#[derive(Default)]
pub(super) struct TimelineProtocolGeometry {
    key: Option<(i128, i128, usize, u64, u32, u32, u32, u8, bool, u32)>,
    protocols: Option<std::sync::Arc<[(String, Vec<usize>)]>>,
    cached_order: Option<(std::time::Instant, [usize; 7])>,
    geometry: plot_ui::PlacedPlot,
}

impl TimelineProtocolGeometry {
    /// Paint with the exact density renderer and physical-pixel placement used
    /// by local charts. `range` is in seconds relative to `origin_ns`.
    pub(super) fn paint(
        &mut self,
        ui: &egui::Ui,
        rect: Rect,
        range: (f64, f64),
        data: &TimelineProtocolBins,
        chart_style: ChartStyle,
        overview: bool,
    ) -> Result<(), &'static str> {
        self.paint_layer(ui, rect, range, data, chart_style, overview, false)
    }

    fn paint_layer(
        &mut self,
        ui: &egui::Ui,
        rect: Rect,
        range: (f64, f64),
        data: &TimelineProtocolBins,
        chart_style: ChartStyle,
        overview: bool,
        context: bool,
    ) -> Result<(), &'static str> {
        let lang = crate::i18n::current(ui.ctx());
        let bytes = byte_mode(ui.ctx());
        let series = data.series(bytes).ok_or(crate::i18n::t(
            lang,
            "Byte metrics are unavailable for this source",
            "当前来源未提供字节统计",
        ))?;
        let overflow_err = crate::i18n::t(lang, "Time range overflow", "时间范围溢出");
        let offset = data.start_ns.checked_sub(data.origin_ns).ok_or(overflow_err)?;
        let grid_end = data
            .width_ns
            .checked_mul(data.bins as i128)
            .and_then(|span| data.start_ns.checked_add(span))
            .ok_or(overflow_err)?;
        if data.width_ns <= 0
            || data.end_ns <= data.start_ns
            || data.end_ns > grid_end
            || data.bins == 0
            || data.bins > 256
            || series
                .iter()
                .any(|(_, counts)| counts.len() != data.bins)
            || !range.0.is_finite()
            || !range.1.is_finite()
            || range.1 <= range.0
            || rect.width() <= 0.0
            || rect.height() <= 0.0
        {
            return Err(crate::i18n::t(
                lang,
                "Invalid time bucket or viewport",
                "时间桶或视窗无效",
            ));
        }
        let step = data.width_ns as f64 / 1e9;
        let span = plot_ui::chart_span(range);
        let ppp = ui.ctx().pixels_per_point().max(0.1);
        let style = if overview {
            0
        } else {
            match chart_style {
                ChartStyle::Bars => 0,
                ChartStyle::Line => 1,
                ChartStyle::Smooth => 2,
            }
        };
        let start = offset as f64 / 1e9;
        let last = data
            .end_ns
            .checked_sub(1)
            .and_then(|t| t.checked_sub(data.origin_ns))
            .ok_or(overflow_err)? as f64
            / 1e9;
        let grid = plot_ui::StableGrid {
            start,
            step,
            bins: data.bins,
        };
        let tail_seconds = plot_ui::partial_tail_bin(grid, last);
        let tail_quant = plot_ui::tail_bin_quant(step, tail_seconds);
        let key = (
            data.width_ns,
            offset,
            data.bins,
            span.to_bits(),
            rect.width().to_bits(),
            rect.height().to_bits(),
            ppp.to_bits(),
            style | if bytes { 0x80 } else { 0 },
            context,
            tail_quant,
        );
        let changed = self.key != Some(key)
            || self.protocols.as_ref().is_none_or(|old| {
                !std::sync::Arc::ptr_eq(old, series) && old != series
            });
        if changed {
            let classes = plot_ui::bucket_bins(series.iter().cloned(), data.bins);
            let now = std::time::Instant::now();
            let order = match self.cached_order {
                Some((at, cached)) if now.duration_since(at) < std::time::Duration::from_secs(3) => {
                    cached
                }
                _ => {
                    let fresh = plot_ui::protocol_order(&classes);
                    self.cached_order = Some((now, fresh));
                    fresh
                }
            };
            let mut shape = plot_ui::metric_shape_with_tail(
                &classes,
                order,
                (step / span) as f32 * rect.width(),
                rect.height(),
                ppp,
                style,
                step,
                bytes,
                tail_seconds,
            );
            if context {
                plot_ui::tint_context_shape(&mut shape);
            }
            self.geometry.set(shape);
            self.key = Some(key);
            self.protocols = Some(series.clone());
        }
        let x = rect.left() + ((start - range.0) / span) as f32 * rect.width();
        // The last grid cell is wider than the evidence at startup and in
        // replay. No protocol silhouette or zero line may extend beyond it.
        let right = plot_ui::latest_pixel_edge(rect, range, last, ppp);
        let clip = Rect::from_min_max(
            rect.min,
            Pos2::new(right, rect.bottom()),
        ).intersect(ui.clip_rect());
        if clip.is_positive() && right > x {
            let shape = self.geometry.at(x, rect.top(), ppp);
            ui.painter().with_clip_rect(clip).add(shape);
        }
        Ok(())
    }
}

fn plot_hairline(pixels_per_point: f32, color: Color32) -> Stroke {
    Stroke::new(1.0 / pixels_per_point.max(0.1), color)
}

pub(super) fn detail_navigation_input(
    ui: &egui::Ui,
    response: &egui::Response,
    chart: Rect,
    plain_wheel: bool,
) -> Option<DetailGesture> {
    if chart.width() <= 0.0 {
        return None;
    }
    let dragging = response.dragged_by(egui::PointerButton::Middle)
        || response.dragged_by(egui::PointerButton::Secondary);
    let started = response.drag_started_by(egui::PointerButton::Middle)
        || response.drag_started_by(egui::PointerButton::Secondary);
    let released = response.drag_stopped_by(egui::PointerButton::Middle)
        || response.drag_stopped_by(egui::PointerButton::Secondary);
    if dragging || started || released {
        let start_x = started
            .then(|| ui.input(|i| i.pointer.press_origin().map(|p| p.x)))
            .flatten();
        return Some(DetailGesture::Drag {
            owner: response.id,
            start_x,
            x: response.interact_pointer_pos().map(|p| p.x),
            width: chart.width(),
            released,
        });
    }
    ui.input(|input| {
        let pointer = input.pointer.hover_pos()?;
        if !response.hovered() || !response.rect.contains(pointer) || input.pointer.primary_down() {
            return None;
        }
        let fraction = f64::from((pointer.x - chart.left()) / chart.width()).clamp(0.0, 1.0);
        let pinch = input
            .events
            .iter()
            .filter_map(|event| match event {
                egui::Event::Zoom(factor) if factor.is_finite() && *factor > 0.0 => {
                    Some(f64::from(*factor))
                }
                _ => None,
            })
            .product::<f64>();
        // Point deltas include the platform's trackpad momentum. egui's
        // scroll-area smoothing can queue part of a large point delta past a
        // direction change, so use each delivered delta directly on the chart.
        let scroll = input.raw_scroll_delta;
        if pinch != 1.0 {
            Some(DetailGesture::Zoom {
                fraction,
                factor: 1.0 / pinch,
            })
        } else if scroll.y != 0.0
            && scroll.y.abs() > scroll.x.abs() * 1.35
            && (plain_wheel || input.modifiers.command || input.modifiers.ctrl)
        {
            Some(DetailGesture::Zoom {
                fraction,
                factor: (-f64::from(scroll.y) * 0.008).exp(),
            })
        } else if scroll.x != 0.0 && scroll.y.abs() <= scroll.x.abs() * 1.35 {
            Some(DetailGesture::Pan {
                fraction: -f64::from(scroll.x / chart.width()),
            })
        } else {
            None
        }
    })
}

#[derive(Clone, Copy, Default)]
pub(super) struct LaneOverlays<'a> {
    pub guides: Option<(f64, f64)>,
    pub follow_end: Option<f64>,
    pub support_start: f64,
    pub clock_origin: Option<i128>,
    pub preparing: bool,
    pub has_expander: bool,
    pub pinned_status_bar: bool,
    pub tooltip: Option<&'a str>,
}

fn bin_clock_caption_localized(
    lang: crate::i18n::Language,
    origin: Option<i128>,
    start: f64,
    end: f64,
) -> String {
    capture_clock::range_labels(origin, (start, end), 9, true).map_or_else(
        || crate::i18n::t(lang, "Capture time unknown", "采集时间未知").into(),
        |(a, b)| format!("{a} —\n{b}"),
    )
}

#[cfg(test)]
fn bin_clock_caption(origin: Option<i128>, start: f64, end: f64) -> String {
    bin_clock_caption_localized(crate::i18n::Language::ZhCn, origin, start, end)
}

fn chart_hover_time_localized(
    lang: crate::i18n::Language,
    time: f64,
    plotted_bounds: Option<(f64, f64)>,
    seconds_per_pixel: f64,
) -> Result<f64, &'static str> {
    let (first, last) = plotted_bounds
        .filter(|(first, last)| first <= last)
        .ok_or(crate::i18n::t(
            lang,
            "No timestamped packets in this section yet",
            "当前采集段暂无带时标的报文",
        ))?;
    // A snapped drawing pixel can straddle the first or last timestamp.
    if time < first && first - time >= seconds_per_pixel {
        Err(crate::i18n::t(
            lang,
            "Before first timestamped packet",
            "首条有时标报文之前",
        ))
    } else if time > last && time - last >= seconds_per_pixel {
        Err(crate::i18n::t(
            lang,
            "After last visible packet",
            "末条已显示报文之后",
        ))
    } else {
        Ok(time.clamp(first, last))
    }
}

#[cfg(test)]
fn chart_hover_time(
    time: f64,
    plotted_bounds: Option<(f64, f64)>,
    seconds_per_pixel: f64,
) -> Result<f64, &'static str> {
    chart_hover_time_localized(
        crate::i18n::Language::ZhCn,
        time,
        plotted_bounds,
        seconds_per_pixel,
    )
}

fn paint_guides(
    painter: &egui::Painter,
    rect: Rect,
    range: (f64, f64),
    (start, end): (f64, f64),
    ppp: f32,
) {
    for time in [start, end] {
        if let Some(x) = guide_x(rect, range, time, ppp) {
            painter.vline(
                x,
                rect.y_range(),
                Stroke::new(1.0_f32, with_alpha(TIME_SELECTION, 160)),
            );
        }
    }
}

fn guide_x(rect: Rect, range: (f64, f64), time: f64, ppp: f32) -> Option<f32> {
    (time.is_finite() && time >= range.0 && time <= range.1).then(|| {
        let fraction = ((time - range.0) / (range.1 - range.0).max(1e-9)) as f32;
        pixel_edge(rect.left() + fraction * rect.width(), ppp.max(0.1))
    })
}

// Stable identity accents are separate from the packet-protocol palette.
fn app_accent(key: &Option<source::AppKey>) -> Color32 {
    let Some(key) = key else {
        return Color32::from_rgb(83, 97, 112);
    };
    const COLORS: [Color32; 8] = [
        Color32::from_rgb(38, 91, 148),
        Color32::from_rgb(30, 114, 112),
        Color32::from_rgb(77, 90, 157),
        Color32::from_rgb(64, 113, 91),
        Color32::from_rgb(103, 78, 143),
        Color32::from_rgb(43, 106, 138),
        Color32::from_rgb(76, 95, 122),
        Color32::from_rgb(58, 112, 132),
    ];
    let mut hash = 0xcbf29ce484222325u64;
    let pid = key.pid.unwrap_or_default().to_le_bytes();
    for byte in key
        .name
        .as_deref()
        .unwrap_or("")
        .bytes()
        .chain(pid)
        .chain([u8::from(key.effective), u8::from(key.pid.is_some())])
    {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3);
    }
    COLORS[hash as usize % COLORS.len()]
}

#[derive(Debug)]
enum CompactTrackLabel<'a> {
    Borrowed(&'a str),
    Cached(std::sync::Arc<str>),
}

impl std::ops::Deref for CompactTrackLabel<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            Self::Borrowed(text) => text,
            Self::Cached(text) => text,
        }
    }
}

impl PartialEq<str> for CompactTrackLabel<'_> {
    fn eq(&self, other: &str) -> bool {
        &**self == other
    }
}

impl PartialEq<&str> for CompactTrackLabel<'_> {
    fn eq(&self, other: &&str) -> bool {
        &**self == *other
    }
}

impl PartialEq for CompactTrackLabel<'_> {
    fn eq(&self, other: &Self) -> bool {
        &**self == &**other
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct CompactLabelKey {
    name_hash: u64,
    name_len: usize,
    width_bits: u32,
    font_size_bits: u32,
    family_hash: u64,
    ppp_bits: u32,
}

struct CompactLabelEntry {
    original: Box<str>,
    compacted: Option<std::sync::Arc<str>>,
}

fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for &byte in bytes {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3);
    }
    hash
}

fn font_family_hash(family: &egui::FontFamily) -> u64 {
    match family {
        egui::FontFamily::Proportional => 1,
        egui::FontFamily::Monospace => 2,
        egui::FontFamily::Name(name) => fnv1a_bytes(name.as_bytes()) | 4,
    }
}

// Preserve both the recognizable prefix and the distinguishing suffix within
// the existing time-axis gutter. Full identity remains in the hover text.
fn compact_track_label<'a>(
    painter: &egui::Painter,
    name: &'a str,
    width: f32,
    font: &egui::FontId,
) -> CompactTrackLabel<'a> {
    if name.is_empty() || !width.is_finite() || width <= 0.0 {
        return CompactTrackLabel::Borrowed(name);
    }
    let ppp = painter.ctx().pixels_per_point().max(0.1);
    let key = CompactLabelKey {
        name_hash: fnv1a_bytes(name.as_bytes()),
        name_len: name.len(),
        width_bits: width.to_bits(),
        font_size_bits: font.size.to_bits(),
        family_hash: font_family_hash(&font.family),
        ppp_bits: ppp.to_bits(),
    };
    let cache_id = egui::Id::new("timeline-compact-label-cache");
    let cache = painter.ctx().data_mut(|data| {
        data.get_temp_mut_or_insert_with(cache_id, || {
            std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::<CompactLabelKey, CompactLabelEntry>::new(),
            ))
        })
        .clone()
    });
    if let Ok(guard) = cache.lock() {
        if let Some(entry) = guard.get(&key).filter(|entry| &*entry.original == name) {
            return match &entry.compacted {
                None => CompactTrackLabel::Borrowed(name),
                Some(text) => CompactTrackLabel::Cached(std::sync::Arc::clone(text)),
            };
        }
    }
    let fits = |text: &str| {
        painter
            .layout_no_wrap(text.to_owned(), font.clone(), theme::INK)
            .size()
            .x
            <= width
    };
    let compacted: Option<std::sync::Arc<str>> = if fits(name) {
        None
    } else {
        let boundaries: Vec<_> = name
            .char_indices()
            .map(|(index, _)| index)
            .chain([name.len()])
            .collect();
        let chars = boundaries.len() - 1;
        let mut low = 0;
        let mut high = chars.saturating_sub(1);
        let mut candidate = String::with_capacity(name.len() + 3);
        while low < high {
            let n = (low + high).div_ceil(2);
            let first = n.div_ceil(2);
            let last = n / 2;
            candidate.clear();
            candidate.push_str(&name[..boundaries[first]]);
            candidate.push('…');
            candidate.push_str(&name[boundaries[chars - last]..]);
            if fits(&candidate) {
                low = n;
            } else {
                high = n - 1;
            }
        }
        let first = low.div_ceil(2);
        let last = low / 2;
        candidate.clear();
        candidate.push_str(&name[..boundaries[first]]);
        candidate.push('…');
        candidate.push_str(&name[boundaries[chars - last]..]);
        Some(std::sync::Arc::from(candidate.as_str()))
    };
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= 512 {
            guard.clear();
        }
        guard.insert(
            key,
            CompactLabelEntry {
                original: Box::from(name),
                compacted: compacted.clone(),
            },
        );
    }
    match compacted {
        None => CompactTrackLabel::Borrowed(name),
        Some(text) => CompactTrackLabel::Cached(text),
    }
}

fn paint_selection(painter: &egui::Painter, rect: Rect) {
    if rect.width() <= 0.0 || rect.height() <= 0.0 {
        return;
    }
    painter.rect_filled(rect, 0.0, with_alpha(TIME_SELECTION, SELECTION_ALPHA));
    painter.rect_stroke(
        rect,
        0.0,
        Stroke::new(1.5_f32, TIME_SELECTION),
        egui::StrokeKind::Inside,
    );
}

// Keep the ruler and horizontal time mapping fixed while giving short windows
// enough vertical room for multiple application tracks.
fn detail_timeline_height(window_height: f32) -> f32 {
    62.0 + (window_height - 560.0).clamp(0.0, 160.0) * (46.0 / 160.0)
}

pub(super) fn track_gutter(width: f32) -> f32 {
    (width * 0.15)
        .clamp(MIN_TRACK_GUTTER, 128.0)
        .min((width - 1.0).max(0.0))
}

pub(super) fn connection_lane_label(first: &str, second: &str) -> String {
    format!("{first}\n↔ {second}")
}

fn track_chart_left(row: Rect) -> f32 {
    row.left() + track_gutter(row.width())
}

// Use a 1/2/5 interval while aligning the production ticks to the absolute clock.
fn ruler_step(range: (f64, f64), width: f32, overview: bool) -> Option<(f64, usize)> {
    let span = range.1 - range.0;
    if !span.is_finite() || span <= 0.0 || !width.is_finite() || width <= 0.0 {
        return None;
    }
    let target = ((width / if overview { 160.0 } else { 120.0 }) as usize).max(2);
    let desired = span / target as f64;
    let magnitude = 10_f64.powf(desired.log10().floor());
    let multiplier = [1.0, 2.0, 5.0, 10.0]
        .into_iter()
        .find(|m| magnitude * m >= desired)
        .unwrap_or(10.0);
    Some((magnitude * multiplier, target))
}

fn ruler_times(
    range: (f64, f64),
    step: f64,
    target: usize,
    phase: f64,
) -> impl Iterator<Item = f64> {
    let first = ((range.0 + phase) / step).ceil() * step;
    (0..=target + 1)
        .map(move |i| first + i as f64 * step - phase)
        .take_while(move |t| *t <= range.1 + step * 1e-9)
}

fn paint_viewport_clock_bounds(
    painter: &egui::Painter,
    (left, right): (f32, f32),
    y: f32,
    (start_ns, end_ns): (Option<i128>, Option<i128>),
    digits: u8,
    show_date: bool,
) -> Option<(f32, f32)> {
    let start = capture_clock::format_local(start_ns, digits, show_date)?;
    let end = capture_clock::format_local(end_ns, digits, show_date)?;
    if start == end {
        return None;
    }
    let font = theme::numeric(10.5);
    let start = painter.layout_no_wrap(start, font.clone(), theme::INK);
    let end = painter.layout_no_wrap(end, font, theme::INK);
    let start_right = left + start.size().x;
    let end_left = right - end.size().x;
    if start_right + RULER_BOUNDS_MIN_GAP > end_left {
        return None;
    }
    painter.galley(Pos2::new(left, y), start, theme::INK);
    painter.galley(Pos2::new(end_left, y), end, theme::INK);
    Some((start_right, end_left))
}

#[cfg(test)]
pub(super) fn ruler_ticks(range: (f64, f64), width: f32, overview: bool) -> Vec<f64> {
    ruler_step(range, width, overview).map_or_else(Vec::new, |(step, target)| {
        ruler_times(range, step, target, 0.0).collect()
    })
}

pub(super) fn clipped_sides(interval: (f64, f64), context: (f64, f64)) -> (bool, bool) {
    (
        interval.0.min(interval.1) < context.0,
        interval.0.max(interval.1) > context.1,
    )
}

/// Prominent, shared selected-packet indicator painted identically across both
/// the detail timeline and overview bar so the focused frame is unmistakable.
fn paint_packet_beacon(
    painter: &egui::Painter,
    rect: Rect,
    x: f32,
    ppp: f32,
    overview: bool,
    frame_num: Option<u64>,
) {
    let line_x = x + 0.5 / ppp;
    // Soft white halo behind the accent hairline so it stays crisp over dense colored waves.
    painter.line_segment(
        [Pos2::new(line_x, rect.top() + 1.0), Pos2::new(line_x, rect.bottom() - 1.0)],
        Stroke::new(3.0_f32, with_alpha(Color32::WHITE, 165)),
    );
    painter.line_segment(
        [Pos2::new(line_x, rect.top() + 1.0), Pos2::new(line_x, rect.bottom() - 1.0)],
        Stroke::new(1.5_f32, theme::ACCENT),
    );
    if overview {
        let anchor = Pos2::new(line_x, rect.bottom() - 3.5);
        painter.circle_filled(anchor, 3.2, Color32::WHITE);
        painter.circle_filled(anchor, 2.2, theme::ACCENT_STRONG);
        return;
    }
    let pin_y = rect.bottom() - 6.0;
    let diamond = |r: f32| {
        vec![
            Pos2::new(line_x, pin_y - r),
            Pos2::new(line_x + r, pin_y),
            Pos2::new(line_x, pin_y + r),
            Pos2::new(line_x - r, pin_y),
        ]
    };
    painter.add(egui::Shape::convex_polygon(diamond(5.2), Color32::WHITE, Stroke::NONE));
    painter.add(egui::Shape::convex_polygon(diamond(4.0), theme::ACCENT_STRONG, Stroke::NONE));
    if let Some(frame) = frame_num {
        let label = format!("#{frame}");
        let galley = painter.layout_no_wrap(label, theme::numeric(10.0), Color32::WHITE);
        let pill_w = galley.size().x + 8.0;
        let pill_h = 14.0;
        let right_space = rect.right() - (line_x + 7.0);
        let left_x = if right_space >= pill_w + 4.0 {
            line_x + 7.0
        } else {
            (line_x - 7.0 - pill_w).max(rect.left() + 2.0)
        };
        let pill = Rect::from_min_size(
            Pos2::new(left_x, rect.bottom() - pill_h - 2.0),
            Vec2::new(pill_w, pill_h),
        );
        if rect.contains_rect(pill) {
            painter.rect_filled(pill, 5.0, with_alpha(theme::ACCENT_STRONG, 232));
            painter.galley(
                Pos2::new(pill.center().x - galley.size().x * 0.5, pill.center().y - galley.size().y * 0.5),
                galley,
                Color32::WHITE,
            );
        }
    }
}

fn boundary_chevron(painter: &egui::Painter, rect: Rect, left: bool, y: f32, color: Color32) {
    let x = if left {
        rect.left() + 2.0
    } else {
        rect.right() - 2.0
    };
    let inward = if left { 5.0 } else { -5.0 };
    let tip = Pos2::new(x, y);
    painter.line_segment(
        [tip, Pos2::new(x + inward, y - 4.0)],
        Stroke::new(1.3_f32, color),
    );
    painter.line_segment(
        [tip, Pos2::new(x + inward, y + 4.0)],
        Stroke::new(1.3_f32, color),
    );
}

pub(super) fn zoom_context(range: (f64, f64), anchor: f64, factor: f64) -> (f64, f64) {
    if !factor.is_finite() || factor <= 0.0 {
        return range;
    }
    let fraction = ((anchor - range.0) / (range.1 - range.0)).clamp(0.0, 1.0);
    let span = ((range.1 - range.0) * factor).clamp(navigation::MIN_SPAN, 1e12);
    let start = anchor - fraction * span;
    (start, start + span)
}

// A 30 s view is only four points wide in a two-hour overview. Give its
// grip a real pointer target without widening the time highlighted below it.
fn overview_grip(band: Rect, left: f32, right: f32) -> Rect {
    let width = band.width().clamp(0.0, 20.0);
    let x =
        ((left + right - width) * 0.5).clamp(band.left(), (band.right() - width).max(band.left()));
    Rect::from_min_size(Pos2::new(x, band.top()), Vec2::new(width, band.height()))
}

pub(super) fn overview_part(
    p: Pos2,
    band: Rect,
    context: (f64, f64),
    view: (f64, f64),
) -> Option<OverviewPart> {
    if !band.contains(p) {
        return None;
    }
    let px =
        |t: f64| band.left() + ((t - context.0) / (context.1 - context.0)) as f32 * band.width();
    let left = px(view.0).clamp(band.left(), band.right());
    let right = px(view.1).clamp(band.left(), band.right());
    if view.0 >= context.1 || view.1 <= context.0 || view.0 >= view.1 {
        return Some(OverviewPart::Background);
    }
    if right - left < 16.0 && overview_grip(band, left, right).contains(p) {
        return Some(OverviewPart::Frame);
    }
    let handle_y = (band.top() + 5.0)..=(band.top() + 17.0);
    if right - left >= 16.0 && handle_y.contains(&p.y) {
        if view.0 >= context.0 && view.0 < context.1 && (left..=left + 6.0).contains(&p.x) {
            return Some(OverviewPart::Left);
        }
        if view.1 > context.0 && view.1 <= context.1 && (right - 6.0..=right).contains(&p.x) {
            return Some(OverviewPart::Right);
        }
    }
    if (left..=right).contains(&p.x) {
        Some(OverviewPart::Frame)
    } else {
        Some(OverviewPart::Background)
    }
}

fn move_overview_frame(
    view: (f64, f64),
    part: OverviewPart,
    delta: f64,
    support_start: f64,
    horizon: f64,
    live_tail: f64,
) -> (f64, f64) {
    // Preserve any pre-capture space and live-follow headroom already on screen
    // so leaving live-follow never snaps the viewport rightward.
    let right_limit = navigation::live_right_limit(horizon, view.1 - view.0, live_tail);
    let bounds = navigation::non_jumping_bounds(view, support_start, right_limit);
    let (left, right) = navigation::pan_in(view, 0.0, bounds);
    match part {
        OverviewPart::Frame => navigation::pan_in(view, delta, bounds),
        OverviewPart::Left => {
            // Keeping a right edge in the live tail requires enough visible
            // span for that same tail to remain within its allowed fraction.
            let minimum = if live_tail > 0.0 {
                navigation::MIN_SPAN.max((right - horizon) / live_tail)
            } else {
                navigation::MIN_SPAN
            };
            (
                (left + delta).clamp(bounds.0, (right - minimum).max(bounds.0)),
                right,
            )
        }
        OverviewPart::Right => {
            // Solve right <= horizon + (right - left) * live_tail without
            // shrinking below the already-visible right bound.
            let maximum = ((horizon - left * live_tail) / (1.0 - live_tail))
                .max(bounds.1)
                .max(right);
            (
                left,
                (right + delta).clamp((left + navigation::MIN_SPAN).min(right), maximum),
            )
        }
        OverviewPart::Background => view,
    }
}

impl Analyzer {
    pub(super) fn timeline_selection_navigation(&mut self, ui: &mut egui::Ui) {
        if self.focused_selection != self.selection {
            self.focused_selection = None;
        }
        let Some(_) = self.selection.filter(|_| !self.selection_editing()) else {
            return;
        };
        let lang = crate::i18n::current(ui.ctx());
        let returning = self.focused_selection.is_some() && self.previous_view.is_some();
        let focus_label = crate::i18n::t(lang, "Focus Selection", "定位选区");
        let prev_label = crate::i18n::t(lang, "Previous View", "上一视图");
        let clear_label = crate::i18n::t(lang, "Clear Selection", "清除选区");
        let (caption, hint) = if returning {
            (
                prev_label,
                crate::i18n::t(
                    lang,
                    "Return to the time window before focusing the selection",
                    "返回定位选区前的时间视窗",
                ),
            )
        } else {
            (
                focus_label,
                crate::i18n::t(
                    lang,
                    "Zoom main viewport to the current selection (F)",
                    "将主视窗移到当前选区（F）",
                ),
            )
        };
        let nav_w = theme::control_width(ui, focus_label).max(theme::control_width(ui, prev_label));
        let clear_w = theme::control_width(ui, clear_label);
        ui.push_id("selection-navigation", |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = theme::DENSE_GAP;
                ui.allocate_ui_with_layout(
                    egui::vec2(nav_w, theme::CONTROL_HEIGHT),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.visuals_mut().widgets.inactive.fg_stroke.color = theme::MUTED;
                        if theme::header_action(ui, caption, false)
                            .on_hover_text(hint)
                            .clicked()
                        {
                            if returning {
                                self.previous_view();
                            } else {
                                self.focus_selection();
                            }
                        }
                    },
                );
                ui.allocate_ui_with_layout(
                    egui::vec2(clear_w, theme::CONTROL_HEIGHT),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.visuals_mut().widgets.inactive.fg_stroke.color = theme::MUTED;
                        if theme::header_action(ui, clear_label, false)
                            .on_hover_text(crate::i18n::t(
                                lang,
                                "Clear the current time selection and restore full browsing",
                                "取消当前紫色时间选区，恢复全范围浏览",
                            ))
                            .clicked()
                        {
                            self.selection = None;
                            self.focused_selection = None;
                            self.rebuild_filter();
                            ui.ctx().request_repaint();
                        }
                    },
                );
            });
        });
    }

    pub(super) fn tracks_visibility(&self, ctx: &egui::Context) -> f32 {
        theme::animate_presence(
            ctx,
            egui::Id::new(("timeline-tracks-presence", self.session_generation)),
            self.timeline_tracks_expanded,
            theme::MOTION_PANEL_SECS,
            reduce_workbench_motion(ctx),
        )
    }

    pub(super) fn timeline(&mut self, ui: &mut egui::Ui, overview: bool) {
        if overview {
            self.handle_view_shortcuts(ui.ctx());
        }
        self.timeline_with_hover(ui, overview, None);
    }

    pub(super) fn timeline_with_hover(
        &mut self,
        ui: &mut egui::Ui,
        overview: bool,
        external_hover_frac: Option<f32>,
    ) -> Option<f32> {
        let remote = remote_timeline_frame(ui.ctx());
        let height = if overview {
            47.0
        } else {
            detail_timeline_height(ui.ctx().screen_rect().height())
        };
        let (outer_rect, outer) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
        let rect = Rect::from_min_max(
            Pos2::new(
                track_chart_left(outer_rect),
                outer_rect.top() + RULER_HEIGHT,
            ),
            Pos2::new(
                outer_rect.right(),
                if overview {
                    outer_rect.top() + 42.0
                } else {
                    outer_rect.bottom()
                },
            ),
        );
        let ruler = Rect::from_min_max(
            Pos2::new(rect.left(), outer_rect.top()),
            Pos2::new(rect.right(), rect.top()),
        );
        let response = ui.interact(
            if overview { rect } else { rect.union(ruler) },
            outer.id.with("timeline-controls"),
            Sense::click_and_drag(),
        );
        let range = self.timeline_projection(overview, remote.as_ref());
        let support_start = remote
            .as_ref()
            .map_or_else(|| self.timeline_support_start(), |source| source.bounds.0);
        let data_end = remote
            .as_ref()
            .map_or_else(|| self.navigation_end(), |source| source.bounds.1);
        let live_now = self.navigation_live_now(data_end);
        let navigation_end = live_now.unwrap_or(data_end);
        let live_tail = live_now.map_or(0.0, |_| LIVE_TAIL_FRACTION);
        if overview && response.hovered() {
            if let Some(gesture) = detail_navigation_input(ui, &response, rect, true) {
                self.note_timeline_navigation(ui.ctx());
                match gesture {
                    DetailGesture::Zoom { fraction, factor } => {
                        let anchor = range.0 + fraction * (range.1 - range.0);
                        self.overview_context = Some(zoom_context(range, anchor, factor));
                    }
                    DetailGesture::Pan { fraction } => {
                        let delta = fraction * (range.1 - range.0);
                        self.overview_context = Some((range.0 + delta, range.1 + delta));
                    }
                    DetailGesture::Drag { .. } => {}
                }
            }
        } else if !overview {
            if let Some(gesture) = detail_navigation_input(ui, &response, rect, true) {
                self.note_timeline_navigation(ui.ctx());
                if let Some(source) = remote.as_ref() {
                    self.apply_remote_timeline_gesture(gesture, source.bounds);
                } else {
                    self.apply_detail_gesture(gesture);
                }
            }
        }
        if overview && response.drag_started_by(egui::PointerButton::Primary) {
            let visible_view = self.overview_visible_view(remote.as_ref());
            self.overview_drag = ui.input(|i| i.pointer.press_origin()).and_then(|p| {
                overview_part(p, rect, range, visible_view).map(|part| OverviewDrag {
                    part,
                    x: p.x,
                    context: range,
                    view: if part == OverviewPart::Right {
                        visible_view
                    } else {
                        self.view
                    },
                })
            });
            if self.overview_drag.is_some() {
                response.request_focus();
            }
        }
        if overview
            && (response.dragged_by(egui::PointerButton::Primary)
                || response.drag_stopped_by(egui::PointerButton::Primary))
        {
            if let (Some(drag), Some(p)) = (self.overview_drag, response.interact_pointer_pos()) {
                self.note_timeline_navigation(ui.ctx());
                let delta =
                    (p.x - drag.x) as f64 / rect.width() as f64 * (drag.context.1 - drag.context.0);
                match drag.part {
                    OverviewPart::Background => {
                        let span = (drag.context.1 - drag.context.0).max(navigation::MIN_SPAN);
                        let min_left = (support_start - span * 0.25).min(drag.context.0);
                        let max_left = (navigation_end + span * 0.25 - span).max(drag.context.0);
                        let left = (drag.context.0 - delta).clamp(min_left, max_left);
                        self.overview_context = Some((left, left + span));
                        if left != drag.context.0 - delta {
                            self.overview_drag = Some(OverviewDrag {
                                x: p.x + ((left - drag.context.0) / span) as f32 * rect.width(),
                                ..drag
                            });
                        }
                    }
                    part => {
                        if self.follow_live {
                            self.overview_context = Some(drag.context);
                        }
                        self.follow_live = false;
                        self.live_frame = None;
                        self.view = move_overview_frame(
                            drag.view,
                            part,
                            delta,
                            support_start,
                            navigation_end,
                            live_tail,
                        );
                        // Consume even the portion of a drag past the limit.
                        // Reversing the pointer then moves the frame at once.
                        self.overview_drag = Some(OverviewDrag {
                            x: p.x,
                            view: self.view,
                            ..drag
                        });
                    }
                }
            }
        }
        if overview
            && self.overview_drag.is_some()
            && (response.drag_stopped_by(egui::PointerButton::Primary)
                || !ui.input(|i| i.pointer.primary_down()))
        {
            self.overview_drag = None;
        }
        if overview && response.double_clicked() {
            let fit_end = data_end.max(support_start + navigation::MIN_SPAN);
            self.previous_view = Some(self.view);
            self.follow_live = false;
            self.live_frame = None;
            self.overview_context = None;
            self.view = (support_start, fit_end);
            self.overview_drag = None;
        } else if overview && response.clicked() {
            if let Some(p) = response
                .interact_pointer_pos()
                .filter(|p| rect.contains(*p))
            {
                response.request_focus();
                self.follow_live = false;
                self.live_frame = None;
                let t = Self::x_time(rect, p.x, range);
                let delta = t - (self.view.0 + self.view.1) / 2.0;
                self.view = move_overview_frame(
                    self.view,
                    OverviewPart::Frame,
                    delta,
                    support_start,
                    navigation_end,
                    live_tail,
                );
            }
        }
        if overview && response.has_focus() && !self.workspace_modal_or_popup_open(ui.ctx()) {
            let (left, right, zoom_in, zoom_out, shift) = ui.input_mut(|i| {
                let modified = i.modifiers.command || i.modifiers.ctrl || i.modifiers.alt;
                if modified {
                    return (false, false, false, false, false);
                }
                let left_shift = i.consume_key(egui::Modifiers::SHIFT, egui::Key::ArrowLeft);
                let left_plain =
                    !left_shift && i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowLeft);
                let right_shift = i.consume_key(egui::Modifiers::SHIFT, egui::Key::ArrowRight);
                let right_plain =
                    !right_shift && i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowRight);
                let zoom_in = i.consume_key(egui::Modifiers::NONE, egui::Key::Plus)
                    || i.consume_key(egui::Modifiers::SHIFT, egui::Key::Plus)
                    || i.consume_key(egui::Modifiers::NONE, egui::Key::Equals);
                let zoom_out = i.consume_key(egui::Modifiers::NONE, egui::Key::Minus);
                (
                    left_shift || left_plain,
                    right_shift || right_plain,
                    zoom_in,
                    zoom_out,
                    left_shift || right_shift,
                )
            });
            if zoom_in != zoom_out {
                let anchor = (self.view.0 + self.view.1) * 0.5;
                let factor = if zoom_in { 0.8 } else { 1.25 };
                let zoomed = zoom_context(self.view, anchor, factor);
                self.follow_live = false;
                self.live_frame = None;
                self.view = move_overview_frame(
                    zoomed,
                    OverviewPart::Frame,
                    0.0,
                    support_start,
                    navigation_end,
                    live_tail,
                );
            } else if left != right {
                let direction = if left { -1.0 } else { 1.0 };
                if shift {
                    let delta = direction * (range.1 - range.0) / 10.0;
                    self.overview_context = Some((range.0 + delta, range.1 + delta));
                } else {
                    let delta = direction * (self.view.1 - self.view.0) / 10.0;
                    self.follow_live = false;
                    self.live_frame = None;
                    self.view = move_overview_frame(
                        self.view,
                        OverviewPart::Frame,
                        delta,
                        support_start,
                        navigation_end,
                        live_tail,
                    );
                }
            }
        }
        if !overview
            && self.replay_active
            && (response.has_focus() || response.lost_focus())
            && !self.workspace_modal_or_popup_open(ui.ctx())
            && !self.filter_panel_open
            && !self.drawer_open
            && (!ui.ctx().wants_keyboard_input() || response.has_focus())
            && ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            self.dismiss_timeline_replay();
            response.surrender_focus();
            ui.ctx().request_repaint();
        }
        let is_remote_only = remote.as_ref().is_some_and(|source| !source.is_local_paged);
        let can_seek = !is_remote_only && !overview && self.replay_active && self.can_replay();
        if !overview {
            self.apply_timeline_primary(ui, rect, ruler, &response, can_seek);
            let secondary_drag_id = response.id.with("secondary-pan-dragged");
            let prev_dragged =
                ui.data(|data| data.get_temp::<bool>(secondary_drag_id).unwrap_or(false));
            let (next_dragged, suppress_context_menu) = ui.input(|input| {
                let pressed = input.pointer.secondary_pressed();
                let down = input.pointer.secondary_down();
                let released = input.pointer.secondary_released();
                if !(pressed || down || released) {
                    return (false, false);
                }
                let mut dragged = if pressed { false } else { prev_dragged };
                let origin = input.pointer.press_origin().or_else(|| {
                    input.events.iter().find_map(|event| match event {
                        egui::Event::PointerButton {
                            pos,
                            button: egui::PointerButton::Secondary,
                            pressed: true,
                            ..
                        } => Some(*pos),
                        _ => None,
                    })
                });
                if let Some(origin) = origin {
                    let moved_far = input
                        .pointer
                        .interact_pos()
                        .or_else(|| input.pointer.latest_pos())
                        .is_some_and(|pos| pos.distance(origin) > 3.0)
                        || input.events.iter().any(|event| match event {
                            egui::Event::PointerMoved(pos)
                            | egui::Event::PointerButton { pos, .. } => pos.distance(origin) > 3.0,
                            _ => false,
                        });
                    if moved_far {
                        dragged = true;
                    }
                }
                (dragged, dragged)
            });
            if next_dragged != prev_dragged {
                ui.data_mut(|data| data.insert_temp(secondary_drag_id, next_dragged));
            }
            if !suppress_context_menu {
                let menu_time_id = response.id.with("context-menu-time");
                if response.secondary_clicked() {
                    if let Some(pos) = response.interact_pointer_pos() {
                        let t = Self::x_time(rect, pos.x, range)
                            .clamp(support_start, data_end);
                        ui.data_mut(|data| data.insert_temp(menu_time_id, t));
                    }
                }
                response.context_menu(|ui| {
                    let lang = crate::i18n::current(ui.ctx());
                    theme::controls::menu_layout(ui, 5);
                    if ui
                        .add_enabled(
                            self.can_add_bookmark(),
                            theme::controls::menu_item(crate::i18n::t(
                                lang,
                                "Add Bookmark Here (M)",
                                "在此处添加标记 (M)",
                            )),
                        )
                        .clicked()
                    {
                        let t = ui
                            .data(|data| data.get_temp::<f64>(menu_time_id))
                            .unwrap_or((range.0 + range.1) * 0.5);
                        self.add_bookmark_at_time(ui.ctx(), t);
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui
                        .add_enabled(
                            self.selection.is_some(),
                            theme::controls::menu_item(crate::i18n::t(
                                lang,
                                "Focus Selection (F)",
                                "聚焦选区 (F)",
                            )),
                        )
                        .clicked()
                    {
                        self.focus_selection();
                        ui.close_menu();
                    }
                    if ui
                        .add_enabled(
                            self.selection.is_some(),
                            theme::controls::menu_item(crate::i18n::t(
                                lang,
                                "Clear Selection",
                                "清除选区",
                            )),
                        )
                        .clicked()
                    {
                        self.selection = None;
                        self.focused_selection = None;
                        self.rebuild_filter();
                        ui.ctx().request_repaint();
                        ui.close_menu();
                    }
                    if ui
                        .add_enabled(
                            self.previous_view.is_some(),
                            theme::controls::menu_item(crate::i18n::t(
                                lang,
                                "Return to Previous View",
                                "返回上一视图",
                            )),
                        )
                        .clicked()
                    {
                        self.previous_view();
                        ui.close_menu();
                    }
                });
            }
        }
        // Apply the current input before painting. The ruler, chart and
        // subsequent lanes all use the resulting viewport in this same pass.
        let range = self.timeline_projection(overview, remote.as_ref());
        let support_x =
            plot_ui::latest_pixel_edge(rect, range, support_start, ui.ctx().pixels_per_point());
        let ruler_hover = response
            .hover_pos()
            .filter(|p| {
                can_seek
                    && ruler.contains(*p)
                    && p.x >= support_x
                    && self.pan_origin.is_none()
                    && !matches!(self.timeline_press, Some(TimelinePress::Content(..)))
            })
            .and_then(|pointer| self.ruler_seek_time(rect, pointer.x, range));
        let hover = if !overview
            && !response.dragged()
            && self.timeline_press.is_none()
            && self.pan_origin.is_none()
        {
            response
                .hover_pos()
                .filter(|p| rect.contains(*p) && p.x < rect.right())
                .map(|pointer| {
                    let hover_time = Self::x_time(rect, pointer.x, range);
                    set_shared_hover_time(ui.ctx(), hover_time, rect, false);
                    ((pointer.x - rect.left()) / rect.width()).clamp(0.0, 1.0)
                })
        } else {
            None
        };
        let grid = self.paint_timeline(ui, outer_rect, rect, range, overview, &response);
        self.paint_intervals(ui,rect,range,overview);
        self.draw_bookmarks(ui,rect,range,overview);
        if !overview
            && !response.hovered()
            && !response.dragged()
            && shared_hover_time(ui.ctx()).is_none()
        {
            if let Some(frac) = external_hover_frac.filter(|frac| frac.is_finite()) {
                let x = rect.left() + frac.clamp(0.0, 1.0) * rect.width();
                let ppp = ui.ctx().pixels_per_point().max(0.1);
                ui.painter_at(rect).vline(
                    pixel_edge(x, ppp),
                    rect.y_range(),
                    plot_hairline(ppp, with_alpha(theme::ACCENT, 88)),
                );
            }
        }
        let rail = Rect::from_min_max(
            if overview {
                Pos2::new(outer_rect.left(), rect.top())
            } else {
                outer_rect.min
            },
            Pos2::new(
                rect.left() - 2.0,
                if overview {
                    rect.bottom()
                } else {
                    ruler.bottom()
                },
            ),
        );
        let lang = crate::i18n::current(ui.ctx());
        theme::line(
            ui.painter(),
            rail.shrink2(Vec2::new(TRACK_LABEL_INSET, 0.0)),
            if overview {
                crate::i18n::t(lang, "Overview", "总览")
            } else if byte_mode(ui.ctx()) {
                crate::i18n::t(lang, "B/s", "字节/秒")
            } else {
                crate::i18n::t(lang, "pkt/s", "包/秒")
            },
            egui::FontId::proportional(11.0),
            theme::MUTED,
            egui::Align::Min,
        );
        let label = ui.interact(rail, outer.id.with("timeline-label"), Sense::hover());
        crate::packet_list::hover_card::show(&label, || {
            let desc = if overview {
                crate::i18n::t(
                    lang,
                    "The frame with handles marks the detail viewport; the shaded band marks the selection. Drag the frame or edges, click empty space to center, or press + / − when focused.",
                    "带手柄的框是下方视窗，填色标记报文选区。可拖动视窗或两端，单击空白可居中；聚焦后按 + / − 缩放。",
                )
            } else if byte_mode(ui.ctx()) {
                crate::i18n::t(
                    lang,
                    "Bytes per second from original wire length. Hover to inspect per-protocol byte counts.",
                    "按报文原始长度换算每秒速率。悬停可查看各协议的实际字节数。",
                )
            } else {
                plot_ui::rate_axis_tooltip(ui.ctx())
            };
            let bucket = plot_ui::format_bin_width(grid.step);
            Some(if lang.is_en() {
                format!("{desc}\nBucket width {bucket}")
            } else {
                format!("{desc}\n当前桶宽 {bucket}")
            })
        });
        if !overview && !is_remote_only {
            self.paint_playhead_ruler(ui, ruler, rect, range, ruler_hover);
        }
        let cursor = if overview {
            let visible_view = self.overview_visible_view(remote.as_ref());
            let part = self.overview_drag.map(|drag| drag.part).or_else(|| {
                response
                    .hover_pos()
                    .and_then(|pointer| overview_part(pointer, rect, range, visible_view))
            });
            match part {
                Some(OverviewPart::Left | OverviewPart::Right) => {
                    egui::CursorIcon::ResizeHorizontal
                }
                Some(_) if response.dragged() => egui::CursorIcon::Grabbing,
                Some(_) => egui::CursorIcon::Grab,
                None => egui::CursorIcon::Default,
            }
        } else if self.pan_origin.is_some() && response.dragged() {
            egui::CursorIcon::Grabbing
        } else if matches!(self.timeline_press, Some(TimelinePress::Ruler)) {
            egui::CursorIcon::ResizeHorizontal
        } else if ruler_hover.is_some() {
            egui::CursorIcon::PointingHand
        } else if self.timeline_press.is_none()
            && response
                .hover_pos()
                .is_some_and(|p| ruler.contains(p) || p.x < support_x)
        {
            egui::CursorIcon::Default
        } else {
            let handle = self.track_scope == TrackScope::Overall
                && self.selection.is_some_and(|(a, b)| {
                    response.hover_pos().is_some_and(|pointer| {
                        [a, b].into_iter().any(|t| {
                            t >= range.0
                                && t <= range.1
                                && (pointer.x
                                    - rect.left()
                                    - ((t - range.0) / (range.1 - range.0)) as f32 * rect.width())
                                .abs()
                                    <= 8.0
                        })
                    })
                });
            if self.drag_handle.is_some() || handle {
                egui::CursorIcon::ResizeHorizontal
            } else {
                egui::CursorIcon::Crosshair
            }
        };
        let clear_x_id = response.id.with("selection-clear-x");
        let clear_x_hovered = !overview
            && ui.ctx().read_response(clear_x_id).is_some_and(|r| r.hovered());
        let response = if clear_x_hovered {
            response
        } else {
            response.on_hover_and_drag_cursor(cursor)
        };
        if overview {
            crate::packet_list::hover_card::show(&response, || {
                if is_remote_only {
                    return Some(
                        crate::i18n::t(
                            lang,
                            "Drag the viewport or edges to adjust range",
                            "拖动视窗或两端以调整范围",
                        )
                        .to_owned(),
                    );
                }
                if let Some(pointer) = response
                    .hover_pos()
                    .filter(|pointer| rect.contains(*pointer) && pointer.x < rect.right())
                {
                    let time = Self::x_time(rect, pointer.x, range);
                    let seconds_per_pixel =
                        (range.1 - range.0) / f64::from(rect.width() * ui.ctx().pixels_per_point());
                    if let Some(source) = remote.as_ref().filter(|source| source.is_local_paged) {
                        let plotted_bounds = Some(source.bounds);
                        let time = match chart_hover_time_localized(
                            lang,
                            time,
                            plotted_bounds,
                            seconds_per_pixel,
                        ) {
                            Ok(time) => time,
                            Err(status) => return Some(status.to_owned()),
                        };
                        let Some(data) = source
                            .overview
                            .as_ref()
                            .filter(|d| d.width_ns > 0 && d.bins > 0)
                        else {
                            return Some(
                                crate::i18n::t(lang, "Waiting for range data", "等待范围数据")
                                    .to_owned(),
                            );
                        };
                        let start_offset = (data.start_ns - data.origin_ns) as f64 / 1e9;
                        let step = data.width_ns as f64 / 1e9;
                        let idx = ((time - start_offset) / step).floor();
                        if !idx.is_finite() || idx < 0.0 || (idx as usize) >= data.bins {
                            return Some(
                                crate::i18n::t(lang, "Waiting for range data", "等待范围数据")
                                    .to_owned(),
                            );
                        }
                        let idx = idx as usize;
                        let start = start_offset + idx as f64 * step;
                        let end = start + step;
                        let bytes = byte_mode(ui.ctx());
                        let Some(series) = data.series(bytes) else {
                            return Some(
                                crate::i18n::t(
                                    lang,
                                    "Byte metrics are unavailable for this source",
                                    "当前来源未提供字节统计",
                                )
                                .to_owned(),
                            );
                        };
                        let counts = series.iter().filter_map(|(name, values)| {
                            values
                                .get(idx)
                                .copied()
                                .filter(|&count| count > 0)
                                .map(|count| (name.clone(), count))
                        });
                        return Some(plot_ui::format_metric_tooltip(
                            bytes,
                            start,
                            end,
                            Some(&bin_clock_caption_localized(
                                lang,
                                Some(source.origin_ns),
                                start,
                                end,
                            )),
                            counts,
                        ));
                    }
                    let latest = self.overview_latest_endpoint();
                    let plotted_bounds = self
                        .session
                        .time_bounds(self.session.active_section)
                        .map(|(first, last)| (first, latest.map_or(last, |end| end.min(last))));
                    let time = match chart_hover_time_localized(
                        lang,
                        time,
                        plotted_bounds,
                        seconds_per_pixel,
                    ) {
                        Ok(time) => time,
                        Err(status) => return Some(status.to_owned()),
                    };
                    let bin = grid.bin_index(time)?;
                    let (start, end) = (grid.edge(bin), grid.edge(bin + 1));
                    let Some(counts) = self.hover_bin_counts(ui.ctx(), true, grid, bin) else {
                        return Some(
                            crate::i18n::t(lang, "Computing range data…", "正在统计范围数据…")
                                .to_owned(),
                        );
                    };
                    Some(plot_ui::format_metric_tooltip(
                        byte_mode(ui.ctx()),
                        start,
                        end,
                        Some(&bin_clock_caption_localized(
                            lang,
                            self.clock_origin(),
                            start,
                            end,
                        )),
                        counts,
                    ))
                } else {
                    Some(
                        crate::i18n::t(
                            lang,
                            "Click to center · Drag background to pan overview · Drag frame/edges to adjust detail viewport · Scroll or pinch to zoom",
                            "单击居中；拖背景移动总览，拖框或边缘调整下方视窗；滚轮或捏合缩放总览",
                        )
                        .to_owned(),
                    )
                }
            });
        } else if !clear_x_hovered {
            self.show_detail_crosshair_hud(
                ui,
                rect,
                range,
                grid,
                &response,
                remote.as_ref(),
                is_remote_only,
                ruler_hover,
            );
        }
        hover
    }

    fn hover_bin_counts(
        &self,
        ctx: &egui::Context,
        overview: bool,
        grid: plot_ui::StableGrid,
        bin: usize,
    ) -> Option<Vec<(String, usize)>> {
        // Reading the painted protocol table keeps the HUD identical to the
        // chart, including replay, and avoids a second scan while hovering.
        let plot = if overview {
            &self.plot_overview
        } else if self.packet_filters.is_empty() {
            &self.plot_context
        } else {
            &self.plot_detail
        };
        if plot.cached_grid() == Some(grid) {
            if let Some(values) = plot.cached_bins() {
                return Some(
                    values
                        .iter()
                        .filter_map(|(name, row)| {
                            row.get(bin)
                                .filter(|n| **n > 0)
                                .map(|n| (name.clone(), *n))
                        })
                        .collect(),
                );
            }
        }
        let pending = plot.is_pending();
        if byte_mode(ctx) || self.replay_active {
            return (!pending).then(Vec::new);
        }
        let cache_id = egui::Id::new(("timeline-hover-bins-cache", overview));
        let revision = self.session.data_revision();
        let filter_hash = timeline_filter_hash(&self.packet_filters);
        let cached = ctx.data(|data| data.get_temp::<std::sync::Arc<HoverBinGridCache>>(cache_id));
        let cache = match cached {
            Some(existing)
                if existing.generation == self.session_generation
                    && existing.section == self.session.active_section
                    && existing.revision == revision
                    && existing.filter_hash == filter_hash
                    && existing.grid == grid =>
            {
                existing
            }
            _ if pending => {
                // Never stall the UI thread with an unbounded synchronous scan
                // while the chart is still computing its incremental budget.
                return None;
            }
            _ => {
                let grid_end = grid.edge(grid.bins);
                let raw = if !self.packet_filters.is_empty() {
                    let query = source::session_worker::FrameQuery {
                        section: self.session.active_section,
                        scope: source::session_worker::PageScope::Overall,
                        protocol: source::session_worker::ProtocolQuery::All,
                        filter: self.packet_filters.clone(),
                        text: String::new(),
                    };
                    self.session
                        .filtered_protocol_bins(&query, grid.start, grid_end, grid.bins)
                } else {
                    self.session.protocol_bins(
                        self.session.active_section,
                        grid.start,
                        grid_end,
                        grid.bins,
                    )
                };
                let fresh = std::sync::Arc::new(HoverBinGridCache {
                    generation: self.session_generation,
                    section: self.session.active_section,
                    revision,
                    filter_hash,
                    grid,
                    protocols: raw.into_iter().collect(),
                });
                ctx.data_mut(|data| data.insert_temp(cache_id, fresh.clone()));
                fresh
            }
        };
        Some(
            cache
                .protocols
                .iter()
                .filter_map(|(name, values)| {
                    values
                        .get(bin)
                        .copied()
                        .filter(|&count| count > 0)
                        .map(|count| (name.clone(), count))
                })
                .collect(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn show_detail_crosshair_hud(
        &self,
        ui: &egui::Ui,
        rect: Rect,
        range: (f64, f64),
        grid: plot_ui::StableGrid,
        response: &egui::Response,
        remote: Option<&RemoteTimelineFrame>,
        is_remote_only: bool,
        ruler_hover: Option<f64>,
    ) {
        if response.dragged()
            || self.timeline_press.is_some()
            || self.pan_origin.is_some()
            || self.workspace_modal_or_popup_open(ui.ctx())
        {
            return;
        }
        let Some(pointer) = response.hover_pos() else {
            return;
        };
        let in_chart = rect.contains(pointer) && pointer.x < rect.right();
        if ruler_hover.is_none() && !in_chart {
            return;
        }

        let hud_id = egui::Id::new("timeline-crosshair-hud");
        let screen = ui.ctx().screen_rect();
        let margin = 12.0_f32;
        let max_right = rect.right().min(screen.right() - 8.0);
        let min_left = rect.left().max(screen.left() + 8.0);

        enum HudBody {
            RulerSeek {
                clock: String,
            },
            Message(&'static str),
            Bin {
                clock: String,
                rate_pill: String,
                step: f64,
                protocols: Vec<(String, usize)>,
                extra_protocols: usize,
            },
        }

        let bytes=byte_mode(ui.ctx());
        let lang = crate::i18n::current(ui.ctx());
        let body = if let Some(time) = ruler_hover {
            let clock = capture_clock::format_local(
                capture_clock::relative_ns(self.clock_origin(), time),
                6,
                true,
            )
            .unwrap_or_else(|| format!("{time:.6} s"));
            HudBody::RulerSeek { clock }
        } else if is_remote_only {
            HudBody::Message(crate::i18n::t(
                lang,
                "Scroll to zoom · Pan · Drag to select",
                "滚轮缩放 · 双指平移 · 拖动框选",
            ))
        } else {
            let time = Self::x_time(rect, pointer.x, range);
            let seconds_per_pixel =
                (range.1 - range.0) / f64::from(rect.width() * ui.ctx().pixels_per_point());
            if let Some(source) = remote.filter(|source| source.is_local_paged) {
                match chart_hover_time_localized(lang, time, Some(source.bounds), seconds_per_pixel)
                {
                    Err(status) => HudBody::Message(status),
                    Ok(clamped) => {
                        if let Some(data) = source
                            .detail
                            .as_ref()
                            .filter(|d| d.width_ns > 0 && d.bins > 0)
                        {
                            if let Some(series) = data.series(bytes) {
                                let start_offset = (data.start_ns - data.origin_ns) as f64 / 1e9;
                                let step = data.width_ns as f64 / 1e9;
                                let idx = ((clamped - start_offset) / step).floor();
                                if idx.is_finite() && idx >= 0.0 && (idx as usize) < data.bins {
                                    let idx = idx as usize;
                                    let mut counts: Vec<(String, usize)> = series
                                        .iter()
                                        .filter_map(|(name, values)| {
                                            values
                                                .get(idx)
                                                .copied()
                                                .filter(|&count| count > 0)
                                                .map(|count| (name.clone(), count))
                                        })
                                        .collect();
                                    counts.sort_by(|a, b| {
                                        b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0))
                                    });
                                    let total: usize = counts.iter().map(|(_, c)| *c).sum();
                                    let extra = counts.len().saturating_sub(4);
                                    counts.truncate(4);
                                    let clock = capture_clock::format_local(
                                        capture_clock::relative_ns(Some(source.origin_ns), clamped),
                                        3,
                                        false,
                                    )
                                    .unwrap_or_else(|| format!("{clamped:.3} s"));
                                    HudBody::Bin {
                                        clock,
                                        step,
                                        rate_pill: format_hud_rate_pill(
                                            lang,
                                            total as f64 / step.max(1e-9),
                                            bytes,
                                        ),
                                        protocols: counts,
                                        extra_protocols: extra,
                                    }
                                } else {
                                    HudBody::Message(crate::i18n::t(
                                        lang,
                                        "Waiting for range data",
                                        "等待范围数据",
                                    ))
                                }
                            } else {
                                HudBody::Message(crate::i18n::t(
                                    lang,
                                    "Byte metrics are unavailable for this source",
                                    "当前来源未提供字节统计",
                                ))
                            }
                        } else {
                            HudBody::Message(crate::i18n::t(
                                lang,
                                "Waiting for range data",
                                "等待范围数据",
                            ))
                        }
                    }
                }
            } else {
                let latest = self.live_follow_endpoint();
                let plotted_bounds = self
                    .session
                    .time_bounds(self.session.active_section)
                    .map(|(first, last)| (first, latest.map_or(last, |end| end.min(last))));
                match chart_hover_time_localized(lang, time, plotted_bounds, seconds_per_pixel) {
                    Err(status) => HudBody::Message(status),
                    Ok(clamped) => {
                        if let Some(bin) = grid.bin_index(clamped) {
                            let step = (grid.edge(bin + 1) - grid.edge(bin)).max(1e-9);
                            if let Some(mut counts) =
                                self.hover_bin_counts(ui.ctx(), false, grid, bin)
                            {
                                counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                                let total: usize = counts.iter().map(|(_, c)| *c).sum();
                                let extra = counts.len().saturating_sub(4);
                                counts.truncate(4);
                                let clock = capture_clock::format_local(
                                    capture_clock::relative_ns(self.clock_origin(), clamped),
                                    3,
                                    false,
                                )
                                .unwrap_or_else(|| format!("{clamped:.3} s"));
                                HudBody::Bin {
                                    clock,
                                    step,
                                    rate_pill: format_hud_rate_pill(
                                        lang,
                                        total as f64 / step,
                                        bytes,
                                    ),
                                    protocols: counts,
                                    extra_protocols: extra,
                                }
                            } else {
                                HudBody::Message(crate::i18n::t(
                                    lang,
                                    "Computing range data…",
                                    "正在统计范围数据…",
                                ))
                            }
                        } else {
                            return;
                        }
                    }
                }
            }
        };

        // Paint directly on the Tooltip layer (like `hover_card.rs`) so the HUD
        // never creates an Area or intercepts pointer press/drag hit-testing.
        let painter = ui
            .ctx()
            .layer_painter(egui::LayerId::new(egui::Order::Tooltip, hud_id));
        let pad_x = 9.0_f32;
        let pad_y = 6.0_f32;
        let row_gap = 3.0_f32;
        let frame = egui::Frame::new()
            .fill(theme::with_alpha(theme::CANVAS, 250))
            .stroke(Stroke::new(1.0_f32, theme::HAIRLINE))
            .corner_radius(10.0)
            .shadow(egui::epaint::Shadow {
                offset: [0, 4],
                blur: 14,
                spread: 0,
                color: Color32::from_black_alpha(22),
            });

        let place_card = |inner_size: Vec2| -> Rect {
            let total = Vec2::new(inner_size.x + pad_x * 2.0, inner_size.y + pad_y * 2.0);
            let max_x = (max_right - total.x).max(min_left);
            let pos_x = if pointer.x + margin + total.x <= max_right {
                (pointer.x + margin).clamp(min_left, max_x)
            } else {
                (pointer.x - margin - total.x).clamp(min_left, max_x)
            };
            let min_y = rect.top().max(screen.top() + 4.0);
            let max_y = (screen.bottom() - total.y - 8.0).max(min_y);
            let pos_y = (pointer.y - 14.0).clamp(min_y, max_y);
            Rect::from_min_size(Pos2::new(pos_x.floor(), pos_y.floor()), total.ceil())
        };

        match body {
            HudBody::RulerSeek { clock } => {
                let tag = painter.layout_no_wrap(
                    crate::i18n::t(lang, "Click or drag to scrub replay", "单击或拖动定位回放")
                        .into(),
                    egui::FontId::proportional(11.0),
                    PURPLE,
                );
                let time_g = painter.layout_no_wrap(clock, theme::numeric(11.5), theme::INK);
                let inner_w = (tag.size().x + 6.0 + time_g.size().x).max(120.0);
                let inner_h = tag.size().y.max(time_g.size().y);
                let card = place_card(Vec2::new(inner_w, inner_h));
                painter.add(frame.paint(card));
                let x = card.left() + pad_x;
                let cy = card.center().y;
                painter.galley(Pos2::new(x, (cy - tag.size().y * 0.5).floor()), tag, PURPLE);
                painter.galley(
                    Pos2::new(
                        x + inner_w - time_g.size().x,
                        (cy - time_g.size().y * 0.5).floor(),
                    ),
                    time_g,
                    theme::INK,
                );
            }
            HudBody::Message(msg) => {
                let g = painter.layout_no_wrap(
                    msg.into(),
                    egui::FontId::proportional(11.5),
                    theme::MUTED,
                );
                let card = place_card(g.size());
                painter.add(frame.paint(card));
                painter.galley(
                    Pos2::new(card.left() + pad_x, card.top() + pad_y),
                    g,
                    theme::MUTED,
                );
            }
            HudBody::Bin {
                clock,
                rate_pill,
                step,
                protocols,
                extra_protocols,
            } => {
                let clock_g = painter.layout_no_wrap(clock, theme::numeric(12.0), theme::INK);
                let rate_g = painter.layout_no_wrap(
                    rate_pill,
                    egui::FontId::proportional(10.5),
                    theme::ACCENT_STRONG,
                );
                let pill_size = Vec2::new(rate_g.size().x + 12.0, rate_g.size().y + 2.0);
                let header_h = clock_g.size().y.max(pill_size.y);
                let mut inner_w = (clock_g.size().x + 10.0 + pill_size.x).max(176.0);
                let mut inner_h = header_h;

                let empty_g = protocols.is_empty().then(|| {
                    painter.layout_no_wrap(
                        crate::i18n::t(
                            lang,
                            "No matching packets in this bucket",
                            "当前时间桶无匹配报文",
                        )
                        .into(),
                        egui::FontId::proportional(11.0),
                        theme::MUTED,
                    )
                });
                let proto_rows: Vec<_> = protocols
                    .iter()
                    .map(|(name, count)| {
                        let color = protocol_color(name);
                        let label_g = painter.layout_no_wrap(
                            theme::protocol_display_label(name).into_owned(),
                            egui::FontId::proportional(11.5),
                            theme::INK,
                        );
                        let count_g = painter.layout_no_wrap(
                            format!(
                                "{} / {}",
                                if bytes {
                                    volume(*count as f64)
                                } else if lang.is_en() {
                                    format!("{} pkts", theme::grouped_u64(*count as u64))
                                } else {
                                    format!("{} 包", theme::grouped_u64(*count as u64))
                                },
                                plot_ui::format_bin_width(step)
                            ),
                            theme::numeric(11.0),
                            theme::MUTED,
                        );
                        let row_w = 14.0 + label_g.size().x + 12.0 + count_g.size().x;
                        let row_h = label_g.size().y.max(count_g.size().y).max(14.0);
                        inner_w = inner_w.max(row_w);
                        (color, label_g, count_g, row_h)
                    })
                    .collect();
                let extra_g = (extra_protocols > 0).then(|| {
                    painter.layout_no_wrap(
                        if lang.is_en() {
                            format!("+{extra_protocols} more protocols")
                        } else {
                            format!("另有 {extra_protocols} 种协议")
                        },
                        egui::FontId::proportional(10.5),
                        theme::MUTED,
                    )
                });
                let hint_g = painter.layout_no_wrap(
                    crate::i18n::t(
                        lang,
                        "Click to jump to nearest packet · Drag to select",
                        "单击跳转最近报文 · 拖动框选",
                    )
                    .into(),
                    egui::FontId::proportional(10.5),
                    theme::MUTED,
                );
                if let Some(g) = &empty_g {
                    inner_w = inner_w.max(g.size().x);
                    inner_h += row_gap + g.size().y;
                }
                for (_, _, _, row_h) in &proto_rows {
                    inner_h += row_gap + *row_h;
                }
                if let Some(g) = &extra_g {
                    inner_w = inner_w.max(g.size().x);
                    inner_h += row_gap + g.size().y;
                }
                inner_w = inner_w.max(hint_g.size().x).min(320.0);
                inner_h += row_gap + 1.0 + hint_g.size().y;

                let card = place_card(Vec2::new(inner_w, inner_h));
                painter.add(frame.paint(card));

                let left = card.left() + pad_x;
                let right = card.right() - pad_x;
                let mut y = card.top() + pad_y;

                painter.galley(
                    Pos2::new(left, (y + (header_h - clock_g.size().y) * 0.5).floor()),
                    clock_g,
                    theme::INK,
                );
                let pill_rect = Rect::from_min_size(
                    Pos2::new(
                        right - pill_size.x,
                        (y + (header_h - pill_size.y) * 0.5).floor(),
                    ),
                    pill_size,
                );
                painter.rect(
                    pill_rect,
                    8.0,
                    theme::protocol_pill_fill(theme::ACCENT, false),
                    Stroke::new(0.75_f32, theme::with_alpha(theme::ACCENT, 85)),
                    egui::StrokeKind::Inside,
                );
                painter.galley(
                    Pos2::new(
                        (pill_rect.left() + 6.0).floor(),
                        (pill_rect.center().y - rate_g.size().y * 0.5).floor(),
                    ),
                    rate_g,
                    theme::ACCENT_STRONG,
                );
                y += header_h;

                if let Some(g) = empty_g {
                    y += row_gap;
                    let h = g.size().y;
                    painter.galley(Pos2::new(left, y.floor()), g, theme::MUTED);
                    y += h;
                }
                for (color, label_g, count_g, row_h) in proto_rows {
                    y += row_gap;
                    let cy = y + row_h * 0.5;
                    painter.circle_filled(Pos2::new(left + 4.0, cy), 3.3, color);
                    painter.galley(
                        Pos2::new(left + 14.0, (cy - label_g.size().y * 0.5).floor()),
                        label_g,
                        theme::INK,
                    );
                    painter.galley(
                        Pos2::new(
                            right - count_g.size().x,
                            (cy - count_g.size().y * 0.5).floor(),
                        ),
                        count_g,
                        theme::MUTED,
                    );
                    y += row_h;
                }
                if let Some(g) = extra_g {
                    y += row_gap;
                    let h = g.size().y;
                    painter.galley(Pos2::new(left, y.floor()), g, theme::MUTED);
                    y += h;
                }
                y += row_gap + 1.0;
                painter.galley(Pos2::new(left, y.floor()), hint_g, theme::MUTED);
            }
        }
    }

    fn timeline_projection(
        &self,
        overview: bool,
        source: Option<&RemoteTimelineFrame>,
    ) -> navigation::Range {
        if overview {
            if let Some(source) =
                source.filter(|source| !source.is_local_paged || self.live_frame.is_none())
            {
                return self.overview_context.unwrap_or(source.bounds);
            }
        }
        self.timeline_range(overview)
    }

    fn apply_remote_timeline_gesture(&mut self, gesture: DetailGesture, bounds: (f64, f64)) {
        self.apply_detail_gesture_in(gesture, bounds.0, bounds.1);
    }

    pub(super) fn dismiss_timeline_replay(&mut self) {
        if let Some(provider) = self.viewport_provider.as_mut().filter(|p| p.is_local()) {
            provider.clear_step();
        }
        self.replay_active = false;
        self.playing = false;
        self.playhead = self.timeline_duration();
        self.replay_cursor = None;
        self.rebuild_filter();
    }

    fn ruler_seek_time(&self, rect: Rect, x: f32, view: (f64, f64)) -> Option<f64> {
        let time = Self::x_time(rect, x, view);
        let (start, end) = self.replay_bounds();
        (time >= start && time <= end).then_some(time)
    }

    fn apply_timeline_primary(
        &mut self,
        ui: &egui::Ui,
        rect: Rect,
        ruler: Rect,
        response: &egui::Response,
        can_seek: bool,
    ) {
        use egui::PointerButton::Primary;

        let (pressed, released, down) = ui.input(|input| {
            let mut pressed = None;
            let mut released = None;
            for event in &input.events {
                if let egui::Event::PointerButton {
                    pos,
                    button: Primary,
                    pressed: is_pressed,
                    ..
                } = event
                {
                    if *is_pressed {
                        pressed = Some(*pos);
                        released = None;
                    } else {
                        released = Some(*pos);
                    }
                }
            }
            (pressed, released, input.pointer.primary_down())
        });
        // egui keeps one interaction owner across the entire chart. Its hit at
        // press time determines the action even if the pointer crosses the axis.
        if let Some(origin) = pressed {
            self.timeline_press = None;
            let support_x = plot_ui::latest_pixel_edge(
                rect,
                self.view,
                remote_timeline_frame(ui.ctx())
                    .map_or_else(|| self.timeline_support_start(), |source| source.bounds.0),
                ui.ctx().pixels_per_point(),
            );
            if self.pan_origin.is_none()
                && response.rect.contains(origin)
                && origin.x >= support_x
                && (response.is_pointer_button_down_on() || response.clicked_by(Primary))
            {
                self.timeline_press = if ruler.contains(origin) {
                    if can_seek && self.ruler_seek_time(rect, origin.x, self.view).is_some() {
                        response.request_focus();
                        Some(TimelinePress::Ruler)
                    } else {
                        None
                    }
                } else {
                    Some(TimelinePress::Content(origin, self.view))
                };
            }
        }

        let range = self.view;
        match self.timeline_press {
            Some(TimelinePress::Ruler) if can_seek => {
                if let Some(pointer) = released.or_else(|| response.interact_pointer_pos()) {
                    if self.replay_seek(Self::x_time(rect, pointer.x, range)) {
                        ui.ctx().request_repaint();
                    }
                }
            }
            Some(TimelinePress::Content(origin, projection)) => {
                self.apply_timeline_content(ui, rect, projection, response, origin);
            }
            _ => {}
        }
        if !down {
            self.timeline_press = None;
            if self.drag_start.take().is_some() {
                self.drag_handle = None;
                self.selection = self.selection.and_then(|(a, b)| {
                    ((b - a).abs() >= navigation::MIN_SPAN).then_some((a.min(b), a.max(b)))
                });
                if remote_timeline_frame(ui.ctx()).is_none() {
                    self.rebuild_filter();
                }
            }
        }
    }

    fn apply_timeline_content(
        &mut self,
        ui: &egui::Ui,
        rect: Rect,
        range: (f64, f64),
        response: &egui::Response,
        origin: Pos2,
    ) {
        use egui::PointerButton::Primary;

        let remote = remote_timeline_frame(ui.ctx());
        let Some((support_start, data_end)) =
            remote.as_ref().map(|source| source.bounds).or_else(|| {
                self.session
                    .time_bounds(self.session.active_section)
                    .filter(|_| remote.is_none())
            })
        else {
            return;
        };
        let at_time = |x| Self::x_time(rect, x, range).clamp(support_start, data_end);
        if response.drag_started_by(Primary) {
            self.follow_live = false;
            self.live_frame = None;
            if remote.as_ref().is_none_or(|source| source.is_local_paged) {
                self.set_scope(TrackScope::Overall);
            }
            self.drag_start = Some(at_time(origin.x));
            self.drag_handle = self.selection.and_then(|(a, b)| {
                let px = |t: f64| {
                    rect.left() + ((t - range.0) / (range.1 - range.0)) as f32 * rect.width()
                };
                let da = (origin.x - px(a)).abs();
                let db = (origin.x - px(b)).abs();
                (da.min(db) <= 8.0).then_some(da <= db)
            });
        }
        if response.dragged_by(Primary) || response.drag_stopped_by(Primary) {
            if let (Some(start), Some(pointer)) = (self.drag_start, response.interact_pointer_pos())
            {
                let t = at_time(pointer.x);
                self.selection = match (self.drag_handle, self.selection) {
                    (Some(true), Some((_, b))) => Some((t, b.clamp(support_start, data_end))),
                    (Some(false), Some((a, _))) => Some((a.clamp(support_start, data_end), t)),
                    _ => Some((start.clamp(support_start, data_end), t)),
                };
            }
        }
        if let Some(source) = remote.as_ref().filter(|source| source.is_local_paged) {
            if let Some(click) = response
                .interact_pointer_pos()
                .filter(|pointer| response.clicked_by(Primary) && rect.contains(*pointer))
                .and_then(|pointer| {
                    timeline_local_nearest(rect, pointer.x, range, source.origin_ns)
                })
            {
                self.request_local_timeline_jump(ui.ctx(), click);
            }
        }
        if remote.is_none() && response.clicked_by(Primary) {
            if let Some(pointer) = response.interact_pointer_pos() {
                let target = Self::x_time(rect, pointer.x, range);
                let tolerance = (range.1 - range.0) * CONTENT_CLICK_TOLERANCE
                    / f64::from(rect.width().max(1.0));
                let start = (target - tolerance).max(range.0);
                let end = (target + tolerance).min(range.1).next_up();
                let active_filters = self.effective_packet_filters();
                let nearest = if !active_filters.is_empty() {
                    let query = source::session_worker::FrameQuery {
                        section: self.session.active_section,
                        scope: source::session_worker::PageScope::Overall,
                        protocol: source::session_worker::ProtocolQuery::All,
                        filter: active_filters,
                        text: String::new(),
                    };
                    self.session.with_frame_range(&query, start, end, |slice| {
                        slice.nearest(target, tolerance)
                    })
                } else {
                    self.session
                        .track_range(
                            self.session.active_section,
                            source::TrackScope::Overall,
                            start,
                            end,
                        )
                        .ok()
                        .and_then(|slice| slice.nearest(target, tolerance))
                };
                if let Some(index) = nearest {
                    self.activate_frame(index);
                    ui.ctx().data_mut(|data| {
                        data.insert_temp(egui::Id::new(TIMELINE_JUMP_FRAME_KEY), index)
                    });
                }
            }
        }
    }

    fn paint_playhead_ruler(
        &self,
        ui: &egui::Ui,
        ruler: Rect,
        rect: Rect,
        range: (f64, f64),
        hover: Option<f64>,
    ) {
        let painter = ui.painter_at(ruler.union(rect));
        let ppp = ui.ctx().pixels_per_point().max(0.1);
        let playhead = self.replay_active.then_some(self.playhead);
        let preview = hover.filter(|time| Some(*time) != playhead);
        for (time, color, active) in [
            (preview, with_alpha(PURPLE, 115), false),
            (playhead, PURPLE, true),
        ] {
            if let Some(time) = time.filter(|time| *time >= range.0 && *time <= range.1) {
                let raw_x =
                    rect.left() + ((time - range.0) / (range.1 - range.0)) as f32 * rect.width();
                let x = pixel_edge(raw_x, ppp);
                let y = ruler.bottom();
                let tip = Pos2::new(x, y);
                let cap_stroke = if active {
                    Stroke::new(1.0_f32, with_alpha(Color32::WHITE, 210))
                } else {
                    Stroke::NONE
                };
                painter.add(egui::Shape::convex_polygon(
                    vec![
                        Pos2::new(x - 5.0, y - 8.0),
                        Pos2::new(x + 5.0, y - 8.0),
                        Pos2::new(x + 5.0, y - 4.0),
                        tip,
                        Pos2::new(x - 5.0, y - 4.0),
                    ],
                    color,
                    cap_stroke,
                ));
                painter.line_segment(
                    [tip, Pos2::new(x, rect.bottom())],
                    Stroke::new(1.5_f32, color),
                );
            }
        }
    }

    fn live_hairline_pinned(
        &self,
        remote: Option<&RemoteTimelineFrame>,
        overview: bool,
    ) -> bool {
        (remote.is_none() || remote.is_some_and(|source| source.is_local_paged))
            && self.follow_live
            && self.live_frame.is_some()
            && (!overview || self.overview_context.is_none())
    }

    fn overview_live_edge(
        &self,
        remote: Option<&RemoteTimelineFrame>,
        latest: Option<f64>,
    ) -> Option<f64> {
        if self.live_hairline_pinned(remote, true) {
            self.live_horizon_endpoint().or(latest)
        } else {
            latest
        }
    }

    /// Visible blue viewport span in `总览`, kept strictly aligned with the
    /// live `最新` hairline so neither painting nor handle hit-testing drifts.
    fn overview_visible_view(&self, remote: Option<&RemoteTimelineFrame>) -> (f64, f64) {
        let latest = remote.map_or_else(
            || self.overview_latest_endpoint(),
            |source| source.latest,
        );
        let visible_end = if self.follow_live {
            self.overview_live_edge(remote, latest)
                .map_or(self.view.1, |end| self.view.1.min(end))
        } else {
            self.view.1
        };
        (self.view.0, visible_end)
    }

    pub(super) fn timeline_range(&self, overview: bool) -> (f64, f64) {
        if !overview {
            return self.view;
        }
        self.overview_range()
    }

    fn paint_timeline(
        &mut self,
        ui: &mut egui::Ui,
        outer_rect: Rect,
        rect: Rect,
        range: (f64, f64),
        overview: bool,
        response: &egui::Response,
    ) -> plot_ui::StableGrid {
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 6.0, TIMELINE_BG);
        let ppp = ui.ctx().pixels_per_point().max(0.1);
        painter.rect_stroke(
            rect,
            6.0,
            plot_hairline(ppp, CHART_EDGE),
            egui::StrokeKind::Inside,
        );
        if !overview {
            let markers=if byte_mode(ui.ctx()) { [(100.0,"100k"),(10_000.0,"10M")] } else { [(100.0,"100"),(10_000.0,"10k")] };
            for (rate,label) in markers {
                let y = pixel_edge(
                    rect.bottom() - plot_ui::rate_height(rate, rect.height()),
                    ppp,
                ) + 0.5 / ppp;
                painter.hline(
                    rect.x_range(),
                    y,
                    plot_hairline(ppp, with_alpha(theme::INK, 20)),
                );
                if rect.height() >= 36.0 {
                    ui.painter_at(outer_rect).text(
                        Pos2::new(rect.left() - 5.0, y),
                        egui::Align2::RIGHT_CENTER,
                        label,
                        theme::numeric(9.0),
                        theme::MUTED,
                    );
                }
            }
        }
        let remote = remote_timeline_frame(ui.ctx());
        let latest = remote.as_ref().map_or_else(
            || {
                if overview {
                    self.overview_latest_endpoint()
                } else {
                    self.live_follow_endpoint()
                }
            },
            |source| source.latest.filter(|_| overview || self.follow_live),
        );
        let bounds = remote.as_ref().map(|source| source.bounds).or_else(|| {
            self.session
                .time_bounds(self.session.active_section)
                .filter(|_| remote.is_none())
        });
        let grid = if let Some(source) = remote.as_ref() {
            let data = if overview {
                &source.overview
            } else {
                &source.detail
            };
            let geometry = if overview {
                &source.overview_geometry
            } else {
                &source.detail_geometry
            };
            let fits = |data: &TimelineProtocolBins| {
                if data.origin_ns != source.origin_ns {
                    return false;
                }
                let start = data.start_ns.checked_sub(data.origin_ns);
                let end = data
                    .width_ns
                    .checked_mul(data.bins as i128)
                    .and_then(|span| start.and_then(|start| start.checked_add(span)));
                match (start, end) {
                    (Some(start), Some(end)) => {
                        let start = start as f64 / 1e9;
                        let end = end as f64 / 1e9;
                        if source.is_local_paged {
                            end > range.0 && start < range.1
                        } else {
                            start <= range.0.max(source.bounds.0) + 1e-9
                                && end + 1e-9 >= range.1.min(source.bounds.1)
                        }
                    }
                    _ => false,
                }
            };
            enum RemotePlotState<'a> {
                Painted(&'a TimelineProtocolBins),
                Unavailable(&'static str),
                Pending,
            }
            let mut unavailable_reason: Option<&'static str> = None;
            let context = source
                .context_buckets
                .as_ref()
                .filter(|data| !overview && source.is_local_paged && fits(data))
                .and_then(|data| {
                    let mut guard = source.context_geometry.lock().ok()?;
                    match guard.paint_layer(ui, rect, range, data, self.chart_style, false, true) {
                        Ok(()) => Some(data),
                        Err(reason) => {
                            unavailable_reason.get_or_insert(reason);
                            None
                        }
                    }
                });
            let painted = data
                .as_ref()
                .filter(|data| fits(data))
                .and_then(|data| {
                    let mut guard = geometry.lock().ok()?;
                    match guard.paint(ui, rect, range, data, self.chart_style, overview) {
                        Ok(()) => Some(data),
                        Err(reason) => {
                            unavailable_reason = Some(reason);
                            None
                        }
                    }
                })
                .or(context);
            let state = match (painted, unavailable_reason) {
                (Some(data), _) => RemotePlotState::Painted(data),
                (None, Some(reason)) => RemotePlotState::Unavailable(reason),
                (None, None) => RemotePlotState::Pending,
            };
            match state {
                RemotePlotState::Painted(data) => {
                    let start = data
                        .start_ns
                        .checked_sub(data.origin_ns)
                        .unwrap_or_default() as f64
                        / 1e9;
                    let step = data.width_ns as f64 / 1e9;
                    if source.is_local_paged && !overview {
                        let end = start + step * data.bins as f64;
                        let target_end = latest.unwrap_or(source.bounds.1).min(range.1);
                        if target_end - end > step.max(0.5) * 4.0 && range.1 > range.0 {
                            let to_x = |t: f64| {
                                rect.left()
                                    + ((t - range.0) / (range.1 - range.0)) as f32 * rect.width()
                            };
                            let tail_left = to_x(end).clamp(rect.left(), rect.right());
                            let tail_right = to_x(target_end).clamp(rect.left(), rect.right());
                            let tail_w = tail_right - tail_left;
                            let galley = painter.layout_no_wrap(
                                crate::i18n::tr(ui.ctx(), "Updating…", "正在更新…").to_owned(),
                                egui::FontId::proportional(10.0),
                                theme::MUTED,
                            );
                            let pill_w = galley.size().x + 12.0;
                            let pill_h = galley.size().y + 6.0;
                            if tail_w >= pill_w + 8.0 && rect.height() >= pill_h + 6.0 {
                                let pill = Rect::from_center_size(
                                    Pos2::new((tail_left + tail_right) * 0.5, rect.center().y),
                                    Vec2::new(pill_w, pill_h),
                                );
                                painter.rect(
                                    pill,
                                    6.0,
                                    with_alpha(theme::CANVAS, 224),
                                    Stroke::new(1.0_f32, theme::HAIRLINE),
                                    egui::StrokeKind::Inside,
                                );
                                painter.galley(
                                    Pos2::new(
                                        pill.center().x - galley.size().x * 0.5,
                                        pill.center().y - galley.size().y * 0.5,
                                    ),
                                    galley,
                                    theme::MUTED,
                                );
                            }
                        }
                    }
                    plot_ui::StableGrid {
                        start,
                        step,
                        bins: data.bins,
                    }
                }
                RemotePlotState::Unavailable(reason) => {
                    painter.text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        reason,
                        egui::FontId::proportional(11.0),
                        theme::MUTED,
                    );
                    plot_ui::stable_grid(range, density_bins(rect.width(), ppp))
                }
                RemotePlotState::Pending => {
                    painter.text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        crate::i18n::tr(ui.ctx(), "Waiting for range data", "等待范围数据"),
                        egui::FontId::proportional(11.0),
                        theme::MUTED,
                    );
                    plot_ui::stable_grid(range, density_bins(rect.width(), ppp))
                }
            }
        } else if let Some((first, last)) = bounds {
            let left = plot_ui::latest_pixel_edge(rect, range, first, ppp);
            let right = plot_ui::latest_pixel_edge(rect, range, latest.unwrap_or(last), ppp);
            let mut chart = ui.new_child(
                egui::UiBuilder::new()
                    .id_salt("overview-density")
                    .max_rect(rect),
            );
            chart.set_clip_rect(ui.clip_rect().intersect(Rect::from_min_max(
                Pos2::new(left.min(right), rect.top()),
                Pos2::new(right, rect.bottom()),
            )));
            if !overview && !self.packet_filters.is_empty() {
                self.paint_context_chart(&chart, rect, range);
            }
            self.paint_chart(&chart, rect, range, overview)
        } else {
            self.paint_chart(ui, rect, range, overview)
        };
        if remote.is_none() {
            if let Some((first, last)) = bounds {
                let end = latest.unwrap_or(last);
                if (end == range.1 || first == end) && end >= range.0 && end <= range.1 {
                    let endpoint_index = if !self.packet_filters.is_empty() {
                        let query = source::session_worker::FrameQuery {
                            section: self.session.active_section,
                            scope: source::session_worker::PageScope::Overall,
                            protocol: source::session_worker::ProtocolQuery::All,
                            filter: self.packet_filters.clone(),
                            text: String::new(),
                        };
                        self.session
                            .filtered_time_indices(&query, end, end.next_up())
                            .into_iter()
                            .next()
                    } else {
                        self.session
                            .time_indices(self.session.active_section, end, end.next_up())
                            .next()
                    };
                    let color = endpoint_index
                        .map(|index| protocol_color(&self.session.packets[index].protocol))
                        .or_else(|| {
                            (!overview
                                && !self.packet_filters.is_empty()
                                && self
                                    .session
                                    .time_indices(self.session.active_section, end, end.next_up())
                                    .next()
                                    .is_some())
                            .then(|| with_alpha(plot_ui::CONTEXT_SLATE, 92))
                        });
                    if let Some(color) = color {
                        if let Some(mark) = plot_ui::endpoint_pixel(rect, range, end, ppp) {
                            painter.rect_filled(mark, 0.0, color);
                        }
                    }
                }
            }
        }
        if !overview && self.main_view==MainView::Topology && !self.investigation.comparing {
            topology_ui::lens::reserve(&painter,rect,range);
        }
        let pinned_live_hairline = self.live_hairline_pinned(remote.as_ref(), overview);
        let px = |t: f64| rect.left() + ((t - range.0) / (range.1 - range.0)) as f32 * rect.width();
        if overview {
            let live_edge = self.overview_live_edge(remote.as_ref(), latest);
            if let Some((first, last)) = bounds {
                let x0 = px(first).max(rect.left());
                let x1 = px(live_edge.unwrap_or(last)).min(rect.right());
                if x1 > x0 {
                    let y = rect.top() + 2.0;
                    painter.line_segment(
                        [Pos2::new(x0, y), Pos2::new(x1, y)],
                        plot_hairline(ppp, with_alpha(TEAL, 125)),
                    );
                }
            }
            let (visible_view_start, visible_view_end) =
                self.overview_visible_view(remote.as_ref());
            let x1 = px(visible_view_start).clamp(rect.left(), rect.right());
            let x2 = px(visible_view_end).clamp(rect.left(), rect.right());
            if visible_view_start < range.1
                && visible_view_end > range.0
                && visible_view_start < visible_view_end
            {
                let interacting = response.hovered() || response.dragged() || response.has_focus();
                let frame_color = if interacting {
                    theme::ACCENT
                } else {
                    with_alpha(theme::ACCENT, 215)
                };
                for (left, right) in [(rect.left(), x1), (x2, rect.right())] {
                    if right > left {
                        painter.rect_filled(
                            Rect::from_min_max(
                                Pos2::new(left, rect.top() + 1.0),
                                Pos2::new(right, rect.bottom() - 1.0),
                            ),
                            0.0,
                            with_alpha(TIMELINE_BG, 76),
                        );
                    }
                }
                let frame = Rect::from_min_max(
                    Pos2::new(x1, rect.top() + 1.0),
                    Pos2::new(x2, rect.bottom() - 1.0),
                );
                if frame.width() < 2.0 {
                    let x = frame.center().x.clamp(rect.left(), rect.right());
                    painter.vline(x, frame.y_range(), Stroke::new(1.5_f32, frame_color));
                } else {
                    painter.rect_stroke(
                        frame,
                        4.0,
                        Stroke::new(
                            if response.has_focus() {
                                1.5_f32
                            } else {
                                1.0_f32
                            },
                            frame_color,
                        ),
                        egui::StrokeKind::Inside,
                    );
                }
                if x2 - x1 >= 16.0 {
                    let top = rect.center().y - 5.0;
                    if visible_view_start >= range.0 && visible_view_start < range.1 {
                        painter.rect_filled(
                            Rect::from_min_size(Pos2::new(x1, top), Vec2::new(3.0, 10.0)),
                            1.5,
                            theme::ACCENT,
                        );
                    }
                    if visible_view_end > range.0 && visible_view_end <= range.1 {
                        painter.rect_filled(
                            Rect::from_min_size(Pos2::new(x2 - 3.0, top), Vec2::new(3.0, 10.0)),
                            1.5,
                            theme::ACCENT,
                        );
                    }
                } else if rect.width() >= 20.0 && rect.height() >= 12.0 {
                    let grip = overview_grip(rect, x1, x2);
                    let c = grip.center();
                    let tab = Rect::from_center_size(c, Vec2::new(16.0, 10.0));
                    painter.rect_filled(tab, 4.0, frame_color);
                    for x in [c.x - 1.5, c.x + 1.5] {
                        painter.vline(
                            x,
                            c.y - 2.5..=c.y + 2.5,
                            Stroke::new(1.0_f32, Color32::WHITE),
                        );
                    }
                }
            }
        }
        let mut selection_pill_rect: Option<Rect> = None;
        if let Some((a, b)) = self
            .selection
            .filter(|_| !overview && self.track_scope == TrackScope::Overall)
        {
            let x1 = px(a.min(b)).clamp(rect.left(), rect.right());
            let x2 = px(a.max(b)).clamp(rect.left(), rect.right());
            paint_selection(
                &painter,
                Rect::from_min_max(Pos2::new(x1, rect.top()), Pos2::new(x2, rect.bottom())),
            );
            let handle_fill = if response.hovered() {
                TIME_SELECTION
            } else {
                with_alpha(TIME_SELECTION, 175)
            };
            for time in [a, b] {
                if let Some(x) = guide_x(rect, range, time, ppp) {
                    painter.vline(x, rect.y_range(), Stroke::new(1.5_f32, TIME_SELECTION));
                    for y in [rect.top() + 6.0, rect.bottom() - 6.0] {
                        let handle = Rect::from_center_size(Pos2::new(x, y), Vec2::new(8.0, 10.0));
                        painter.rect_filled(handle, 2.0, handle_fill);
                        if response.hovered() {
                            painter.vline(
                                x,
                                (y - 2.5)..=(y + 2.5),
                                Stroke::new(1.0_f32, with_alpha(Color32::WHITE, 200)),
                            );
                        }
                    }
                }
            }
            let span_width = x2 - x1;
            if span_width >= 46.0 && rect.height() >= 30.0 {
                let badge_text = format_duration((b - a).abs());
                let badge_font = theme::numeric(10.5);
                let galley = painter.layout_no_wrap(badge_text, badge_font.clone(), Color32::WHITE);
                let close_galley = painter.layout_no_wrap("×".to_owned(), badge_font, Color32::WHITE);
                let show_close = !self.selection_editing()
                    && galley.size().x + close_galley.size().x + 22.0 <= span_width - 12.0;
                let pill_w = if show_close {
                    galley.size().x + close_galley.size().x + 20.0
                } else {
                    galley.size().x + 10.0
                };
                if pill_w <= span_width - 10.0 {
                    let pill = Rect::from_center_size(
                        Pos2::new((x1 + x2) * 0.5, rect.top() + 10.5),
                        Vec2::new(pill_w, 16.0),
                    );
                    selection_pill_rect = Some(pill);
                    let close_rect = show_close.then(|| {
                        Rect::from_min_max(
                            Pos2::new(pill.right() - close_galley.size().x - 10.0, pill.top()),
                            pill.max,
                        )
                    });
                    let mut close_hovered = false;
                    if let Some(hit) = close_rect {
                        let close_resp = ui.interact(
                            hit.expand(2.0),
                            response.id.with("selection-clear-x"),
                            egui::Sense::click_and_drag(),
                        );
                        close_hovered = close_resp.hovered();
                        if close_hovered {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        if close_resp
                            .on_hover_text(crate::i18n::tr(
                                ui.ctx(),
                                "Clear time selection",
                                "清除时间选区",
                            ))
                            .clicked()
                        {
                            self.selection = None;
                            self.focused_selection = None;
                            self.rebuild_filter();
                            ui.ctx().request_repaint();
                        }
                    }
                    painter.rect_filled(
                        pill,
                        6.0,
                        with_alpha(TIME_SELECTION, if close_hovered { 245 } else { 222 }),
                    );
                    if show_close {
                        painter.galley(
                            Pos2::new(pill.left() + 6.0, pill.center().y - galley.size().y * 0.5),
                            galley,
                            Color32::WHITE,
                        );
                        let sep_x = pill.right() - close_galley.size().x - 10.0;
                        painter.vline(
                            sep_x,
                            (pill.top() + 3.0)..=(pill.bottom() - 3.0),
                            Stroke::new(1.0_f32, with_alpha(Color32::WHITE, 90)),
                        );
                        painter.galley(
                            Pos2::new(
                                pill.right() - close_galley.size().x - 5.0,
                                pill.center().y - close_galley.size().y * 0.5,
                            ),
                            close_galley,
                            Color32::WHITE,
                        );
                    } else {
                        painter.galley(
                            Pos2::new(
                                pill.center().x - galley.size().x * 0.5,
                                pill.center().y - galley.size().y * 0.5,
                            ),
                            galley,
                            Color32::WHITE,
                        );
                    }
                }
            }
        }
        if overview {
            if !response.dragged() {
                if let Some(pointer) = response
                    .hover_pos()
                    .filter(|p| rect.contains(*p) && p.x < rect.right())
                {
                    let x = pixel_edge(pointer.x, ppp);
                    painter.vline(
                        x,
                        rect.y_range(),
                        Stroke::new(1.0_f32, with_alpha(theme::ACCENT, 130)),
                    );
                    painter.circle_filled(
                        Pos2::new(x, rect.top() + 2.5),
                        2.2,
                        with_alpha(theme::ACCENT, 190),
                    );
                }
            }
        } else if !response.dragged() {
            if let Some(pointer) = response
                .hover_pos()
                .filter(|p| rect.contains(*p) && p.x < rect.right())
            {
                let x = pixel_edge(pointer.x, ppp);
                painter.vline(
                    x,
                    rect.y_range(),
                    Stroke::new(1.0_f32, with_alpha(theme::ACCENT, 130)),
                );
                painter.circle_filled(
                    Pos2::new(x, rect.top() + 2.5),
                    2.2,
                    with_alpha(theme::ACCENT, 190),
                );
            } else if let Some(hover_time) = shared_hover_time(ui.ctx()) {
                paint_synced_crosshair(&painter, rect, range, hover_time, ppp, false);
            }
        }
        let magnetic_live_ready = !overview
            && ui
                .ctx()
                .data(|data| data.get_temp::<bool>(egui::Id::new(TIMELINE_MAGNETIC_LIVE_READY_KEY)))
                .unwrap_or(false);
        if magnetic_live_ready {
            let glow_outer = Rect::from_min_max(
                Pos2::new((rect.right() - 8.0).max(rect.left()), rect.top()),
                rect.max,
            );
            painter.rect_filled(glow_outer, 0.0, with_alpha(TEAL, 26));
            let edge_bar = Rect::from_min_max(
                Pos2::new((rect.right() - 3.0).max(rect.left()), rect.top()),
                rect.max,
            );
            painter.rect_filled(edge_bar, 1.0, TEAL);
            let cue_font = egui::FontId::proportional(10.5);
            let galley = painter.layout_no_wrap(
                crate::i18n::tr(ui.ctx(), "Release to Follow Live", "释放恢复实时").to_owned(),
                cue_font,
                Color32::WHITE,
            );
            let pill_w = galley.size().x + 12.0;
            let pill_h = 18.0;
            if rect.width() >= pill_w + 10.0 && rect.height() >= pill_h + 6.0 {
                let pill = Rect::from_min_size(
                    Pos2::new(rect.right() - pill_w - 6.0, rect.center().y - pill_h * 0.5),
                    Vec2::new(pill_w, pill_h),
                );
                painter.rect_filled(pill, 6.0, with_alpha(TEAL, 232));
                painter.galley(
                    Pos2::new(
                        pill.center().x - galley.size().x * 0.5,
                        pill.center().y - galley.size().y * 0.5,
                    ),
                    galley,
                    Color32::WHITE,
                );
            }
        }
        if overview {
            let visible_view = (
                self.view.0.max(
                    remote
                        .as_ref()
                        .map_or_else(|| self.timeline_support_start(), |source| source.bounds.0),
                ),
                self.view.1,
            );
            let (before, after) = clipped_sides(visible_view, range);
            if before {
                boundary_chevron(&painter, rect, true, rect.top() + 10.0, theme::ACCENT);
            }
            if after {
                boundary_chevron(&painter, rect, false, rect.top() + 10.0, theme::ACCENT);
            }
            if let Some((a, b)) = self.selection {
                let x0 = px(a.min(b)).max(rect.left());
                let x1 = px(a.max(b)).min(rect.right());
                if x1 > x0 {
                    let band =
                        Rect::from_min_max(Pos2::new(x0, rect.top()), Pos2::new(x1, rect.bottom()));
                    painter.rect_filled(band, 0.0, with_alpha(TIME_SELECTION, 58));
                    let half_px = 0.5 / ppp;
                    for y in [
                        pixel_edge(band.top(), ppp) + half_px,
                        pixel_edge(band.bottom(), ppp) - half_px,
                    ] {
                        painter.hline(band.x_range(), y, plot_hairline(ppp, TIME_SELECTION));
                    }
                    for time in [a, b] {
                        if let Some(x) = guide_x(rect, range, time, ppp) {
                            painter.vline(x, band.y_range(), Stroke::new(1.5_f32, TIME_SELECTION));
                        }
                    }
                }
                let (before, after) = clipped_sides((a, b), range);
                if before {
                    boundary_chevron(&painter, rect, true, rect.bottom() - 7.0, TIME_SELECTION);
                }
                if after {
                    boundary_chevron(&painter, rect, false, rect.bottom() - 7.0, TIME_SELECTION);
                }
            }
        } else if self.show_comparison_guides && self.track_scope != TrackScope::Overall {
            if let Some(selection) = self.selection {
                paint_guides(&painter, rect, range, selection, ppp);
            }
        }
        if !overview && (self.track_scope == TrackScope::Overall || self.show_comparison_guides) {
            if let Some(selection) = self.selection {
                let (before, after) = clipped_sides(selection, range);
                if before {
                    boundary_chevron(&painter, rect, true, rect.bottom() - 7.0, TIME_SELECTION);
                }
                if after {
                    boundary_chevron(&painter, rect, false, rect.bottom() - 7.0, TIME_SELECTION);
                }
            }
        }
        let hairline_time = if pinned_live_hairline {
            self.live_horizon_endpoint()
        } else {
            latest
        };
        if let Some(end) = hairline_time.filter(|end| *end >= range.0 && *end <= range.1) {
            let x = if pinned_live_hairline {
                pixel_edge(
                    rect.left() + (1.0 - LIVE_TAIL_FRACTION as f32) * rect.width(),
                    ppp,
                )
                .clamp(rect.left(), rect.right())
            } else {
                plot_ui::latest_pixel_edge(rect, range, end, ppp)
            };
            painter.line_segment(
                [
                    Pos2::new(x, rect.top() + 2.0),
                    Pos2::new(x, rect.bottom() - 2.0),
                ],
                Stroke::new(1.0_f32, TEAL),
            );
            if !overview {
                let galley = painter.layout_no_wrap(
                    crate::i18n::tr(ui.ctx(), "LIVE", "最新").to_owned(),
                    egui::FontId::proportional(10.0),
                    TEAL,
                );
                let pad_x = 6.0;
                let pad_y = 3.0;
                let size = Vec2::new(galley.size().x + pad_x * 2.0, galley.size().y + pad_y * 2.0);
                let min_left = rect.left() + 4.0;
                let max_left = (rect.right() - 4.0 - size.x).max(min_left);
                let mut left = (x - 5.0 - size.x).clamp(min_left, max_left);
                let mut top = rect.top() + 3.0;
                if let Some(pill) = selection_pill_rect {
                    let candidate = Rect::from_min_size(Pos2::new(left, top), size);
                    if candidate.intersects(pill.expand(2.0)) {
                        let right_of_line = x + 5.0;
                        let right_of_pill = pill.right() + 4.0;
                        let left_of_pill = pill.left() - 4.0 - size.x;
                        if right_of_line >= right_of_pill && right_of_line <= max_left {
                            left = right_of_line;
                        } else if left_of_pill >= min_left {
                            left = left_of_pill;
                        } else if right_of_pill <= max_left {
                            left = right_of_pill;
                        } else if pill.bottom() + 2.0 + size.y <= rect.bottom() - 2.0 {
                            top = pill.bottom() + 2.0;
                        }
                    }
                }
                let badge = Rect::from_min_size(Pos2::new(left, top), size);
                painter.rect(
                    badge,
                    5.0,
                    Color32::from_rgb(236, 252, 247),
                    Stroke::new(1.0_f32, TEAL),
                    egui::StrokeKind::Inside,
                );
                painter.galley(
                    Pos2::new(
                        badge.center().x - galley.size().x * 0.5,
                        badge.center().y - galley.size().y * 0.5,
                    ),
                    galley,
                    TEAL,
                );
            }
        }
        let is_remote_only = remote.as_ref().is_some_and(|source| !source.is_local_paged);
        if !is_remote_only {
            let full_bounds = remote
                .as_ref()
                .map(|s| s.bounds)
                .unwrap_or_else(|| (f64::NEG_INFINITY, f64::INFINITY));
            if let Some(time) = self.selected_timeline_time(full_bounds) {
                if time >= range.0 && time <= range.1 {
                    let x = pixel_edge(px(time), ppp).clamp(rect.left(), rect.right());
                    let frame_num = self
                        .selected
                        .map(|idx| packet_list::display_frame_number(idx, self.remote_base_offset));
                    paint_packet_beacon(&painter, rect, x, ppp, overview, frame_num);
                } else if !overview {
                    boundary_chevron(&painter, rect, time < range.0, rect.bottom() - 8.0, theme::ACCENT);
                }
            }
        }
        if overview && self.replay_active && self.playhead >= range.0 && self.playhead <= range.1 {
            let x = pixel_edge(px(self.playhead), ppp).clamp(rect.left(), rect.right());
            painter.line_segment(
                [Pos2::new(x, rect.top()), Pos2::new(x, rect.bottom())],
                Stroke::new(1.5_f32, PURPLE),
            );
        }
        let ruler_painter = ui.painter_at(outer_rect);
        let support_start = remote
            .as_ref()
            .map_or_else(|| self.timeline_support_start(), |source| source.bounds.0)
            .max(range.0);
        if let Some((step, target)) = ruler_step(range, rect.width(), overview) {
            if let Some(origin) = remote
                .as_ref()
                .map(|source| source.origin_ns)
                .or_else(|| self.clock_origin().filter(|_| remote.is_none()))
            {
                let step_ns = (step * 1_000_000_000.0).round().max(1.0) as i128;
                let phase = origin.rem_euclid(step_ns) as f64 / 1_000_000_000.0;
                let digits = (-step.log10()).ceil().clamp(0.0, 9.0) as u8;
                let start_ns = capture_clock::relative_ns(Some(origin), support_start);
                let end_ns = capture_clock::relative_ns(Some(origin), range.1);
                let show_date = capture_clock::spans_dates(start_ns, end_ns);
                let label_y = outer_rect.top() + 2.0;
                let streaming_follow =
                    self.follow_live && (self.capture_busy() || self.is_actively_streaming());
                let (mut last_label_right, end_label_left) =
                    if !overview && !streaming_follow && support_start < range.1 {
                        // The packet list can show an independent selection; keep the viewport
                        // clock bounds on its own ruler. Live following retains regularly spaced ticks.
                        paint_viewport_clock_bounds(
                            &ruler_painter,
                            (px(support_start), rect.right()),
                            label_y,
                            (start_ns, end_ns),
                            digits.max(3),
                            show_date,
                        )
                    } else {
                        None
                    }
                    .unwrap_or((f32::NEG_INFINITY, f32::INFINITY));
                let scroll_ruler = ruler_painter.with_clip_rect(Rect::from_min_max(
                    Pos2::new(rect.left(), outer_rect.top()),
                    Pos2::new(rect.right(), outer_rect.bottom()),
                ));
                let mut ticks = ruler_times(range, step, target, phase)
                    .filter(|time| *time >= support_start)
                    .peekable();
                let fallback =
                    latest.filter(|t| ticks.peek().is_none() && *t >= range.0 && *t <= range.1);
                for (time, tick) in ticks.map(|t| (t, true)).chain(fallback.map(|t| (t, false))) {
                    let x = pixel_edge(px(time), ppp) + 0.5 / ppp;
                    let tick_top = if overview {
                        rect.bottom() - 4.0
                    } else {
                        rect.top()
                    };
                    painter.line_segment(
                        [Pos2::new(x, tick_top), Pos2::new(x, tick_top + 4.0)],
                        plot_hairline(ppp, with_alpha(theme::INK, 34)),
                    );
                    let absolute = capture_clock::relative_ns(Some(origin), time).map(|ns| {
                        if tick {
                            (ns + step_ns / 2).div_euclid(step_ns) * step_ns
                        } else {
                            ns
                        }
                    });
                    if let Some(label) = capture_clock::format_local(absolute, digits, show_date) {
                        let galley =
                            ruler_painter.layout_no_wrap(label, theme::numeric(10.5), theme::MUTED);
                        let half = galley.size().x * 0.5;
                        if half * 2.0 > rect.width() {
                            continue;
                        }
                        let left = if streaming_follow {
                            // Glide smoothly across edges while hiding/fading partial glyphs
                            // so edge-crossing timestamps never slice off leading digits (e.g. `9:41:45`).
                            x - half
                        } else {
                            x.clamp(rect.left() + half, rect.right() - half) - half
                        };
                        let right = left + half * 2.0;
                        if streaming_follow && (left < rect.left() || right > rect.right()) {
                            continue;
                        }
                        if left >= last_label_right + RULER_LABEL_GAP
                            && right + RULER_LABEL_GAP <= end_label_left
                        {
                            let target_painter = if streaming_follow {
                                &scroll_ruler
                            } else {
                                &ruler_painter
                            };
                            let label_color = if streaming_follow {
                                let edge_clearance =
                                    (left - rect.left()).min(rect.right() - right).max(0.0);
                                let fade = (edge_clearance / 18.0).clamp(0.0, 1.0);
                                theme::MUTED.gamma_multiply(fade)
                            } else {
                                theme::MUTED
                            };
                            target_painter.galley(Pos2::new(left, label_y), galley, label_color);
                            last_label_right = right;
                        }
                    }
                }
            } else if !overview && !self.session.packets.is_empty() {
                ruler_painter.text(
                    Pos2::new(rect.left() + 2.0, outer_rect.top() + 2.0),
                    egui::Align2::LEFT_TOP,
                    crate::i18n::tr(ui.ctx(), "Capture time unknown", "采集时间未知"),
                    egui::FontId::proportional(10.5),
                    theme::MUTED,
                );
            }
        }
        grid
    }

    pub(super) fn selected_timeline_time(&self, range: (f64, f64)) -> Option<f64> {
        let selected = self.selected?;
        if let Some(packet) = self.session.packets.get(selected) {
            return (packet.section == self.session.active_section
                && packet.time.is_finite()
                && packet.time >= range.0
                && packet.time <= range.1)
                .then_some(packet.time);
        }
        let provider = self.viewport_provider.as_ref().filter(|p| p.is_local())?;
        let time = self
            .detail_snapshot
            .as_ref()
            .filter(|d| {
                d.index == selected
                    && d.generation == self.session_generation
                    && Some(d.section) == provider.local_section()
            })
            .map(|d| d.relative_time)
            .or_else(|| {
                let target_id = selected as u64 + 1;
                provider
                    .rows
                    .iter()
                    .find(|row| row.packet_id == target_id)
                    .map(|row| provider.bounds.seconds(row.time_ns))
            })?;
        (time.is_finite() && time >= range.0 && time <= range.1).then_some(time)
    }
}

#[cfg(test)]
pub(super) fn draw_traffic_row(
    ui: &mut egui::Ui,
    group: &TrackGroup,
    range: (f64, f64),
    selection: Option<(f64, f64)>,
    active: bool,
    scope: TrackScope,
    bins: usize,
    chart_style: ChartStyle,
) -> Option<TrackAction> {
    let (rect, response) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), TRACK_ROW_HEIGHT),
        Sense::click_and_drag(),
    );
    let painter = ui.painter_at(rect);
    painter.rect_filled(
        rect,
        2.0,
        if active {
            theme::SELECTION
        } else {
            TIMELINE_BG
        },
    );
    let left = track_chart_left(rect);
    let gesture = detail_navigation_input(
        ui,
        &response,
        Rect::from_min_max(Pos2::new(left, rect.top()), rect.max),
        false,
    );
    let width = (rect.right() - left).max(1.0);
    let span = (range.1 - range.0).max(1e-9);
    painter
        .with_clip_rect(Rect::from_min_max(
            rect.min,
            Pos2::new(left - 4.0, rect.bottom()),
        ))
        .text(
            Pos2::new(rect.left() + TRACK_LABEL_INSET, rect.center().y),
            egui::Align2::LEFT_CENTER,
            &group.label,
            egui::FontId::proportional(10.0),
            theme::INK,
        );
    if let Some((a, b)) = selection.filter(|_| active) {
        let x1 = (left + ((a.min(b) - range.0) / span) as f32 * width).clamp(left, rect.right());
        let x2 = (left + ((a.max(b) - range.0) / span) as f32 * width).clamp(left, rect.right());
        paint_selection(
            &painter,
            Rect::from_min_max(Pos2::new(x1, rect.top()), Pos2::new(x2, rect.bottom())),
        );
    }
    let pixels_per_point = ui.ctx().pixels_per_point().max(0.1);
    let sparse = group.entries.len() as f32 <= width * pixels_per_point / 6.0;
    if sparse {
        for (_, time, proto) in &group.entries {
            let x = left + ((*time - range.0) / span) as f32 * width;
            if x >= left && x <= rect.right() {
                let pixel = 1.0 / pixels_per_point;
                let left = pixel_floor(x, pixels_per_point)
                    .min(pixel_floor(rect.right(), pixels_per_point) - pixel);
                painter.rect_filled(
                    Rect::from_min_max(
                        Pos2::new(left, pixel_edge(rect.bottom() - 18.0, pixels_per_point)),
                        Pos2::new(
                            left + pixel,
                            pixel_edge(rect.bottom() - 5.0, pixels_per_point),
                        ),
                    ),
                    0.0,
                    with_alpha(protocol_color(proto), 190),
                );
            }
        }
    } else {
        let grid = plot_ui::stable_grid(range, bins);
        let span_ns = ((span * 1e9).round() as i64).max(1);
        let stable_span = span_ns as f64 / 1e9;
        let key = plot_ui::GroupKey {
            grid,
            span_ns,
            width: width.to_bits(),
            height: rect.height().to_bits(),
            ppp: pixels_per_point.to_bits(),
            style: match chart_style {
                ChartStyle::Bars => 0,
                ChartStyle::Line => 1,
                ChartStyle::Smooth => 2,
            },
        };
        let mut geometry = group.geometry_cache.borrow_mut();
        if geometry.as_ref().is_none_or(|(old, _)| *old != key) {
            let count_key = (grid.start.to_bits(), grid.step.to_bits(), grid.bins);
            let mut cache = group.density_cache.borrow_mut();
            if cache.as_ref().is_none_or(|(old, _)| *old != count_key) {
                let mut counts = vec![[0u32; 7]; grid.bins];
                let end = grid.start + grid.step * grid.bins as f64;
                for (_, time, proto) in &group.entries {
                    if *time < grid.start || *time >= end {
                        continue;
                    }
                    let i = (((*time - grid.start) / grid.step) as usize).min(grid.bins - 1);
                    let p = protocol_bucket(proto);
                    counts[i][p] = counts[i][p].saturating_add(1);
                }
                *cache = Some((count_key, counts));
            }
            let counts = &cache.as_ref().expect("density cache initialized").1;
            let classes = counts
                .iter()
                .map(|v| v.map(|n| n as usize))
                .collect::<Vec<_>>();
            let order = plot_ui::protocol_order(&classes);
            let pixel_width = (grid.step / stable_span) as f32 * width;
            *geometry = Some((
                key,
                plot_ui::density_shape(
                    &classes,
                    order,
                    pixel_width,
                    rect.height(),
                    pixels_per_point,
                    key.style,
                    grid.step,
                ),
            ));
        }
        let mut shape = geometry
            .as_ref()
            .expect("group geometry initialized")
            .1
            .clone();
        let origin = pixel_edge(
            left + ((grid.start - range.0) / stable_span) as f32 * width,
            pixels_per_point,
        );
        shape.translate(egui::vec2(origin, rect.top()));
        painter
            .with_clip_rect(Rect::from_min_max(Pos2::new(left, rect.top()), rect.max))
            .add(shape);
    }

    let pointer = response.interact_pointer_pos();
    let clicked = response.clicked();
    let drag_started = response.drag_started_by(egui::PointerButton::Primary);
    let dragging = response.dragged_by(egui::PointerButton::Primary);
    let drag_finished = response.drag_stopped_by(egui::PointerButton::Primary);
    let at_time = |x: f32| range.0 + ((x - left) / width).clamp(0.0, 1.0) as f64 * span;
    let frame = if clicked {
        pointer.filter(|p| p.x >= left).and_then(|p| {
            let target = at_time(p.x);
            nearest_track_frame(&group.entries, target, span * 6.0 / width as f64)
        })
    } else {
        None
    };
    let drag_start = if drag_started {
        ui.input(|i| i.pointer.press_origin())
            .filter(|p| p.x >= left)
            .map(|p| at_time(p.x))
    } else {
        None
    };
    let drag_time = if dragging || drag_finished {
        pointer.map(|p| at_time(p.x))
    } else {
        None
    };
    let chart_rect = Rect::from_min_max(Pos2::new(left, rect.top()), rect.max);
    if !dragging && !drag_started {
        if let Some(p) = response
            .hover_pos()
            .filter(|p| chart_rect.contains(*p) && p.x < chart_rect.right())
        {
            set_shared_hover_time(ui.ctx(), at_time(p.x), chart_rect, true);
        }
    }
    if let Some(hover_time) = shared_hover_time(ui.ctx()) {
        paint_synced_crosshair(
            &painter,
            chart_rect,
            range,
            hover_time,
            pixels_per_point,
            false,
        );
    }
    crate::packet_list::hover_card::show(&response, || {
        let hovered = ui
            .input(|input| input.pointer.hover_pos())
            .filter(|p| chart_rect.contains(*p))
            .and_then(|p| {
                plot_ui::hover_bin(plot_ui::stable_grid(range, bins), range, chart_rect, p.x)
            })
            .map(|(start, end)| {
                let start = start.max(range.0);
                let end = end.min(range.1);
                let first = group.entries.partition_point(|entry| entry.1 < start);
                let last = group.entries.partition_point(|entry| entry.1 < end);
                let mut counts = std::collections::BTreeMap::<String, usize>::new();
                for (_, _, protocol) in &group.entries[first..last] {
                    *counts.entry(protocol.clone()).or_default() += 1;
                }
                plot_ui::format_bin_tooltip(start, end, None, counts)
            });
        Some(hovered.unwrap_or_else(|| {
            if group.label == "进程未知" || group.label == "Unknown Process" {
                crate::i18n::tr(
                    ui.ctx(),
                    "No process attribution was recorded for this capture",
                    "这次采集没有附带进程信息",
                )
                .to_owned()
            } else {
                group.label.clone()
            }
        }))
    });
    (gesture.is_some() || clicked || drag_start.is_some() || dragging || drag_finished).then_some(
        TrackAction {
            gesture,
            scope,
            clicked,
            frame,
            paged_hit: None,
            drag_start,
            drag_time,
            drag_finished,
            menu_action: None,
        },
    )
}

/// Geometry owned by one visible track. The caller discards it when the
/// track identity changes. Only inputs affecting pixels invalidate its mesh.
#[derive(Default)]
pub(super) struct IndexedTrackGeometry {
    key: Option<IndexedTrackKey>,
    geometry: plot_ui::PlacedPlot,
    points: Option<std::sync::Arc<[source::session_worker::TrackPoint]>>,
    protocol_bins: Option<std::sync::Arc<[(String, Vec<usize>)]>>,
    classes: Vec<[usize; 7]>,
    order: [usize; 7],
}

#[derive(Clone, Copy, PartialEq)]
struct IndexedTrackKey {
    revision: source::DataRevision,
    grid: plot_ui::StableGrid,
    layout: IndexedLayout,
}

#[derive(Clone, Copy, PartialEq)]
struct IndexedLayout {
    span: f64,
    width: f32,
    height: f32,
    ppp: f32,
    style: u8,
}

impl IndexedTrackGeometry {
    fn prepare(&mut self, key: IndexedTrackKey, view: &source::session_worker::TrackView) {
        if self.key == Some(key) {
            return;
        }
        let layout = key.layout;
        let grid = key.grid;
        let rebuild_layout = self.key.is_none_or(|old| {
            old.layout != layout || old.grid.step != grid.step || old.grid.bins != grid.bins
        });
        let event_ticks = plot_ui::show_event_ticks(grid.step);
        let new_points = view.points.as_ref().filter(|_| event_ticks);
        let points_changed = match (self.points.as_ref(), new_points) {
            (None, None) => false,
            (Some(old), Some(new)) => {
                let origin_changed = self.key.is_some_and(|old| old.grid.start != grid.start);
                origin_changed
                    || (!std::sync::Arc::ptr_eq(old, new)
                        && (old.len() != new.len()
                            || old.iter().zip(new.iter()).any(|(a, b)| {
                                a.time != b.time
                                    || protocol_bucket(&a.protocol) != protocol_bucket(&b.protocol)
                            })))
            }
            _ => true,
        };
        let totals = plot_ui::bucket_totals(
            view.protocol_totals
                .iter()
                .map(|(name, count)| (name.as_str(), *count)),
        );
        let order = plot_ui::protocol_order(&[totals]);
        let counts_changed = self.protocol_bins.as_ref().is_none_or(|old| {
            !std::sync::Arc::ptr_eq(old, &view.protocol_bins) && *old != view.protocol_bins
        });
        if counts_changed || rebuild_layout || points_changed || self.order != order {
            self.classes.clear();
            self.classes.resize(grid.bins, [0; 7]);
            for (protocol, counts) in view.protocol_bins.iter() {
                let bucket = protocol_bucket(protocol);
                for (values, count) in self.classes.iter_mut().zip(counts) {
                    values[bucket] = values[bucket].saturating_add(*count);
                }
            }
            let mut shape = plot_ui::density_shape(
                &self.classes,
                order,
                (grid.step / layout.span) as f32 * layout.width,
                layout.height,
                layout.ppp,
                layout.style,
                grid.step,
            );
            if let Some(points) = new_points {
                let points = points
                    .iter()
                    .filter(|point| {
                        grid.bin_index(point.time)
                            .is_some_and(|i| self.classes[i].iter().sum::<usize>() == 1)
                    })
                    .map(|point| {
                        (
                            ((point.time - grid.start) / layout.span) as f32 * layout.width,
                            protocol_bucket(&point.protocol),
                        )
                    });
                shape = plot_ui::with_event_ticks(shape, points, layout.height, layout.ppp);
            }
            self.geometry.set(shape);
        }
        self.points = new_points.cloned();
        self.order = order;
        self.protocol_bins = Some(view.protocol_bins.clone());
        self.key = Some(key);
    }
}

/// Draw a bounded indexed view. Request `view` on the absolute grid and
/// use the exact viewport for drawing, pointer selection and nearest frames.
pub(super) fn draw_indexed_traffic_row(
    ui: &mut egui::Ui,
    label: &str,
    view: &source::session_worker::TrackView,
    range: (f64, f64),
    selection: Option<(f64, f64)>,
    active: bool,
    scope: TrackScope,
    grid: plot_ui::StableGrid,
    chart_style: ChartStyle,
    overlays: LaneOverlays<'_>,
    cache: &mut IndexedTrackGeometry,
    nearest: impl FnOnce(f64, f64) -> Option<usize>,
) -> Option<TrackAction> {
    draw_lane(ui,label,range,selection,active,scope,chart_style,overlays,
        LanePlot::Memory {view,grid,cache},nearest)
}

enum LanePlot<'a> {
    Memory {
        view: &'a source::session_worker::TrackView,
        grid: plot_ui::StableGrid,
        cache: &'a mut IndexedTrackGeometry,
    },
    Paged {
        data: Option<&'a TimelineProtocolBins>,
        cache: &'a mut TimelineProtocolGeometry,
    },
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_paged_traffic_row(
    ui: &mut egui::Ui, label: &str, data: Option<&TimelineProtocolBins>,
    range: (f64, f64), selection: Option<(f64,f64)>, active: bool, scope: TrackScope,
    chart_style: ChartStyle, overlays:LaneOverlays<'_>, cache:&mut TimelineProtocolGeometry,
) -> Option<TrackAction> {
    draw_lane(ui,label,range,selection,active,scope,chart_style,overlays,
        LanePlot::Paged {data,cache},|_,_|None)
}

#[allow(clippy::too_many_arguments)]
fn draw_lane(
    ui: &mut egui::Ui,label: &str,range:(f64,f64),selection:Option<(f64,f64)>,active:bool,
    scope:TrackScope,chart_style:ChartStyle,overlays:LaneOverlays<'_>,
    mut plot: LanePlot<'_>,nearest:impl FnOnce(f64,f64)->Option<usize>,
)->Option<TrackAction>{
    let (rect, outer) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), TRACK_ROW_HEIGHT),
        Sense::hover(),
    );
    let painter = ui.painter_at(rect);
    painter.rect_filled(
        rect,
        6.0,
        if active {
            theme::SELECTION
        } else {
            TIMELINE_BG
        },
    );
    let left = track_chart_left(rect);
    let chart = Rect::from_min_max(Pos2::new(left, rect.top()), rect.max);
    let ppp = ui.ctx().pixels_per_point().max(0.1);
    let label_left = rect.left()
        + TRACK_LABEL_INSET
        + if overlays.has_expander {
            20.0
        } else {
            0.0
        };
    let label_rail_rect = Rect::from_min_max(rect.min, Pos2::new(left, rect.bottom()));
    let label_area = Rect::from_min_max(
        Pos2::new(label_left, rect.top()),
        Pos2::new(left, rect.bottom()),
    );
    let label_response = ui
        .interact(label_area, outer.id.with("track-label"), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if !active && label_response.hovered() {
        painter.rect_filled(
            label_rail_rect,
            egui::CornerRadius {
                nw: 6,
                sw: 6,
                ne: 0,
                se: 0,
            },
            theme::ROLL_OVER,
        );
    }
    painter.rect_stroke(
        chart,
        6.0,
        plot_hairline(ppp, track_edge()),
        egui::StrokeKind::Inside,
    );
    let response = ui
        .interact(
            chart,
            outer.id.with("track-controls"),
            Sense::click_and_drag(),
        )
        .on_hover_and_drag_cursor(egui::CursorIcon::Crosshair);
    let gesture = detail_navigation_input(ui, &response, chart, false);
    let width = (rect.right() - left).max(1.0);
    let span = (range.1 - range.0).max(1e-9);
    let pin_dot_space = if overlays.pinned_status_bar { 12.0 } else { 0.0 };
    let label_rect = Rect::from_min_max(
        Pos2::new(label_left, rect.top()),
        Pos2::new((left - 4.0 - pin_dot_space).max(label_left), rect.bottom()),
    );
    let primary_text_color = if active || label_response.hovered() {
        theme::ACCENT_STRONG
    } else {
        theme::INK
    };
    if let TrackScope::App(key) = &scope {
        let accent = app_accent(key);
        painter.rect_filled(
            label_rail_rect,
            egui::CornerRadius {
                nw: 6,
                sw: 6,
                ne: 0,
                se: 0,
            },
            with_alpha(accent, if active { 24 } else { 14 }),
        );
        painter.rect_filled(
            Rect::from_min_max(
                rect.min + Vec2::new(0.0, 2.0),
                Pos2::new((rect.left() + 3.0).min(left), rect.bottom() - 2.0),
            ),
            1.5,
            accent,
        );
        let lang = crate::i18n::current(ui.ctx());
        let name = key
            .as_ref()
            .and_then(|key| key.name.as_deref())
            .unwrap_or(if key.is_some() {
                crate::i18n::t(lang, "Unnamed Process", "未命名进程")
            } else {
                crate::i18n::t(lang, "Unknown Process", "进程未知")
            });
        let pid = key.as_ref().and_then(|key| key.pid);
        let name_font = egui::FontId::proportional(12.0);
        let displayed_name = compact_track_label(&painter, name, label_rect.width(), &name_font);
        if let Some(pid) = pid {
            let name_rect = Rect::from_min_max(
                label_rect.min,
                Pos2::new(label_rect.right(), label_rect.center().y + 1.0),
            );
            let pid_rect = Rect::from_min_max(
                Pos2::new(label_rect.left(), label_rect.center().y),
                label_rect.max,
            );
            let pid_text = format!("PID {pid}");
            let pid_font = egui::FontId::proportional(10.5);
            let pid_fit = compact_track_label(&painter, &pid_text, pid_rect.width(), &pid_font);
            theme::line(
                &painter,
                name_rect,
                &displayed_name,
                name_font,
                primary_text_color,
                egui::Align::Min,
            );
            if matches!(pid_fit, CompactTrackLabel::Borrowed(_)) {
                theme::line(
                    &painter,
                    pid_rect,
                    &pid_fit,
                    pid_font,
                    theme::MUTED,
                    egui::Align::Min,
                );
            } else {
                let pid_num = pid.to_string();
                let displayed_pid =
                    compact_track_label(&painter, &pid_num, pid_rect.width(), &pid_font);
                theme::line(
                    &painter,
                    pid_rect,
                    &displayed_pid,
                    pid_font,
                    theme::MUTED,
                    egui::Align::Min,
                );
            }
        } else {
            theme::line(
                &painter,
                label_rect,
                &displayed_name,
                name_font,
                primary_text_color,
                egui::Align::Min,
            );
        }
    } else if let Some((first, second)) = label.split_once("\n↔ ") {
        painter.rect_filled(
            label_rail_rect,
            egui::CornerRadius {
                nw: 6,
                sw: 6,
                ne: 0,
                se: 0,
            },
            with_alpha(theme::ACCENT, if active { 24 } else { 14 }),
        );
        painter.rect_filled(
            Rect::from_min_max(
                rect.min + Vec2::new(0.0, 2.0),
                Pos2::new((rect.left() + 3.0).min(left), rect.bottom() - 2.0),
            ),
            1.5,
            theme::ACCENT,
        );
        let second = format!("↔ {second}");
        let font = egui::FontId::proportional(11.5);
        for (text, top, bottom) in [
            (first, label_rect.top(), label_rect.center().y),
            (second.as_str(), label_rect.center().y, label_rect.bottom()),
        ] {
            let display = compact_track_label(&painter, text, label_rect.width(), &font);
            theme::line(
                &painter,
                Rect::from_min_max(
                    Pos2::new(label_rect.left(), top),
                    Pos2::new(label_rect.right(), bottom),
                ),
                &display,
                font.clone(),
                primary_text_color,
                egui::Align::Min,
            );
        }
    } else {
        if matches!(&scope, TrackScope::Custom(_)) {
            painter.rect_filled(
                label_rail_rect,
                egui::CornerRadius {
                    nw: 6,
                    sw: 6,
                    ne: 0,
                    se: 0,
                },
                with_alpha(theme::ACCENT, if active { 22 } else { 10 }),
            );
            painter.rect_filled(
                Rect::from_min_max(
                    rect.min + Vec2::new(0.0, 2.0),
                    Pos2::new((rect.left() + 3.0).min(left), rect.bottom() - 2.0),
                ),
                1.5,
                theme::ACCENT,
            );
        }
        if overlays.preparing {
            let middle = label_rect.center().y;
            let font = egui::FontId::proportional(11.0);
            let displayed = compact_track_label(&painter, label, label_rect.width(), &font);
            theme::line(
                &painter,
                Rect::from_min_max(label_rect.min, Pos2::new(label_rect.right(), middle)),
                &displayed,
                font,
                primary_text_color,
                egui::Align::Min,
            );
            theme::line(
                &painter,
                Rect::from_min_max(Pos2::new(label_rect.left(), middle), label_rect.max),
                crate::i18n::tr(ui.ctx(), "Preparing", "准备中"),
                egui::FontId::proportional(10.0),
                theme::MUTED,
                egui::Align::Min,
            );
        } else {
            let font = egui::FontId::proportional(11.0);
            let displayed = compact_track_label(&painter, label, label_rect.width(), &font);
            theme::line(
                &painter,
                label_rect,
                &displayed,
                font,
                primary_text_color,
                egui::Align::Min,
            );
        }
    }
    if overlays.pinned_status_bar && left > rect.left() + 16.0 {
        painter.circle_filled(
            Pos2::new(left - 8.0, rect.center().y),
            3.0,
            theme::ACTIVE,
        );
    }
    let end = overlays.follow_end.map_or(rect.right(), |end| {
        plot_ui::latest_pixel_edge(chart, range, end, ppp)
    });
    let support_x = plot_ui::latest_pixel_edge(chart, range, overlays.support_start, ppp);
    match &mut plot {
        LanePlot::Memory{view,grid,cache}=>{
            let grid = *grid;
    let style = match chart_style {
        ChartStyle::Bars => 0,
        ChartStyle::Line => 1,
        ChartStyle::Smooth => 2,
    };
    let layout = IndexedLayout {
        span: plot_ui::chart_span(range),
        width,
        height: rect.height(),
        ppp,
        style,
    };
    cache.prepare(
        IndexedTrackKey {
            revision: view.revision,
            grid,
            layout,
        },
        view,
    );
    let origin = left + ((grid.start - range.0) / layout.span) as f32 * width;
    let shape = cache.geometry.at(origin, rect.top(), ppp);
    painter
        .with_clip_rect(Rect::from_min_max(
            Pos2::new(support_x.min(end), rect.top()),
            Pos2::new(end, rect.bottom()),
        ))
        .add(shape);
    if grid
        .bin_index(range.1)
        .is_some_and(|i| grid.edge(i) == range.1)
        && (view.last_time == Some(range.1)
            || view
                .points
                .as_ref()
                .is_some_and(|points| points.iter().any(|point| point.time == range.1)))
    {
        if let Some(mark) = plot_ui::endpoint_pixel(chart, range, range.1, ppp) {
            painter.rect_filled(mark, 0.0, theme::INK);
        }
    }
        }
        LanePlot::Paged{data,cache}=>{
            if let Some(data)=data {
                let clip=Rect::from_min_max(Pos2::new(support_x.min(end),chart.top()),Pos2::new(end,chart.bottom()));
                let before=ui.clip_rect();
                ui.set_clip_rect(before.intersect(clip));
                if let Err(reason) = cache.paint(ui,chart,range,data,chart_style,false) {
                    painter.text(
                        chart.center(),
                        egui::Align2::CENTER_CENTER,
                        reason,
                        egui::FontId::proportional(10.5),
                        theme::MUTED,
                    );
                }
                ui.set_clip_rect(before);
            }
        }
    }
    // Draw the band and its handles over the density, as on the main chart.
    if let Some((a, b)) = selection.filter(|_| active) {
        let x1 = (left + ((a.min(b) - range.0) / span) as f32 * width).clamp(left, rect.right());
        let x2 = (left + ((a.max(b) - range.0) / span) as f32 * width).clamp(left, rect.right());
        if x2 > x1 {
            paint_selection(
                &painter,
                Rect::from_min_max(Pos2::new(x1, rect.top()), Pos2::new(x2, rect.bottom())),
            );
            for time in [a, b] {
                if let Some(x) = guide_x(chart, range, time, ppp) {
                    painter.rect_filled(
                        Rect::from_center_size(
                            Pos2::new(x, rect.top() + 7.0),
                            Vec2::new(9.0, 13.0),
                        ),
                        2.0,
                        TIME_SELECTION,
                    );
                }
            }
        }
    }
    if !active {
        if let Some(selection) = overlays.guides {
            paint_guides(&painter, chart, range, selection, ppp);
        }
    }
    let pointer = response.interact_pointer_pos();
    let clicked = response.clicked() && pointer.is_some_and(|p| p.x >= support_x);
    let drag_started = response.drag_started_by(egui::PointerButton::Primary);
    let dragging = response.dragged_by(egui::PointerButton::Primary);
    let drag_finished = response.drag_stopped_by(egui::PointerButton::Primary);
    let at_time = |x: f32| range.0 + ((x - left) / width).clamp(0.0, 1.0) as f64 * span;
    if !dragging && !drag_started {
        if let Some(p) = response
            .hover_pos()
            .filter(|p| chart.contains(*p) && p.x < chart.right())
        {
            set_shared_hover_time(ui.ctx(), at_time(p.x), chart, true);
        }
    }
    if let Some(hover_time) = shared_hover_time(ui.ctx()) {
        paint_synced_crosshair(&painter, chart, range, hover_time, ppp, false);
    }
    let frame = if clicked {
        pointer
            .filter(|p| p.x >= support_x)
            .and_then(|p| nearest(at_time(p.x), span * 12.0 / width as f64))
    } else {
        None
    };
    let drag_start = if drag_started {
        ui.input(|i| i.pointer.press_origin())
            .filter(|p| p.x >= support_x)
            .map(|p| {
                if let Some((a, b)) = selection.filter(|_| active) {
                    let (start, end) = (a.min(b), a.max(b));
                    let x_start = left + ((start - range.0) / span) as f32 * width;
                    let x_end = left + ((end - range.0) / span) as f32 * width;
                    let ds = if start >= range.0 && start <= range.1 {
                        (p.x - x_start).abs()
                    } else {
                        f32::INFINITY
                    };
                    let de = if end >= range.0 && end <= range.1 {
                        (p.x - x_end).abs()
                    } else {
                        f32::INFINITY
                    };
                    if ds.min(de) <= 8.0 {
                        return if ds <= de { end } else { start };
                    }
                }
                at_time(p.x).max(overlays.support_start)
            })
    } else {
        None
    };
    let drag_time = if dragging || drag_finished {
        pointer.map(|p| at_time(p.x).max(overlays.support_start))
    } else {
        None
    };
    let mut menu_action = None;
    if let TrackScope::Custom(id) = scope {
        let mut show_custom_menu = |ui: &mut egui::Ui| {
            let lang = crate::i18n::current(ui.ctx());
            if ui
                .add(theme::controls::menu_item(crate::i18n::t(
                    lang,
                    "Edit Rules",
                    "编辑条件",
                )))
                .clicked()
            {
                menu_action = Some(CustomTrackMenuAction::EditConditions(id));
                ui.close_menu();
            }
            if ui
                .add(theme::controls::menu_item(crate::i18n::t(
                    lang,
                    "Rename",
                    "重命名",
                )))
                .clicked()
            {
                menu_action = Some(CustomTrackMenuAction::Rename(id));
                ui.close_menu();
            }
            if ui
                .add(theme::controls::menu_item(crate::i18n::t(
                    lang, "Hide", "隐藏",
                )))
                .clicked()
            {
                menu_action = Some(CustomTrackMenuAction::Hide(id));
                ui.close_menu();
            }
            ui.separator();
            if ui
                .add(theme::controls::menu_item(crate::i18n::t(
                    lang, "Delete", "删除",
                )))
                .clicked()
            {
                menu_action = Some(CustomTrackMenuAction::Delete(id));
                ui.close_menu();
            }
        };
        label_response.context_menu(&mut show_custom_menu);
        response.context_menu(&mut show_custom_menu);
    }
    crate::packet_list::hover_card::show(&label_response, || {
        let lang = crate::i18n::current(ui.ctx());
        if let Some(detail) = overlays.tooltip {
            return Some(if detail == label {
                label.to_owned()
            } else {
                format!("{label}\n{detail}")
            });
        }
        Some(if let TrackScope::RecordedName(_, name) = &scope {
            if lang.is_en() {
                format!("Recorded name: {name}; summarizes processes with this name")
            } else {
                format!("记录名称：{name}；汇总该名称下的进程")
            }
        } else if label == "进程未知" || label == "Unknown Process" {
            crate::i18n::t(
                lang,
                "No process attribution was recorded for this capture",
                "这次采集没有附带进程信息",
            )
            .to_owned()
        } else {
            label.to_owned()
        })
    });
    crate::packet_list::hover_card::show(&response, || {
        let lang = crate::i18n::current(ui.ctx());
        if overlays.preparing {
            return Some(crate::i18n::t(lang, "Preparing track…", "正在准备轨道").into());
        }
        let pointer = ui.input(|i| i.pointer.hover_pos());
        let p=pointer.filter(|p|p.x>=support_x && p.x<end && chart.contains(*p))?;
        let at=at_time(p.x);
        let requested_bytes = byte_mode(ui.ctx());
        let (grid, series, bytes, memory_packet_only_note) = match &plot {
            LanePlot::Memory { view, grid, .. } => {
                // `TrackView` only indexes packet counts, so keep packet/s units
                // accurate and note the fallback when the global axis is 字节/秒.
                (*grid, &view.protocol_bins, false, requested_bytes)
            }
            LanePlot::Paged { data, .. } => {
                let data = data.as_ref()?;
                let Some(series) = data.series(requested_bytes) else {
                    return Some(
                        crate::i18n::t(
                            lang,
                            "Byte metrics are unavailable for this source",
                            "当前来源未提供字节统计",
                        )
                        .to_owned(),
                    );
                };
                (
                    plot_ui::StableGrid {
                        start: (data.start_ns - data.origin_ns) as f64 / 1e9,
                        step: data.width_ns as f64 / 1e9,
                        bins: data.bins,
                    },
                    series,
                    requested_bytes,
                    false,
                )
            }
        };
        let bin = grid.bin_index(at)?;
        let start = grid.edge(bin);
        let end = grid.edge(bin + 1);
        let counts = series.iter().filter_map(|(name, values)| {
            values
                .get(bin)
                .copied()
                .filter(|n| *n > 0)
                .map(|n| (name.as_str(), n))
        });
        let mut tooltip = plot_ui::format_metric_tooltip(
            bytes,
            start,
            end,
            Some(&bin_clock_caption_localized(
                lang,
                overlays.clock_origin,
                start,
                end,
            )),
            counts,
        );
        if memory_packet_only_note {
            tooltip.push_str(crate::i18n::t(
                lang,
                "\n(Multi-track currently measures pkt/s)",
                "\n（多轨当前按包/秒统计）",
            ));
        }
        Some(tooltip)
    });
    (gesture.is_some()
        || clicked
        || label_response.clicked()
        || drag_start.is_some()
        || dragging
        || drag_finished
        || menu_action.is_some())
    .then_some(TrackAction {
        gesture,
        scope,
        clicked: clicked || label_response.clicked(),
        frame,
        paged_hit: if clicked && matches!(plot,LanePlot::Paged{data:Some(_),..}) {
            pointer.filter(|p|p.x<=end).and_then(|p| timeline_local_nearest(chart,p.x,range,overlays.clock_origin?))
        } else {None},
        drag_start,
        drag_time,
        drag_finished,
        menu_action,
    })
}

#[cfg(test)]
mod indexed_tests {
    use super::*;

    #[test]
    fn timeline_content_projects_twelve_pixels_and_includes_the_exact_right_edge() {
        let rect = Rect::from_min_size(Pos2::new(50.0, 20.0), egui::vec2(120.0, 40.0));
        let origin = 1_700_000_000_000_000_000i128;
        let click = timeline_local_nearest(rect, rect.right(), (0.0, 12.0), origin).unwrap();
        assert_eq!(click.target_ns, origin + 12_000_000_000);
        assert_eq!(click.max_ns, click.target_ns);
        assert_eq!(click.min_ns, origin + 10_800_000_000);
        let center = timeline_local_nearest(rect, rect.center().x, (0.0, 12.0), origin).unwrap();
        assert_eq!(
            (center.min_ns, center.max_ns),
            (origin + 4_800_000_000, origin + 7_200_000_000)
        );
        assert!(timeline_local_nearest(rect, rect.right() + 1.0, (0.0, 12.0), origin).is_none());
    }

    #[test]
    fn local_paged_zero_match_timeline_paints_gray_context() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.chart_style = ChartStyle::Bars;
        app.view = (0.0, 2.0);
        let mut source = RemoteTimelineFrame::new(0, app.view, None);
        source.is_local_paged = true;
        let bins = TimelineProtocolBins {
            wire_bytes:None,
            origin_ns: 0,
            start_ns: 0,
            end_ns: 2_000_000_000,
            width_ns: 1_000_000_000,
            bins: 2,
            protocols: vec![("UDP".into(), vec![2, 1])].into(),
        };
        source.context_buckets = Some(bins.clone());
        let render = |app: &mut Analyzer, source: RemoteTimelineFrame| {
            set_remote_timeline_frame(&ctx, Some(source));
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
                },
            )
        };
        let gray = with_alpha(plot_ui::CONTEXT_SLATE, 26);
        fn first_mesh_with_color(output: &egui::FullOutput, color: Color32) -> Option<usize> {
            output.shapes.iter().position(|shape| {
                matches!(&shape.shape,
                egui::Shape::Mesh(mesh) if mesh.vertices.iter().any(|vertex| vertex.color == color))
            })
        }

        source.detail = Some(TimelineProtocolBins {
            protocols: Default::default(),
            ..bins.clone()
        });
        let empty = render(&mut app, source.clone());
        assert!(first_mesh_with_color(&empty, gray).is_some());
        let vivid = with_alpha(protocol_color("UDP"), 50);
        assert!(first_mesh_with_color(&empty, vivid).is_none());
        source.detail = Some(bins);
        let both = render(&mut app, source);
        assert!(
            first_mesh_with_color(&both, gray).unwrap()
                < first_mesh_with_color(&both, vivid).unwrap()
        );
    }

    #[test]
    fn shared_timeline_uses_remote_protocol_bins_and_waits_when_missing() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let origin = 1_700_000_000_000_000_000i128;
        let mut source = RemoteTimelineFrame::new(origin, (0.0, 2.0), None);
        let bins = TimelineProtocolBins {
            wire_bytes:None,
            origin_ns: origin,
            start_ns: origin,
            end_ns: origin + 2_000_000_000,
            width_ns: 1_000_000_000,
            bins: 2,
            protocols: vec![("UDP".into(), vec![2, 1])].into(),
        };
        source.overview = Some(bins.clone());
        source.detail = Some(bins);
        app.view = (0.0, 2.0);
        let render = |app: &mut Analyzer, source: RemoteTimelineFrame| {
            set_remote_timeline_frame(&ctx, Some(source));
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.timeline(ui, true);
                        app.timeline(ui, false);
                    });
                },
            )
        };
        let output = render(&mut app, source.clone());
        assert!(!output.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "等待范围数据")));
        assert!(
            output
                .shapes
                .iter()
                .filter(|shape| matches!(&shape.shape, egui::Shape::Mesh(_)))
                .count()
                >= 2
        );
        source.detail = None;
        let waiting = render(&mut app, source);
        assert_eq!(waiting.shapes.iter().filter(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "等待范围数据")).count(), 1);
        set_remote_timeline_frame(&ctx, None);
    }

    #[test]
    fn partial_bin_stops_at_the_recorded_edge_while_the_cached_plot_stays_in_place() {
        let origin = 1_700_000_000_000_000_000;
        let rect = Rect::from_min_size(egui::pos2(50., 50.), egui::vec2(600., 60.));
        let range = (-23.25, 6.75);
        for scale in [1.0, 1.25, 2.0, 2.2] {
            let ctx = egui::Context::default();
            ctx.set_pixels_per_point(scale);
            for style in [ChartStyle::Line, ChartStyle::Smooth, ChartStyle::Bars] {
                let mut cache = TimelineProtocolGeometry::default();
                let mut data = TimelineProtocolBins {
                    wire_bytes: None,
                    origin_ns: origin,
                    start_ns: origin,
                    end_ns: origin + 226_000_001,
                    width_ns: 200_000_000,
                    bins: 2,
                    protocols: vec![("UDP".into(), vec![10, 3])].into(),
                };
                for last in [226_000_000, 358_000_000] {
                    data.end_ns = origin + last + 1;
                    let out = ctx.run(egui::RawInput::default(), |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            cache.paint(ui, rect, range, &data, style, false).unwrap();
                        });
                    });
                    let clip = out.shapes.iter().find_map(|s| match s.shape {
                        egui::Shape::Mesh(_) => Some(s.clip_rect),
                        _ => None,
                    }).expect("an observed interval stays visible");
                    let latest = rect.left() + ((last as f64 / 1e9 - range.0) / 30.) as f32 * rect.width();
                    assert!(clip.right() <= latest + 0.001 && latest - clip.right() <= 1.01 / scale,
                        "right={} latest={latest} at scale={scale}", clip.right());
                }
            }
        }
    }

    #[test]
    fn external_protocol_geometry_keeps_integer_origin_and_reuses_mesh() {
        let ctx = egui::Context::default();
        let mut cache = TimelineProtocolGeometry::default();
        let origin = 1_700_000_000_000_000_000i128;
        let mut data = TimelineProtocolBins {
            wire_bytes:None,
            origin_ns: origin,
            start_ns: origin + 100_000_000,
            end_ns: origin + 300_000_000,
            width_ns: 100_000_000,
            bins: 2,
            protocols: vec![("UDP".into(), vec![1, 2])].into(),
        };
        let render = |cache: &mut TimelineProtocolGeometry, data: &TimelineProtocolBins| {
            ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let rect = Rect::from_min_size(egui::pos2(50.0, 50.0), egui::vec2(200.0, 42.0));
                    cache
                        .paint(ui, rect, (0.0, 1.0), data, ChartStyle::Bars, false)
                        .unwrap();
                });
            })
        };
        let mesh = |output: egui::FullOutput| {
            output
                .shapes
                .into_iter()
                .find_map(|shape| match shape.shape {
                    egui::Shape::Mesh(mesh) => Some(mesh),
                    _ => None,
                })
                .expect("protocol density")
        };
        let first = mesh(render(&mut cache, &data));
        let second = mesh(render(&mut cache, &data));
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        data.protocols = vec![("TCP".into(), vec![1, 2])].into();
        let changed = mesh(render(&mut cache, &data));
        assert!(!std::sync::Arc::ptr_eq(&second, &changed));
    }

    #[test]
    fn dense_lane_paints_exact_right_edge_without_nearest_query() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let data = source::sample().raw(0).unwrap();
        let mut session = Session::new_live(SourceMetadata {
            backend: "dense lane".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                (0..=1024)
                    .map(|tick| Observation {
                        timestamp_ticks: Some(tick),
                        ticks_per_second: Some(1024),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: data.len() as u32,
                        data: data.clone(),
                    })
                    .collect(),
            )
            .unwrap();
        let range = (0.0, 1.0);
        let grid = plot_ui::stable_grid(range, 100);
        let view = session.track_view(
            0,
            &PageScope::Overall,
            grid.start,
            grid.edge(grid.bins),
            grid.bins,
            1024,
        );
        assert!(view.points.is_none());
        assert_eq!(view.last_time, Some(1.0));
        let ctx = egui::Context::default();
        let mut cache = IndexedTrackGeometry::default();
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 400.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    draw_indexed_traffic_row(
                        ui,
                        "dense",
                        &view,
                        range,
                        None,
                        true,
                        TrackScope::Overall,
                        grid,
                        ChartStyle::Bars,
                        LaneOverlays::default(),
                        &mut cache,
                        |_, _| panic!("painting must not query nearest"),
                    );
                });
            },
        );
        assert!(output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Rect(rect) if rect.fill == theme::INK && rect.rect.width() > 0.0 && rect.rect.width() <= 1.0)));
    }

    #[test]
    fn single_packet_history_ends_at_its_timestamp_and_paints_a_marker() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let data = source::sample().raw(0).unwrap();
        let mut session = Session::new_live(SourceMetadata {
            backend: "single-point fixture".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![Observation {
                timestamp_ticks: Some(0),
                ticks_per_second: Some(1_000_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32,
                data,
            }])
            .unwrap();
        app.load(session, "single point".into());
        app.follow_live = false;
        let color = protocol_color(&app.session.packets[0].protocol);
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 500.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
            },
        );
        assert_eq!(app.navigation_end(), 0.0);
        assert!(app.view.0 <= 0.0 && app.view.1 >= 0.0);
        assert_eq!(app.view, (0.0, navigation::MIN_SPAN));
        assert!(output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Rect(rect) if rect.fill == color && rect.rect.width() > 0.0)));
    }

    #[test]
    fn chart_drag_leaves_follow_and_never_selects_the_live_tail() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let data = source::sample().raw(0).unwrap();
        let mut session = Session::new_live(SourceMetadata {
            backend: "drag fixture".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                [0, 10_000_000]
                    .into_iter()
                    .map(|ticks| Observation {
                        timestamp_ticks: Some(ticks),
                        ticks_per_second: Some(1_000_000),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: data.len() as u32,
                        data: data.clone(),
                    })
                    .collect(),
            )
            .unwrap();
        app.load(session, "drag fixture".into());
        app.begin_live_follow(10.0, 20.0);
        let original = app.view;
        let frame = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 500.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
                },
            )
        };
        let output = frame(&mut app, vec![]);
        let plot = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect) if rect.fill == TIMELINE_BG => Some(rect.rect),
                _ => None,
            })
            .unwrap();
        let from = Pos2::new(plot.left() + plot.width() * 0.6, plot.center().y);
        let to = Pos2::new(plot.left() + plot.width() * 0.96, plot.center().y);
        let press = egui::Event::PointerButton {
            pos: from,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        };
        frame(&mut app, vec![egui::Event::PointerMoved(from), press]);
        frame(&mut app, vec![egui::Event::PointerMoved(to)]);
        assert!(!app.follow_live);
        assert_eq!(app.view, original, "leaving follow must not jump rightward");
        let (start, end) = app.selection.unwrap();
        assert!((start - Analyzer::x_time(plot, from.x, original)).abs() < 1e-9);
        assert_eq!(end, 10.0);
    }

    #[test]
    fn selected_marker_tracks_a_valid_frame_and_includes_right_edge() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx));
        let index = 10;
        let time = app.session.packets[index].time;
        app.selected = Some(index);
        assert_eq!(app.selected_timeline_time((time - 1.0, time)), Some(time));
        app.selection = Some((time - 0.5, time));
        app.replay_active = true;
        app.follow_live = true;
        assert_eq!(app.selected_timeline_time((time - 1.0, time)), Some(time));
        assert_eq!(app.selected_timeline_time((time + 0.1, time + 1.0)), None);
        app.session.active_section = u32::MAX;
        assert_eq!(app.selected_timeline_time((time - 1.0, time)), None);
        app.selected = Some(usize::MAX);
        assert_eq!(app.selected_timeline_time((time - 1.0, time)), None);
    }

    #[test]
    fn manual_navigation_leaves_the_live_tail_at_the_data_edge() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let end = app.navigation_end();
        let live = navigation::latest(end, 2.0, LIVE_TAIL_FRACTION);
        app.follow_live = true;
        app.view = live;
        app.live_frame = Some(LiveFrame {
            end: Some(end),
            horizon: Some(end),
            detail_span: 2.0,
            overview_span: 4.0,
            overview: navigation::latest(end, 4.0, LIVE_TAIL_FRACTION),
        });
        // Panning left out of live-follow moves smoothly from the exact live
        // viewport with zero rightward jump back to `data_end`.
        app.apply_remote_timeline_gesture(DetailGesture::Pan { fraction: -0.1 }, (0.0, end));
        assert!(!app.follow_live);
        assert!((app.view.0 - (live.0 - 0.2)).abs() < 1e-9);
        assert!((app.view.1 - (live.1 - 0.2)).abs() < 1e-9);
        assert!((app.view.1 - app.view.0 - 2.0).abs() < 1e-9);

        // Zooming out of live-follow keeps the cursor anchor rock-solid.
        app.follow_live = true;
        app.view = live;
        let anchor = (live.0 + live.1) * 0.5;
        app.apply_remote_timeline_gesture(
            DetailGesture::Zoom {
                fraction: 0.5,
                factor: 0.5,
            },
            (0.0, end),
        );
        assert!(!app.follow_live);
        assert!(((app.view.0 + app.view.1) * 0.5 - anchor).abs() < 1e-9);
        assert!((app.view.1 - app.view.0 - 1.0).abs() < 1e-9);

        // Overview dragging also moves smoothly from `live` with zero jump.
        let moved = move_overview_frame(live, OverviewPart::Frame, -0.2, 0.0, end, 0.0);
        assert!((moved.0 - (live.0 - 0.2)).abs() < 1e-9);
        assert!((moved.1 - (live.1 - 0.2)).abs() < 1e-9);
    }

    #[test]
    fn bin_clock_caption_keeps_precise_boundaries_and_cross_date() {
        let (start, end) = (0..48)
            .map(|hour| (hour as f64 * 3600.0, (hour + 1) as f64 * 3600.0))
            .find(|&(start, end)| {
                capture_clock::spans_dates(
                    capture_clock::relative_ns(Some(0), start),
                    capture_clock::relative_ns(Some(0), end),
                )
            })
            .expect("a local date boundary within two days");
        let (a, b) = capture_clock::range_labels(Some(0), (start, end), 9, true).unwrap();
        assert_eq!(
            bin_clock_caption(Some(0), start, end),
            format!("{a} —\n{b}")
        );
        assert_eq!(bin_clock_caption(None, start, end), "采集时间未知");
    }

    #[test]
    fn chart_hover_keeps_padding_and_empty_capture_separate_from_observed_bins() {
        let observed = Some((2.0, 4.0));
        assert_eq!(chart_hover_time(3.0, observed, 0.01), Ok(3.0));
        assert_eq!(chart_hover_time(1.995, observed, 0.01), Ok(2.0));
        assert_eq!(chart_hover_time(4.005, observed, 0.01), Ok(4.0));
        assert_eq!(chart_hover_time(2.005, Some((2.0, 2.0)), 0.01), Ok(2.0));
        assert_eq!(
            chart_hover_time(1.9, observed, 0.01),
            Err("首条有时标报文之前")
        );
        assert_eq!(
            chart_hover_time(4.1, observed, 0.01),
            Err("末条已显示报文之后")
        );
        assert_eq!(
            chart_hover_time(3.0, None, 0.01),
            Err("当前采集段暂无带时标的报文")
        );
    }

    #[test]
    fn detail_ruler_keeps_viewport_bounds_visible_with_a_separate_selection() {
        let sizes = [
            egui::vec2(180.0, 560.0),
            egui::vec2(216.0, 560.0),
            egui::vec2(456.0, 560.0),
            egui::vec2(866.0, 900.0),
        ];
        for size in sizes {
            let ctx = egui::Context::default();
            let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
            let first_view = (1.137, 1.787);
            let advanced_view = (1.167, 1.817);
            let outside_selection = Some((3.0, 4.0));
            let frames = [
                ("offline", first_view, None, false, false),
                ("selected", first_view, outside_selection, false, false),
                ("following", first_view, outside_selection, true, true),
                ("append", advanced_view, outside_selection, true, true),
                ("history", advanced_view, outside_selection, false, true),
                ("stopped", advanced_view, outside_selection, true, false),
                ("restarted", first_view, outside_selection, true, true),
            ];
            for (state, view, selection, following, capture_busy) in frames {
                let (start, end) =
                    capture_clock::range_labels(app.clock_origin(), view, 3, false).unwrap();
                app.view = view;
                app.selection = selection;
                app.follow_live = following;
                // Exercise the same busy path used while capture writes are being drained.
                app.prepare_outstanding = usize::from(capture_busy);
                let out = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
                    },
                );
                let chart = out
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Rect(rect)
                            if rect.stroke.color == CHART_EDGE && rect.rect.width() > 60.0 =>
                        {
                            Some(rect.rect)
                        }
                        _ => None,
                    })
                    .unwrap();
                let labels: Vec<_> = out
                    .shapes
                    .iter()
                    .filter_map(|shape| {
                        let egui::Shape::Text(text) = &shape.shape else {
                            return None;
                        };
                        let bounds = text.galley.mesh_bounds.translate(text.pos.to_vec2());
                        (text.galley.text().contains(':')
                            && bounds.bottom() < chart.top()
                            && text.galley.rows.len() == 1
                            && shape.clip_rect.contains_rect(bounds))
                        .then_some((text.galley.text(), bounds))
                    })
                    .collect();
                eprintln!("{size:?} {state} chart={chart:?} ruler={labels:?}");
                assert_eq!(app.view, view);
                assert_eq!(app.selection, selection);
                let bound = |label: &str| {
                    labels
                        .iter()
                        .find_map(|&(text, bounds)| (text == label).then_some(bounds))
                };
                if size.x < 216.0 || (capture_busy && following) {
                    assert!(bound(&start).is_none() && bound(&end).is_none(), "{state}");
                    assert!(
                        !labels.is_empty(),
                        "fixed tick labels remain during {state}"
                    );
                    continue;
                }
                let left = bound(&start).expect("visible one-line start time");
                let right = bound(&end).expect("visible one-line end time");
                assert!((left.left() - chart.left()).abs() < 3.0);
                assert!((right.right() - chart.right()).abs() < 3.0);
                for (text, middle) in labels {
                    if text != start && text != end {
                        assert!(left.right() < middle.left() && middle.right() < right.left());
                    }
                }
            }
        }
    }

    #[test]
    fn overview_selection_fills_height_at_common_chart_origin() {
        for (width, height) in [(780.0, 560.0), (1280.0, 800.0)] {
            for ppp in [1.0, 2.0] {
                let ctx = egui::Context::default();
                let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
                app.overview_context = Some((0.0, 10.0));
                app.view = (1.0, 8.0);
                app.selection = Some((2.0, 6.0));
                let mut input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, height))),
                    ..Default::default()
                };
                input
                    .viewports
                    .get_mut(&egui::ViewportId::ROOT)
                    .unwrap()
                    .native_pixels_per_point = Some(ppp);
                let out = ctx.run(input.clone(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, true));
                });
                let band = out
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Rect(rect) if rect.fill == with_alpha(TIME_SELECTION, 58) => {
                            Some(rect.rect)
                        }
                        _ => None,
                    })
                    .expect("full-height selected band");
                let chart = out
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Rect(rect) if rect.stroke.color == CHART_EDGE => {
                            assert_eq!(rect.stroke.width * ppp, 1.0);
                            Some(rect.rect)
                        }
                        _ => None,
                    })
                    .unwrap();
                assert!((chart.left() - (8.0 + track_gutter(width - 16.0))).abs() < 0.01);
                assert!(out.shapes.iter().any(|shape| {
                    matches!(&shape.shape, egui::Shape::Rect(rect)
                        if rect.stroke.color == with_alpha(theme::ACCENT, 215)
                            && rect.stroke.width == 1.0
                            && chart.contains_rect(rect.rect))
                }));
                assert_eq!(out.shapes.iter().filter(|shape| {
                    matches!(&shape.shape, egui::Shape::Rect(rect)
                        if rect.fill == with_alpha(TIMELINE_BG, 76) && chart.contains_rect(rect.rect))
                }).count(), 2);
                assert_eq!(
                    out.shapes
                        .iter()
                        .filter(|shape| {
                            matches!(&shape.shape, egui::Shape::Rect(rect)
                                if rect.fill == theme::ACCENT && rect.rect.size() == Vec2::new(3.0, 10.0))
                        })
                        .count(),
                    2
                );
                assert_eq!(band.y_range(), chart.y_range());
                assert!((band.left() - (chart.left() + chart.width() * 0.2)).abs() < 0.01);
                assert!((band.right() - (chart.left() + chart.width() * 0.6)).abs() < 0.01);
                app.selection = Some((-2.0, 6.0));
                let clipped = ctx.run(input, |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, true));
                });
                let band = clipped
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Rect(rect) if rect.fill == with_alpha(TIME_SELECTION, 58) => {
                            Some(rect.rect)
                        }
                        _ => None,
                    })
                    .unwrap();
                assert!((band.left() - chart.left()).abs() < 0.01);
                let endpoint_lines: Vec<_> = clipped
                    .shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::Shape::LineSegment { points, stroke }
                            if stroke.color == TIME_SELECTION
                                && stroke.width == 1.5
                                && (points[0].y - points[1].y).abs() > 10.0 =>
                        {
                            Some(points[0].x)
                        }
                        _ => None,
                    })
                    .collect();
                assert_eq!(endpoint_lines.len(), 1);
                assert!(
                    (endpoint_lines[0] - pixel_edge(chart.left() + chart.width() * 0.6, ppp)).abs()
                        < 0.01
                );
            }
        }
    }

    #[test]
    fn startup_overview_grab_and_live_resume_preserve_both_viewports() {
        use protocol_analyzer_core::{Observation, SourceMetadata};

        let raw = source::sample().raw(0).unwrap();
        for (size, ppp) in [
            (egui::vec2(780.0, 560.0), 1.0),
            (egui::vec2(1280.0, 800.0), 2.0),
        ] {
            let ctx = egui::Context::default();
            let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
            app.load(
                Session::new_live(SourceMetadata {
                    backend: "injected clocks".into(),
                    interface: None,
                    clock: None,
                })
                .unwrap(),
                "overview fixture".into(),
            );
            let append = |app: &mut Analyzer, timestamps: &[u64]| {
                app.session
                    .append_live(
                        timestamps
                            .iter()
                            .map(|&ticks| Observation {
                                timestamp_ticks: Some(ticks),
                                ticks_per_second: Some(1_000),
                                timestamp_offset_seconds: Some(0),
                                interface_id: 0,
                                section: 0,
                                linktype: 1,
                                original_len: raw.len() as u32,
                                data: raw.clone(),
                            })
                            .collect(),
                    )
                    .unwrap();
                app.publish_live_frame();
            };
            append(&mut app, &[1_000, 3_000]);
            app.begin_live_follow(30.0, 60.0);
            let draw = |app: &mut Analyzer, events| {
                let mut input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                    events,
                    ..Default::default()
                };
                input
                    .viewports
                    .get_mut(&egui::ViewportId::ROOT)
                    .unwrap()
                    .native_pixels_per_point = Some(ppp);
                ctx.run(input, |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.timeline(ui, true);
                        app.timeline(ui, false);
                    });
                })
                .shapes
            };
            let charts = |shapes: &[egui::epaint::ClippedShape]| {
                let charts = shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::Shape::Rect(r) if r.stroke.color == CHART_EDGE => Some(r.rect),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                assert_eq!(charts.len(), 2);
                (charts[0], charts[1])
            };
            let (overview, _) = charts(&draw(&mut app, vec![]));
            let initial_view = app.view;
            let initial_overview = app.overview_range();
            let press = egui::pos2(
                overview.left() + overview.width() * 0.65,
                overview.center().y,
            );
            let button = |pos, pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            draw(
                &mut app,
                vec![egui::Event::PointerMoved(press), button(press, true)],
            );
            assert!(app.follow_live, "press alone does not leave follow");
            let left = press - egui::vec2(15.0, 0.0);
            draw(&mut app, vec![egui::Event::PointerMoved(left)]);
            assert!(!app.follow_live);
            assert_eq!(
                app.view, initial_view,
                "held at startup left bound with zero rightward jump"
            );
            assert_eq!(
                app.overview_context,
                Some(initial_overview),
                "overview context preserved without rightward jump"
            );

            // Both a genuine timestamp before the fixed origin and several new
            // latest packets arrive during the same held gesture.
            append(&mut app, &[500, 5_000, 6_000, 15_000]);
            assert_eq!(app.session.time_bounds(0), Some((-0.5, 14.0)));
            draw(&mut app, vec![]);
            assert_eq!(
                app.view, initial_view,
                "append alone cannot move the grabbed frame"
            );
            // The 15 pt overshoot was consumed at the edge. Reversing by
            // even two points must move immediately, before reaching press.
            let reverse = left + egui::vec2(2.0, 0.0);
            draw(&mut app, vec![egui::Event::PointerMoved(reverse)]);
            let nudge = 2.0 / f64::from(overview.width()) * 60.0;
            assert!((app.view.0 - initial_view.0 - nudge).abs() < 1e-9);
            let right = press + egui::vec2(34.0, 0.0);
            let delta = f64::from(right.x - left.x) / f64::from(overview.width()) * 60.0;
            draw(&mut app, vec![egui::Event::PointerMoved(right)]);
            assert!((app.view.0 - initial_view.0 - delta).abs() < 1e-9);
            assert!((app.view.1 - initial_view.1 - delta).abs() < 1e-9);
            draw(&mut app, vec![button(right, false)]);
            assert!(app.overview_drag.is_none());

            draw(&mut app, vec![egui::Event::Zoom(1.25)]);
            let overview_span = app.overview_range().1 - app.overview_range().0;
            assert!((overview_span - 48.0).abs() < 1e-9);
            app.return_to_latest();
            let mut latest = 14.0;
            let mut last_left = app.overview_range().0;
            for end in [
                14.0, 14.017, 14.742, 18.4, 27.53, 28.714, 35.986, 49.365, 63.008,
            ] {
                append(&mut app, &[775, ((end + 1.0_f64) * 1_000.0).round() as u64]);
                let shapes = draw(&mut app, vec![]);
                let (overview, detail) = charts(&shapes);
                let (left, right) = app.overview_range();
                assert!((right - left - overview_span).abs() < 1e-9);
                assert!(
                    (left - last_left - (end - latest)).abs() < 1e-9,
                    "left edge moves with published time"
                );
                assert!((app.view.1 - app.view.0 - 30.0).abs() < 1e-9);
                for chart in [overview, detail] {
                    let marker = shapes
                        .iter()
                        .find_map(|shape| match &shape.shape {
                            egui::Shape::LineSegment { points, stroke }
                                if stroke.color == TEAL
                                    && points[0].x == points[1].x
                                    && chart.contains(points[0]) =>
                            {
                                Some(points[0].x)
                            }
                            _ => None,
                        })
                        .expect("visible published latest edge");
                    let expected = chart.left() + chart.width() * 0.8;
                    assert!((marker - expected).abs() <= 1.0 / ppp);
                }
                last_left = left;
                latest = end;
            }
        }
    }

    #[test]
    fn lane_gestures_navigate_without_taking_vertical_scroll_or_primary_drag() {
        let ctx = egui::Context::default();
        let session = source::sample();
        let range = (0.0, 10.0);
        let grid = plot_ui::stable_grid(range, 64);
        let (start, end) = grid.range();
        let view = session.track_view(
            0,
            &source::session_worker::PageScope::Overall,
            start,
            end,
            grid.bins,
            1024,
        );
        let mut cache = IndexedTrackGeometry::default();
        let mut draw = |events| {
            let mut gesture = None;
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        gesture = draw_indexed_traffic_row(
                            ui,
                            "test",
                            &view,
                            range,
                            None,
                            false,
                            TrackScope::App(None),
                            grid,
                            ChartStyle::Smooth,
                            LaneOverlays::default(),
                            &mut cache,
                            |_, _| None,
                        )
                        .and_then(|action| action.gesture);
                    });
                },
            );
            gesture
        };
        let pointer = Pos2::new(300.0, 25.0);
        assert!(draw(vec![egui::Event::PointerMoved(pointer)]).is_none());
        assert!(matches!(
            draw(vec![egui::Event::Zoom(2.0)]),
            Some(DetailGesture::Zoom { factor: 0.5, .. })
        ));
        let wheel = |x, y| egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: Vec2::new(x, y),
            modifiers: egui::Modifiers::NONE,
        };
        assert!(
            matches!(draw(vec![wheel(30.0, 0.0)]), Some(DetailGesture::Pan { fraction }) if fraction < 0.0)
        );
        assert!(draw(vec![wheel(0.0, 30.0)]).is_none());
        let button = |pressed| egui::Event::PointerButton {
            pos: pointer,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        assert!(draw(vec![button(true)]).is_none());
        assert!(draw(vec![egui::Event::PointerMoved(
            pointer + Vec2::new(20.0, 0.0)
        )])
        .is_none());
        assert!(draw(vec![button(false)]).is_none());
        assert!(draw(vec![egui::Event::PointerMoved(pointer)]).is_none());
        let middle = |pressed| egui::Event::PointerButton {
            pos: pointer,
            button: egui::PointerButton::Middle,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        assert!(draw(vec![middle(true)]).is_none());
        assert!(
            matches!(draw(vec![egui::Event::PointerMoved(pointer + Vec2::new(30.0, 0.0))]), Some(DetailGesture::Drag { x: Some(x), .. }) if x > pointer.x)
        );
    }

    #[test]
    fn overview_bounds_keep_the_other_handle_fixed_and_respect_live_tail() {
        assert_eq!(
            move_overview_frame((2.0, 6.0), OverviewPart::Frame, -10.0, 0.0, 12.0, 0.0),
            (0.0, 4.0)
        );
        assert_eq!(
            move_overview_frame((2.0, 6.0), OverviewPart::Frame, 20.0, 0.0, 12.0, 0.0),
            (8.0, 12.0)
        );
        assert_eq!(
            move_overview_frame((2.0, 6.0), OverviewPart::Left, -30.0, 0.0, 12.0, 0.0),
            (0.0, 6.0)
        );
        assert_eq!(
            move_overview_frame((2.0, 6.0), OverviewPart::Right, 30.0, 0.0, 12.0, 0.0),
            (2.0, 12.0)
        );
        let (left, right) =
            move_overview_frame((2.0, 6.0), OverviewPart::Left, 30.0, 0.0, 12.0, 0.0);
        assert_eq!(right, 6.0);
        assert!((right - left - navigation::MIN_SPAN).abs() < 1e-9);
        let (left, right) =
            move_overview_frame((2.0, 6.0), OverviewPart::Right, 30.0, 0.0, 12.0, 0.18);
        assert_eq!(left, 2.0);
        assert!((right - (12.0 + 0.18 * (right - left))).abs() < 1e-9);
        let clamped = move_overview_frame((left, right), OverviewPart::Left, 10.0, 0.0, 12.0, 0.18);
        assert!((clamped.0 - left).abs() < 1e-9);
        assert!((clamped.1 - right).abs() < 1e-9);
        assert_eq!(
            move_overview_frame((0.0, 4.0), OverviewPart::Frame, -5.0, -1.0, 12.0, 0.20),
            (-1.0, 3.0)
        );
        assert_eq!(
            move_overview_frame((-22.0, 8.0), OverviewPart::Right, -1.0, 0.0, 2.0, 0.20),
            (-22.0, 7.0)
        );
        assert_eq!(
            move_overview_frame((24.0, 44.0), OverviewPart::Frame, -2.0, 0.0, 40.0, 0.0),
            (22.0, 42.0)
        );
    }

    #[test]
    fn overview_frame_and_right_handle_reach_the_coasting_live_limit() {
        let initial = (37.6, 40.6);
        let mut frame = initial;
        let mut handle = initial;
        for tick in 1..=30 {
            let now = 40.5 + f64::from(tick) / 60.0;
            let prev = frame;
            frame = move_overview_frame(
                frame,
                OverviewPart::Frame,
                0.06,
                0.0,
                now,
                LIVE_TAIL_FRACTION,
            );
            assert!(frame.1 > prev.1);
            assert!((frame.1 - (prev.1 + 0.06).min(now + 0.6)).abs() < 1e-9);

            let prev = handle;
            handle = move_overview_frame(
                handle,
                OverviewPart::Right,
                0.06,
                0.0,
                now,
                LIVE_TAIL_FRACTION,
            );
            assert_eq!(handle.0, initial.0);
            assert!(handle.1 > prev.1);
            assert!(handle.1 <= now + (handle.1 - handle.0) * LIVE_TAIL_FRACTION + 1e-9);
        }
        assert!((frame.1 - 41.6).abs() < 1e-9);
        assert!((handle.1 - (41.0 + (handle.1 - handle.0) * LIVE_TAIL_FRACTION)).abs() < 1e-9);
    }

    #[test]
    fn diagonal_trackpad_scroll_pans_instead_of_accidentally_zooming() {
        let ctx = egui::Context::default();
        let rect = Rect::from_min_size(Pos2::ZERO, Vec2::new(400.0, 120.0));
        let run = |delta: Vec2, plain_wheel: bool| {
            let mut gesture = None;
            let pointer = rect.center();
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(rect),
                    events: vec![
                        egui::Event::PointerMoved(pointer),
                        egui::Event::MouseWheel {
                            unit: egui::MouseWheelUnit::Point,
                            delta,
                            modifiers: egui::Modifiers::NONE,
                        },
                    ],
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            let response = ui.interact(
                                rect,
                                ui.id().with("diag-scroll"),
                                Sense::click_and_drag(),
                            );
                            gesture = detail_navigation_input(ui, &response, rect, plain_wheel);
                        });
                },
            );
            gesture
        };
        let _ = run(Vec2::ZERO, true);
        assert!(matches!(
            run(Vec2::new(10.0, 12.0), true),
            Some(DetailGesture::Pan { .. })
        ));
        assert!(matches!(
            run(Vec2::new(10.0, 15.0), true),
            Some(DetailGesture::Zoom { .. })
        ));
        assert!(run(Vec2::new(5.0, 20.0), false).is_none());
    }

    #[test]
    fn secondary_drag_pan_suppresses_timeline_context_menu_while_click_opens_it() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 420.0));
        let frame = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
                },
            )
        };
        let has_menu = |output: &egui::FullOutput| {
            output.shapes.iter().any(|shape| {
                matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "聚焦选区 (F)")
            })
        };
        let initial = frame(&mut app, vec![]);
        let chart = initial
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect) if rect.fill == TIMELINE_BG => Some(rect.rect),
                _ => None,
            })
            .unwrap();
        let start = chart.center();
        let dragged_end = start + Vec2::new(5.0, 0.0);
        let secondary = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(
            &mut app,
            vec![egui::Event::PointerMoved(start), secondary(start, true)],
        );
        frame(&mut app, vec![egui::Event::PointerMoved(dragged_end)]);
        let after_drag = frame(&mut app, vec![secondary(dragged_end, false)]);
        let settled = frame(&mut app, vec![]);
        assert!(!has_menu(&after_drag) && !has_menu(&settled));

        // A genuine right-click without dragging > 3px opens the context menu.
        frame(
            &mut app,
            vec![egui::Event::PointerMoved(start), secondary(start, true)],
        );
        let _ = frame(&mut app, vec![secondary(start, false)]);
        let menu = frame(&mut app, vec![]);
        assert!(has_menu(&menu));
    }

    #[test]
    fn tiny_overview_grips_stay_visible_and_do_not_extend_time() {
        let band = Rect::from_min_size(Pos2::new(64.0, 25.0), Vec2::new(1000.0, 22.0));
        let context = (0.0, 7200.0);
        for view in [
            (0.0, 30.0),
            (3585.0, 3615.0),
            (7170.0, 7200.0),
            (7199.999, 7200.0),
        ] {
            let x = |t: f64| band.left() + (t / context.1) as f32 * band.width();
            let grip = overview_grip(band, x(view.0), x(view.1));
            assert_eq!(grip.width(), 20.0);
            assert!(band.contains_rect(grip));
            for p in [grip.center(), grip.left_center(), grip.right_center()] {
                assert_eq!(
                    overview_part(p, band, context, view),
                    Some(OverviewPart::Frame)
                );
            }
            let moved = move_overview_frame(view, OverviewPart::Frame, -2.0, 0.0, 7200.0, 0.0);
            assert!((moved.1 - moved.0 - (view.1 - view.0)).abs() < 1e-9);
        }
        assert_eq!(
            overview_part(band.right_center(), band, context, (7200.0, 7230.0)),
            Some(OverviewPart::Background)
        );
        assert_eq!(
            overview_part(band.left_center(), band, context, (-30.0, 0.0)),
            Some(OverviewPart::Background)
        );
    }

    #[test]
    fn overview_background_drag_clamps_leftward_scroll() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.overview_context = Some((0.0, 16.0));
        app.view = (4.0, 8.0);
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(900.0, 360.0));
        let frame = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, true));
                },
            )
        };
        let initial = frame(&mut app, vec![]);
        let chart = initial
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect) if rect.fill == TIMELINE_BG => Some(rect.rect),
                _ => None,
            })
            .unwrap();
        let start = Pos2::new(chart.left() + 8.0, chart.center().y);
        let huge_right = Pos2::new(chart.left() + 50_000.0, chart.center().y);
        let primary = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(
            &mut app,
            vec![egui::Event::PointerMoved(start), primary(start, true)],
        );
        frame(&mut app, vec![egui::Event::PointerMoved(huge_right)]);
        let limit = app.overview_context.unwrap();
        let reverse = huge_right - Vec2::new(3.0, 0.0);
        frame(&mut app, vec![egui::Event::PointerMoved(reverse)]);
        frame(&mut app, vec![primary(reverse, false)]);
        let context = app.overview_context.expect("overview context updated");
        assert!(
            context.0 > limit.0 && context.0 - limit.0 < 0.1,
            "reverse on first input {limit:?} -> {context:?}"
        );
        assert!(
            context.0 >= app.timeline_support_start() - 16.0 * 0.25 - 1e-9,
            "leftward background drag should clamp cleanly, got {context:?}"
        );
    }

    #[test]
    fn indexed_live_clip_ends_at_latest_for_all_styles_and_dpi() {
        let session = source::sample();
        let range = (0.0, 10.0);
        let grid = plot_ui::stable_grid(range, 64);
        let (start, end) = grid.range();
        let view = session.track_view(
            0,
            &source::session_worker::PageScope::Overall,
            start,
            end,
            grid.bins,
            1024,
        );
        let original_bins = view.protocol_bins.clone();
        for ppp in [1.0, 2.0, 3.0] {
            let ctx = egui::Context::default();
            ctx.set_pixels_per_point(ppp);
            let mut cache = IndexedTrackGeometry::default();
            for style in [ChartStyle::Bars, ChartStyle::Line, ChartStyle::Smooth] {
                let mut out = None;
                for _ in 0..2 {
                    out = Some(ctx.run(
                        egui::RawInput {
                            screen_rect: Some(Rect::from_min_size(
                                Pos2::ZERO,
                                egui::vec2(780.0, 560.0),
                            )),
                            ..Default::default()
                        },
                        |ctx| {
                            egui::CentralPanel::default().show(ctx, |ui| {
                                draw_indexed_traffic_row(
                                    ui,
                                    "test",
                                    &view,
                                    range,
                                    None,
                                    false,
                                    TrackScope::App(None),
                                    grid,
                                    style,
                                    LaneOverlays {
                                        guides: None,
                                        follow_end: Some(7.3),
                                        ..LaneOverlays::default()
                                    },
                                    &mut cache,
                                    |_, _| None,
                                );
                            });
                        },
                    ));
                }
                let out = out.unwrap();
                let chart = out
                    .shapes
                    .iter()
                    .find_map(|s| match &s.shape {
                        egui::Shape::Rect(r) if r.stroke.color == track_edge() => Some(r.rect),
                        _ => None,
                    })
                    .unwrap();
                let mesh = out
                    .shapes
                    .iter()
                    .find(|s| matches!(s.shape, egui::Shape::Mesh(_) | egui::Shape::Vec(_)))
                    .unwrap();
                let edge = plot_ui::latest_pixel_edge(chart, range, 7.3, ppp);
                assert_eq!(mesh.clip_rect.right(), edge);
                assert!((edge * ppp).fract().abs() < 0.0001);
                assert!(edge <= chart.left() + chart.width() * 0.73);
            }
        }
        assert_eq!(view.protocol_bins, original_bins);
    }

    #[test]
    fn selection_guide_is_passive_and_active_handle_keeps_opposite_endpoint() {
        let session = source::sample();
        let range = (0.0, 10.0);
        let grid = plot_ui::stable_grid(range, 64);
        let (start, end) = grid.range();
        let view = session.track_view(
            0,
            &source::session_worker::PageScope::Overall,
            start,
            end,
            grid.bins,
            1024,
        );
        let ctx = egui::Context::default();
        let mut caches = [
            IndexedTrackGeometry::default(),
            IndexedTrackGeometry::default(),
        ];
        let overlays = LaneOverlays {
            guides: Some((2.0, 5.0)),
            follow_end: Some(7.0),
            ..LaneOverlays::default()
        };
        let draw = |caches: &mut [IndexedTrackGeometry; 2], events| {
            let mut action = None;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.set_max_width(458.0);
                        for (i, cache) in caches.iter_mut().enumerate() {
                            let result = draw_indexed_traffic_row(
                                ui,
                                "example",
                                &view,
                                range,
                                Some((2.0, 5.0)),
                                i == 0,
                                TrackScope::App(None),
                                grid,
                                ChartStyle::Bars,
                                overlays,
                                cache,
                                |_, _| None,
                            );
                            if i == 0 {
                                action = result;
                            } else {
                                assert!(result.is_none());
                            }
                        }
                    });
                },
            );
            (output, action)
        };
        draw(&mut caches, vec![]);
        let (out, _) = draw(&mut caches, vec![]);
        let guide_color = with_alpha(TIME_SELECTION, 160);
        let guides: Vec<_> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::LineSegment { points, stroke } if stroke.color == guide_color => {
                    Some(*points)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            guides.len(),
            2,
            "both passive guides belong to the inactive lane"
        );
        let chart = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Rect(r) if r.stroke.color == track_edge() => Some(r.rect),
                _ => None,
            })
            .unwrap();
        assert_eq!(guide_x(chart, range, -1.0, 1.0), None);
        assert_eq!(guide_x(chart, range, 11.0, 1.0), None);
        let expected_x = chart.left() + chart.width() * 0.2;
        assert!((guides[0][0].x - expected_x.round()).abs() <= 0.01);
        assert!((guides[1][0].x - chart.center().x.round()).abs() <= 0.01);
        let fills = out
            .shapes
            .iter()
            .filter(|s| matches!(&s.shape, egui::Shape::Rect(r) if r.fill.a() == SELECTION_ALPHA))
            .count();
        assert_eq!(fills, 1, "only the active lane is tinted");
        let press = egui::pos2(expected_x, 20.0);
        let moved = egui::pos2(chart.left() + chart.width() * 0.3, 20.0);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        draw(
            &mut caches,
            vec![egui::Event::PointerMoved(press), button(press, true)],
        );
        let (_, action) = draw(&mut caches, vec![egui::Event::PointerMoved(moved)]);
        let action = action.expect("drag active endpoint");
        assert_eq!(action.drag_start, Some(5.0));
        assert!((action.drag_time.unwrap() - 3.0).abs() < 0.03);
        draw(&mut caches, vec![button(moved, false)]);
    }

    #[test]
    fn compact_rail_aligns_charts_and_exposes_unclipped_track_identity() {
        let session = source::sample();
        let view = session.track_view(
            0,
            &source::session_worker::PageScope::Overall,
            0.0,
            10.0,
            64,
            1024,
        );
        let key = Some(source::AppKey {
            effective: false,
            pid: Some(41001),
            name: Some("a-very-long-application-name".into()),
        });
        let label = "a-very-long-application-name · 41001";
        for size in [egui::vec2(456.0, 560.0), egui::vec2(866.0, 900.0)] {
            let ctx = egui::Context::default();
            let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
            presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
            app.view = (0.0, 10.0);
            app.overview_context = Some(app.view);
            let mut cache = IndexedTrackGeometry::default();
            let mut frame = |time, events| {
                let mut input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                    time: Some(time),
                    events,
                    ..Default::default()
                };
                input
                    .viewports
                    .get_mut(&egui::ViewportId::ROOT)
                    .unwrap()
                    .native_pixels_per_point = Some(2.0);
                ctx.run(input, |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.timeline(ui, true);
                        app.timeline(ui, false);
                        let font = egui::FontId::proportional(12.0);
                        for name in ["demo-curl", "demo-ping"] {
                            assert_eq!(
                                compact_track_label(
                                    ui.painter(),
                                    name,
                                    track_gutter(ui.available_width()) - 10.0,
                                    &font
                                ),
                                name
                            );
                        }
                        draw_indexed_traffic_row(
                            ui,
                            label,
                            &view,
                            (0.0, 10.0),
                            Some((1.0, 2.0)),
                            true,
                            TrackScope::App(key.clone()),
                            plot_ui::StableGrid {
                                start: 0.0,
                                step: 10.0 / 64.0,
                                bins: 64,
                            },
                            ChartStyle::Bars,
                            LaneOverlays::default(),
                            &mut cache,
                            |_, _| None,
                        );
                    });
                })
            };
            let output = frame(0.0, vec![]);
            let charts: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Rect(r)
                        if r.stroke.color == CHART_EDGE || r.stroke.color == track_edge() =>
                    {
                        Some(r.rect)
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(charts.len(), 3);
            let left = charts[0].left();
            let gutter = track_gutter(size.x - 16.0);
            assert_eq!(left, 8.0 + gutter);
            assert!(gutter >= MIN_TRACK_GUTTER);
            for chart in &charts {
                assert_eq!(chart.x_range(), charts[0].x_range());
                assert_eq!(chart.right(), size.x - 8.0);
            }
            let labels: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Text(text)
                        if text.galley.job.text.contains('…')
                            || text.galley.job.text
                                == key.as_ref().unwrap().name.as_deref().unwrap()
                            || matches!(
                                text.galley.job.text.as_str(),
                                "PID 41001" | "41001" | "总览" | "包/秒" | "100" | "10k"
                            ) =>
                    {
                        Some((text.pos.x + text.galley.size().x, &text.galley.job.text))
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(labels.len(), 6);
            assert!(labels.iter().all(|(text_right, _)| *text_right < left));
            assert!(labels
                .iter()
                .any(|(_, text)| matches!(text.as_str(), "PID 41001" | "41001")));

            let mesh = output
                .shapes
                .iter()
                .position(|shape| {
                    shape.clip_rect.y_range() == charts[2].y_range()
                        && matches!(&shape.shape, egui::Shape::Mesh(m) if !m.is_empty())
                })
                .expect("visible lane density");
            let selection = output
                .shapes
                .iter()
                .position(|shape| {
                    matches!(&shape.shape, egui::Shape::Rect(rect)
                    if rect.rect.y_range() == charts[2].y_range()
                        && rect.fill == with_alpha(TIME_SELECTION, SELECTION_ALPHA))
                })
                .expect("selected lane tint");
            assert!(
                selection > mesh,
                "selection draws above the denser chart fill"
            );
            let hover = Pos2::new(left - gutter / 2.0, charts[2].center().y);
            frame(0.1, vec![egui::Event::PointerMoved(hover)]);
            let card = frame(1.0, vec![]);
            assert!(card
                .shapes
                .iter()
                .any(|shape| matches!(&shape.shape, egui::Shape::Text(text)
                if text.galley.job.text == label && text.pos.x + text.galley.size().x > left)));
        }
    }

    #[test]
    fn pinned_connection_keeps_both_port_endpoints_on_shared_track_geometry() {
        let label = connection_lane_label("192.0.2.25:49372", "192.0.2.1:49371");
        let session = source::sample();
        let view = session.track_view(
            0,
            &source::session_worker::PageScope::Overall,
            0.0,
            10.0,
            64,
            1024,
        );
        for width in [456.0, 866.0] {
            let ctx = egui::Context::default();
            let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
            let mut cache = IndexedTrackGeometry::default();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, 560.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.timeline(ui, true);
                        app.timeline(ui, false);
                        draw_indexed_traffic_row(
                            ui,
                            &label,
                            &view,
                            (0.0, 10.0),
                            None,
                            false,
                            TrackScope::Custom(1),
                            plot_ui::StableGrid {
                                start: 0.0,
                                step: 10.0 / 64.0,
                                bins: 64,
                            },
                            ChartStyle::Smooth,
                            LaneOverlays::default(),
                            &mut cache,
                            |_, _| None,
                        );
                    });
                },
            );
            let x = 8.0 + track_gutter(width - 16.0);
            let charts: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Rect(rect)
                        if rect.stroke.color == CHART_EDGE || rect.stroke.color == track_edge() =>
                    {
                        Some(rect.rect)
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(charts.len(), 3);
            assert!(charts.iter().all(|&r| r.left() == x));
            let bounds = |needle: &str, exact: bool| {
                output
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Text(text)
                            if (if exact {
                                text.galley.text() == needle
                            } else {
                                text.galley.text().contains(needle)
                            }) =>
                        {
                            let r = text.galley.mesh_bounds.translate(text.pos.to_vec2());
                            shape.clip_rect.contains_rect(r).then_some(r)
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| panic!("missing connection endpoint {needle} at {width}pt"))
            };
            let full_fit = width >= 800.0;
            let first = bounds(
                if full_fit {
                    "192.0.2.25:49372"
                } else {
                    "49372"
                },
                full_fit,
            );
            let second = bounds(
                if full_fit {
                    "↔ 192.0.2.1:49371"
                } else {
                    "49371"
                },
                full_fit,
            );
            assert!(first.bottom() < second.top());
            assert!(first.right().max(second.right()) < x);
            eprintln!(
                "{width}pt gutter={}pt first={first:?} second={second:?}",
                x - 8.0
            );
        }
    }

    #[test]
    fn colliding_application_names_keep_distinct_visible_suffixes() {
        let session = source::sample();
        let view = session.track_view(
            0,
            &source::session_worker::PageScope::Overall,
            0.0,
            10.0,
            64,
            1024,
        );
        let keys: Vec<_> = [
            ("com.example.analytics.worker-01", 41001),
            ("com.example.analytics.worker-05", 41005),
        ]
        .into_iter()
        .map(|(name, pid)| {
            Some(source::AppKey {
                effective: false,
                pid: Some(pid),
                name: Some(name.into()),
            })
        })
        .collect();
        assert_eq!(app_accent(&keys[0]), app_accent(&keys[1]));
        for scale in [1.0, 2.0] {
            let ctx = egui::Context::default();
            ctx.set_pixels_per_point(scale);
            let mut caches = [
                IndexedTrackGeometry::default(),
                IndexedTrackGeometry::default(),
            ];
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(474.0, 560.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let lane_rect =
                            Rect::from_min_size(ui.cursor().min, egui::vec2(458.0, 100.0));
                        let mut lane_ui = ui.new_child(egui::UiBuilder::new().max_rect(lane_rect));
                        assert_eq!(
                            compact_track_label(
                                lane_ui.painter(),
                                "Safari",
                                84.0,
                                &egui::FontId::proportional(12.0)
                            ),
                            "Safari"
                        );
                        for (key, cache) in keys.iter().zip(caches.iter_mut()) {
                            let label = key.as_ref().unwrap().name.as_ref().unwrap();
                            draw_indexed_traffic_row(
                                &mut lane_ui,
                                label,
                                &view,
                                (0.0, 10.0),
                                None,
                                false,
                                TrackScope::App(key.clone()),
                                plot_ui::StableGrid {
                                    start: 0.0,
                                    step: 10.0 / 64.0,
                                    bins: 64,
                                },
                                ChartStyle::Bars,
                                LaneOverlays::default(),
                                cache,
                                |_, _| None,
                            );
                        }
                    });
                },
            );
            let row = output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Rect(rect)
                        if rect.fill == TIMELINE_BG
                            && (rect.rect.height() - TRACK_ROW_HEIGHT).abs() < 0.1 =>
                    {
                        Some(rect.rect)
                    }
                    _ => None,
                })
                .expect("actual application row");
            let chart_left = row.left() + track_gutter(row.width());
            let mut names = Vec::new();
            let mut pids = Vec::new();
            for shape in &output.shapes {
                if let egui::Shape::Text(text) = &shape.shape {
                    let displayed: String = text
                        .galley
                        .rows
                        .iter()
                        .flat_map(|row| row.glyphs.iter().map(|glyph| glyph.chr))
                        .collect();
                    if text.galley.job.text.contains('…') {
                        assert_eq!(displayed, text.galley.job.text);
                        assert!(
                            shape.clip_rect.right() <= chart_left + 1.0 / scale,
                            "clip={} expected={} scale={} text={}",
                            shape.clip_rect.right(),
                            chart_left,
                            scale,
                            displayed
                        );
                        names.push(displayed);
                    } else if let Some(pid) = displayed.strip_prefix("PID ") {
                        assert!(
                            shape.clip_rect.right() <= chart_left + 1.0 / scale,
                            "clip={} expected={} scale={} text={}",
                            shape.clip_rect.right(),
                            chart_left,
                            scale,
                            displayed
                        );
                        pids.push(pid.to_owned());
                    } else if displayed.chars().all(|c| c.is_ascii_digit()) {
                        assert!(
                            shape.clip_rect.right() <= chart_left + 1.0 / scale,
                            "clip={} expected={} scale={} text={}",
                            shape.clip_rect.right(),
                            chart_left,
                            scale,
                            displayed
                        );
                        pids.push(displayed);
                    }
                }
            }
            assert_eq!(
                names.len(),
                2,
                "row={row:?}, texts={:?}",
                output
                    .shapes
                    .iter()
                    .filter_map(|s| match &s.shape {
                        egui::Shape::Text(t) => Some(t.galley.text()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            );
            assert_ne!(names[0], names[1]);
            assert!(names[0].ends_with("01") && names[1].ends_with("05"));
            assert_eq!(pids, ["41001", "41005"]);
        }
    }

    #[test]
    fn selection_and_app_accents_keep_bounded_contrast_and_geometry() {
        fn luminance(color: Color32) -> f64 {
            let channel = |n: u8| {
                let s = f64::from(n) / 255.0;
                if s <= 0.04045 {
                    s / 12.92
                } else {
                    ((s + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
        }
        let contrast = |a, b| {
            let (a, b) = (luminance(a), luminance(b));
            (a.max(b) + 0.05) / (a.min(b) + 0.05)
        };
        assert!(contrast(CHART_EDGE, TIMELINE_BG) < contrast(TIME_SELECTION, TIMELINE_BG));
        assert!(contrast(theme::ACCENT, TIMELINE_BG) >= 3.0);
        assert!(contrast(TIME_SELECTION, TIMELINE_BG) >= 3.0);
        assert!(contrast(theme::INK, TIMELINE_BG) >= 4.5);
        assert!(contrast(theme::MUTED, TIMELINE_BG) >= 4.5);
        let app = |name: &str, pid| {
            Some(source::AppKey {
                effective: false,
                pid: Some(pid),
                name: Some(name.into()),
            })
        };
        let curl = app("demo-curl", 41001);
        assert_eq!(app_accent(&curl), app_accent(&curl.clone()));
        assert_ne!(app_accent(&curl), app_accent(&app("demo-ping", 42002)));
        assert_eq!(SELECTION_ALPHA, 72);

        // The timeline uses a fixed light plot surface even when egui's outer
        // visuals are dark; the same selection geometry is used at each DPI.
        for theme in [egui::Theme::Light, egui::Theme::Dark] {
            for ppp in [1.0, 2.0, 3.0] {
                let ctx = egui::Context::default();
                ctx.set_theme(theme);
                ctx.set_pixels_per_point(ppp);
                let area = Rect::from_min_size(Pos2::new(20.0, 20.0), egui::vec2(80.0, 40.0));
                let output = ctx.run(Default::default(), |ctx| {
                    egui::CentralPanel::default()
                        .show(ctx, |ui| paint_selection(ui.painter(), area));
                });
                let selection_shapes: Vec<_> = output
                    .shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::Shape::Rect(rect) if rect.rect == area => Some(rect),
                        _ => None,
                    })
                    .collect();
                assert_eq!(selection_shapes.len(), 2);
                assert!(selection_shapes
                    .iter()
                    .any(|shape| shape.fill.a() == SELECTION_ALPHA));
                assert!(
                    selection_shapes
                        .iter()
                        .any(|shape| shape.stroke.color == TIME_SELECTION
                            && shape.stroke.width == 1.5)
                );
            }
        }
    }

    #[test]
    fn toolbar_navigation_handles_visible_changed_and_cleared_selection() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.view = (1.0, 9.0);
        app.selection = Some((3.0, 5.0));
        let render = |app: &mut Analyzer| {
            ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.timeline_selection_navigation(ui);
                });
            })
        };
        let contains = |output: &egui::FullOutput, label: &str| {
            output.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == label)
        })
        };
        assert!(contains(&render(&mut app), "定位选区"));
        let original = app.view;
        app.focus_selection();
        assert!(contains(&render(&mut app), "上一视图"));
        app.previous_view();
        assert_eq!(app.view, original);
        app.focus_selection();
        app.selection = Some((4.0, 6.0));
        let changed = render(&mut app);
        assert!(contains(&changed, "定位选区"));
        assert!(!contains(&changed, "上一视图"));
        app.selection = None;
        let cleared = render(&mut app);
        assert!(!contains(&cleared, "定位选区"));
        assert!(!contains(&cleared, "上一视图"));
    }

    #[test]
    fn toolbar_selection_navigation_preserves_range_and_keeps_rate_scale_visible() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.view = (6.0, 8.0);
        app.selection = Some((3.0, 5.0));
        let frame = |app: &mut Analyzer, events| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            };
            ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.horizontal(|ui| app.timeline_selection_navigation(ui));
                    app.timeline(ui, false);
                });
            })
        };
        let press = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        for (caption, expected_view, expected_back) in [
            ("定位选区", (3.0, 5.0), Some((6.0, 8.0))),
            ("上一视图", (6.0, 8.0), None),
        ] {
            let ready = frame(&mut app, vec![]);
            let chart = ready
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Rect(rect) if rect.fill == TIMELINE_BG => Some(rect.rect),
                    _ => None,
                })
                .unwrap();
            let label = |expected: &str| {
                ready
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Text(text) if text.galley.text() == expected => {
                            Some(text.galley.mesh_bounds.translate(text.pos.to_vec2()))
                        }
                        _ => None,
                    })
                    .unwrap()
            };
            let button = label(caption);
            assert!(button.bottom() < chart.top());
            assert!(label("100").right() < chart.left());
            assert!(label("10k").right() < chart.left());
            let pointer = button.center();
            frame(
                &mut app,
                vec![egui::Event::PointerMoved(pointer), press(pointer, true)],
            );
            frame(&mut app, vec![press(pointer, false)]);
            assert_eq!(app.view, expected_view);
            assert_eq!(app.selection, Some((3.0, 5.0)));
            assert_eq!(app.previous_view, expected_back);
        }
    }

    #[test]
    fn ruler_needs_explicit_replay_and_escape_keeps_selection_and_frame_evidence() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let view = (1.0, 9.0);
        let selection = Some((3.0, 5.0));
        app.view = view;
        app.track_scope = TrackScope::App(None);
        app.selection = selection;
        let render = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
                },
            )
        };
        let first = render(&mut app, vec![]);
        let chart = first
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect) if rect.fill == TIMELINE_BG => Some(rect.rect),
                _ => None,
            })
            .unwrap();
        let point = |time: f64, y| {
            egui::pos2(
                chart.left() + ((time - view.0) / (view.1 - view.0)) as f32 * chart.width(),
                y,
            )
        };
        let click = |app: &mut Analyzer, pos| {
            let event = |pressed| egui::Event::PointerButton {
                pos,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            render(app, vec![egui::Event::PointerMoved(pos), event(true)]);
            render(app, vec![event(false)]);
        };
        let ruler_y = chart.top() - 8.0;
        let playhead = app.playhead;
        click(&mut app, point(4.0, ruler_y));
        assert!(!app.replay_active && !app.drawer_open);
        assert_eq!(app.playhead, playhead);

        app.replay_start();
        app.replay_active = true;
        click(&mut app, point(7.0, ruler_y));
        assert!(app.playing);
        assert_eq!(app.playhead, 3.0);
        click(&mut app, point(4.25, ruler_y));
        assert!(!app.playing);
        assert!((app.playhead - 4.25).abs() < 1e-6);
        let escape = || {
            vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }]
        };
        for overlay in 0..4 {
            click(&mut app, point(4.25, ruler_y));
            app.command_palette.open = overlay == 0;
            app.show_settings = overlay == 1;
            app.filter_panel_open = overlay == 2;
            app.drawer_open = overlay == 3;
            render(&mut app, escape());
            assert!(app.replay_active);
            assert!(ctx.input(|input| input.key_pressed(egui::Key::Escape)));
            app.command_palette.close();
            app.show_settings = false;
            app.filter_panel_open = false;
            app.drawer_open = false;
        }
        click(&mut app, point(4.25, ruler_y));
        let exited = render(&mut app, escape());
        assert!(!app.replay_active);
        assert!(exited.shapes.iter().all(|shape| !matches!(&shape.shape,
            egui::Shape::LineSegment { stroke, .. } if stroke.color == PURPLE)));
        click(&mut app, point(4.1, chart.center().y));
        assert!(app.drawer_open);
        assert_eq!(app.selected, Some(41));
        assert_eq!(app.selection, selection);
        assert!(matches!(&app.track_scope, TrackScope::App(None)));
        assert_eq!(app.view, view);
    }

    #[test]
    fn compact_chart_keeps_range_drag_across_window_resize() {
        assert_eq!(detail_timeline_height(400.0), 62.0);
        assert_eq!(detail_timeline_height(560.0), 62.0);
        assert_eq!(detail_timeline_height(720.0), 108.0);
        assert_eq!(detail_timeline_height(800.0), 108.0);

        let ctx = egui::Context::default();
        let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.view = (2.0, 12.0);
        let run = |app: &mut Analyzer, height, events| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, height))),
                events,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
            });
        };
        let chart_left = 8.0 + track_gutter(780.0 - 16.0);
        let start = egui::pos2(chart_left + 52.0, 50.0);
        let end = egui::pos2(chart_left + 172.0, 50.0);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        run(&mut app, 560.0, vec![]);
        run(
            &mut app,
            560.0,
            vec![egui::Event::PointerMoved(start), button(start, true)],
        );
        run(&mut app, 800.0, vec![egui::Event::PointerMoved(end)]);
        run(&mut app, 800.0, vec![button(end, false)]);
        let (a, b) = app.selection.expect("range drag survives resize");
        assert!(b > a);
        assert_eq!(app.view, (2.0, 12.0));
    }

    #[test]
    fn overview_keyboard_zoom_preserves_center_and_leaves_live_follow() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(source::sample(), "test".into());
        app.view = (2.0, 8.0);
        app.overview_context = Some((0.0, 10.0));
        let frame = |app: &mut Analyzer, events| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
                events,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, true));
            });
        };
        let pointer = egui::pos2(500.0, 35.0);
        let button = |pressed| egui::Event::PointerButton {
            pos: pointer,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(&mut app, vec![]);
        frame(
            &mut app,
            vec![egui::Event::PointerMoved(pointer), button(true)],
        );
        frame(&mut app, vec![button(false)]);
        app.follow_live = true;
        let center = (app.view.0 + app.view.1) * 0.5;
        frame(
            &mut app,
            vec![egui::Event::Key {
                key: egui::Key::Plus,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert!(((app.view.0 + app.view.1) * 0.5 - center).abs() < 1e-9);
        assert!((app.view.1 - app.view.0 - 4.8).abs() < 1e-9);
        assert!(!app.follow_live);
    }

    #[test]
    fn chart_applies_pinch_wheel_and_horizontal_scroll_before_painting() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.view = (4.0, 12.0);
        app.follow_live = true;
        let frame = |app: &mut Analyzer, events| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
                events,
                ..Default::default()
            };
            let out = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
            });
            out.shapes
                .into_iter()
                .find_map(|shape| match shape.shape {
                    egui::Shape::Mesh(mesh) => Some(mesh),
                    _ => None,
                })
                .expect("chart mesh")
        };
        let wheel = |x, y| egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(x, y),
            modifiers: egui::Modifiers::NONE,
        };
        let _ = frame(&mut app, vec![]);
        let original = app.view;
        let _ = frame(
            &mut app,
            vec![
                egui::Event::PointerMoved(egui::pos2(40.0, 30.0)),
                egui::Event::Zoom(1.25),
            ],
        );
        assert_eq!(app.view, original);
        assert!(app.follow_live);
        let pointer = egui::pos2(325.0, 35.0);
        let when = frame(
            &mut app,
            vec![
                egui::Event::PointerMoved(pointer),
                egui::Event::Zoom(1.25),
                wheel(0.0, 4.0),
            ],
        );
        let zoomed = app.view;
        assert!(!app.follow_live);
        assert!((zoomed.1 - zoomed.0 - 6.4).abs() < 1e-9);
        assert!(std::sync::Arc::ptr_eq(&when, &frame(&mut app, vec![])));
        let when = frame(&mut app, vec![wheel(0.0, 4.0)]);
        let wheeled = app.view;
        assert!(wheeled.1 - wheeled.0 < zoomed.1 - zoomed.0);
        assert!(std::sync::Arc::ptr_eq(&when, &frame(&mut app, vec![])));
        let when = frame(&mut app, vec![wheel(14.0, 1.0)]);
        assert!(app.view.0 < wheeled.0);
        assert!(((app.view.1 - app.view.0) - (wheeled.1 - wheeled.0)).abs() < 1e-9);
        assert!(std::sync::Arc::ptr_eq(&when, &frame(&mut app, vec![])));
        assert_eq!(app.selection, None);
    }

    #[test]
    fn out_of_range_append_keeps_the_indexed_mesh_and_late_append_rebuilds() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        use source::session_worker::PageScope;
        let bytes = source::sample().raw(0).unwrap();
        let packet = |time| Observation {
            timestamp_ticks: Some(time),
            ticks_per_second: Some(1024),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        };
        for step in [1.0, 1.0 / 1024.0] {
            let mut session = Session::new_live(SourceMetadata {
                backend: "test".into(),
                interface: None,
                clock: None,
            })
            .unwrap();
            session.append_live(vec![packet(0), packet(1)]).unwrap();
            let mut cache = IndexedTrackGeometry::default();
            let grid = plot_ui::StableGrid {
                start: 0.0,
                step,
                bins: 3,
            };
            let layout = IndexedLayout {
                span: 3.0 * step,
                width: 900.0,
                height: 108.0,
                ppp: 1.25,
                style: 2,
            };
            let render = |session: &Session, cache: &mut IndexedTrackGeometry| {
                let (start, end) = grid.range();
                let view = session.track_view(0, &PageScope::Overall, start, end, grid.bins, 1024);
                cache.prepare(
                    IndexedTrackKey {
                        revision: view.revision,
                        grid,
                        layout,
                    },
                    &view,
                );
                let shape = cache.geometry.at(95.7, 12.5, layout.ppp);
                let density = match shape {
                    egui::Shape::Vec(layers) if plot_ui::show_event_ticks(step) => {
                        assert_eq!(layers.len(), 2);
                        layers.into_iter().next().unwrap()
                    }
                    density => density,
                };
                let egui::Shape::Mesh(mesh) = density else {
                    panic!("expected density mesh")
                };
                mesh
            };
            let first = render(&session, &mut cache);
            session.append_live(vec![packet(8192)]).unwrap();
            let second = render(&session, &mut cache);
            assert!(std::sync::Arc::ptr_eq(&first, &second));
            session.append_live(vec![packet(2)]).unwrap();
            let third = render(&session, &mut cache);
            assert!(!std::sync::Arc::ptr_eq(&second, &third));
            assert_ne!(second.vertices, third.vertices);
        }
    }

    #[test]
    fn indexed_track_reuses_and_invalidates_geometry_and_queries_only_on_click() {
        use source::session_worker::PageScope;
        let session = source::sample();
        let ctx = egui::Context::default();
        let mut cache = IndexedTrackGeometry::default();
        let calls = std::cell::Cell::new(0);
        let frame = |cache: &mut IndexedTrackGeometry, events, range| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
                events,
                ..Default::default()
            };
            let grid = plot_ui::stable_grid(range, 100);
            let (start, end) = grid.range();
            let view = session.track_view(0, &PageScope::Overall, start, end, grid.bins, 1024);
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    draw_indexed_traffic_row(
                        ui,
                        "example",
                        &view,
                        range,
                        None,
                        true,
                        TrackScope::Overall,
                        grid,
                        ChartStyle::Bars,
                        LaneOverlays::default(),
                        cache,
                        |_, _| {
                            calls.set(calls.get() + 1);
                            Some(4)
                        },
                    );
                });
            });
        };
        frame(&mut cache, vec![], (0.0, 10.0));
        let first = cache.key;
        frame(&mut cache, vec![], (0.0, 10.0));
        assert!(cache.key == first);
        assert_eq!(calls.get(), 0);
        frame(&mut cache, vec![], (0.0, 9.0));
        assert!(cache.key != first);
        let center = egui::pos2(548.0, 50.0);
        let press = |pressed| egui::Event::PointerButton {
            pos: center,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::default(),
        };
        frame(
            &mut cache,
            vec![egui::Event::PointerMoved(center), press(true)],
            (0.0, 10.0),
        );
        frame(
            &mut cache,
            vec![egui::Event::PointerMoved(center), press(false)],
            (0.0, 10.0),
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn overview_keeps_teal_latest_hairline_without_text_label() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let origin = 1_700_000_000_000_000_000i128;
        let mut source = RemoteTimelineFrame::new(origin, (0.0, 10.0), Some(10.0));
        let bins = TimelineProtocolBins {
            wire_bytes:None,
            origin_ns: origin,
            start_ns: origin,
            end_ns: origin + 10_000_000_000,
            width_ns: 1_000_000_000,
            bins: 10,
            protocols: vec![("TCP".into(), vec![1; 10])].into(),
        };
        source.overview = Some(bins.clone());
        source.detail = Some(bins);
        app.view = (0.0, 10.0);
        app.follow_live = true;
        set_remote_timeline_frame(&ctx, Some(source));
        let render = |app: &mut Analyzer, overview: bool| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.timeline(ui, overview);
                    });
                },
            )
        };
        let overview_out = render(&mut app, true);
        let detail_out = render(&mut app, false);
        let has_teal_line = |out: &egui::FullOutput| {
            out.shapes.iter().any(|shape| {
                matches!(&shape.shape, egui::Shape::LineSegment { stroke, .. } if stroke.color == TEAL)
            })
        };
        let has_latest_text = |out: &egui::FullOutput| {
            out.shapes.iter().any(|shape| {
                matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "最新")
            })
        };
        assert!(has_teal_line(&overview_out));
        assert!(!has_latest_text(&overview_out));
        assert!(has_teal_line(&detail_out));
        assert!(has_latest_text(&detail_out));
        set_remote_timeline_frame(&ctx, None);
    }

    #[test]
    fn detail_crosshair_hud_sync_hairline_magnetic_cue_and_filtered_click_jump() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
            backend: "synthetic".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        // Frame 0: TCP at t=0.0s; Frame 1: TCP at t=1.0s; Frame 2: UDP at t=1.05s; Frame 3: UDP at t=2.0s
        let tcp_bytes = vec![
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
            0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00, 10, 0, 0, 1,
            10, 0, 0, 2, 0x01, 0xbb, 0xc3, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0x00, 0,
            0, 0, 0,
        ];
        let udp_bytes = vec![
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x02, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 10, 0, 0, 1,
            10, 0, 0, 2, 0x00, 0x35, 0xc3, 0x51, 0x00, 0x08, 0x00, 0x00,
        ];
        session
            .append_live(vec![
                protocol_analyzer_core::Observation {
                    timestamp_ticks: Some(0),
                    ticks_per_second: Some(1_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: tcp_bytes.len() as u32,
                    data: tcp_bytes.clone(),
                },
                protocol_analyzer_core::Observation {
                    timestamp_ticks: Some(1_000),
                    ticks_per_second: Some(1_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: tcp_bytes.len() as u32,
                    data: tcp_bytes,
                },
                protocol_analyzer_core::Observation {
                    timestamp_ticks: Some(1_030),
                    ticks_per_second: Some(1_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: udp_bytes.len() as u32,
                    data: udp_bytes.clone(),
                },
                protocol_analyzer_core::Observation {
                    timestamp_ticks: Some(2_000),
                    ticks_per_second: Some(1_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: udp_bytes.len() as u32,
                    data: udp_bytes,
                },
            ])
            .unwrap();
        app.load(session, "hud-test".into());
        app.follow_live = false;
        app.view = (0.0, 2.0);

        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 480.0));
        let run = |app: &mut Analyzer, events: Vec<egui::Event>| {
            let mut chart_rect = Rect::NOTHING;
            let out = ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let before = ui.cursor().min;
                        app.timeline(ui, false);
                        chart_rect = Rect::from_min_max(
                            Pos2::new(
                                before.x + track_gutter(ui.max_rect().width()),
                                before.y + RULER_HEIGHT,
                            ),
                            Pos2::new(ui.max_rect().right(), before.y + 62.0),
                        );
                    });
                },
            );
            (out, chart_rect)
        };

        // 1. Prime layout and verify magnetic live-edge cue renders when armed.
        ctx.data_mut(|d| d.insert_temp(egui::Id::new(TIMELINE_MAGNETIC_LIVE_READY_KEY), true));
        let (mag_out, chart_rect) = run(&mut app, Vec::new());
        assert!(mag_out.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Text(t) if t.galley.text() == "释放恢复实时"
        )));
        ctx.data_mut(|d| d.insert_temp(egui::Id::new(TIMELINE_MAGNETIC_LIVE_READY_KEY), false));

        // 2. Hover directly over t=1.0s: 0ms instant HUD & synced hover time appear immediately.
        let hover_pt = Pos2::new(chart_rect.center().x, chart_rect.center().y);
        let _ = run(&mut app, vec![egui::Event::PointerMoved(hover_pt)]);
        let (hover_out, _) = run(&mut app, Vec::new());
        let texts: Vec<_> = hover_out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        assert!(
            texts.iter().any(|t| t.contains("单击跳转最近报文")),
            "0ms crosshair HUD must render immediately on hover, got texts={texts:?}, bounds={:?}",
            app.session.time_bounds(app.session.active_section)
        );
        let synced =
            ctx.data(|d| d.get_temp::<Option<f64>>(egui::Id::new(TIMELINE_HOVER_TIME_KEY)));
        assert!(
            synced.flatten().is_some_and(|t| (t - 1.0).abs() < 0.05),
            "timeline-hover-time should be populated on hover, got {synced:?}"
        );

        // 3. Filter to TCP only; clicking near UDP (t=1.03s) within 12px jumps to TCP frame 1 and records TIMELINE_JUMP_FRAME_KEY.
        app.packet_filters = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("TCP".into()),
            }],
        )
        .unwrap();
        app.rebuild_filter();
        let udp_x = chart_rect.left() + (1.03 / 2.0) as f32 * chart_rect.width();
        let click_pt = Pos2::new(udp_x, chart_rect.center().y);
        let btn = |pressed| egui::Event::PointerButton {
            pos: click_pt,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        run(
            &mut app,
            vec![egui::Event::PointerMoved(click_pt), btn(true)],
        );
        run(&mut app, vec![btn(false)]);
        assert_eq!(app.selected, Some(1));
        assert_eq!(
            ctx.data(|d| d.get_temp::<usize>(egui::Id::new(TIMELINE_JUMP_FRAME_KEY))),
            Some(1)
        );
    }

    #[test]
    fn build_132_overview_blue_frame_aligns_with_live_horizon_and_handle_hit_test() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let horizon = 33.45;
        let data_end = 33.10;
        let view = navigation::latest(horizon, 30.0, LIVE_TAIL_FRACTION);
        let overview = Analyzer::live_overview_range(horizon, 60.0);
        app.follow_live = true;
        app.view = view;
        app.live_frame = Some(LiveFrame {
            end: Some(data_end),
            horizon: Some(horizon),
            detail_span: 30.0,
            overview_span: 60.0,
            overview,
        });

        let visible = app.overview_visible_view(None);
        assert!(
            (visible.0 - view.0).abs() < 1e-9,
            "visible overview start must equal view.0"
        );
        assert!(
            (visible.1 - horizon).abs() < 1e-9,
            "visible overview right edge ({}) must match live horizon ({horizon}), not stale data_end ({data_end})",
            visible.1
        );

        let band = Rect::from_min_size(Pos2::new(60.0, 20.0), Vec2::new(600.0, 22.0));
        let px = |t: f64| band.left() + ((t - overview.0) / (overview.1 - overview.0)) as f32 * band.width();
        let right_edge_pt = Pos2::new(px(horizon) - 1.5, band.center().y);
        assert_eq!(
            overview_part(right_edge_pt, band, overview, visible),
            Some(OverviewPart::Right),
            "hovering/dragging the painted live right handle at horizon must hit OverviewPart::Right"
        );
    }

    #[test]
    fn build_133_paged_byte_mode_without_wire_bytes_shows_unavailable_reason_and_hud() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let origin = 1_700_000_000_000_000_000i128;
        let mut source = RemoteTimelineFrame::new(origin, (0.0, 2.0), None);
        source.is_local_paged = true;
        let bins = TimelineProtocolBins {
            wire_bytes: None,
            origin_ns: origin,
            start_ns: origin,
            end_ns: origin + 2_000_000_000,
            width_ns: 1_000_000_000,
            bins: 2,
            protocols: vec![("UDP".into(), vec![2, 1])].into(),
        };
        source.overview = Some(bins.clone());
        source.detail = Some(bins);
        app.view = (0.0, 2.0);
        set_timeline_metric(&ctx, TimelineMetric::BytesPerSecond);
        set_remote_timeline_frame(&ctx, Some(source));

        let mut chart_rect = Rect::NOTHING;
        let out = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let top = ui.next_widget_position();
                    app.timeline(ui, false);
                    let bottom = ui.next_widget_position();
                    let full = Rect::from_min_max(top, Pos2::new(760.0, bottom.y));
                    chart_rect = Rect::from_min_max(
                        Pos2::new(track_chart_left(full), top.y + RULER_HEIGHT),
                        full.max,
                    );
                });
            },
        );
        let texts: Vec<_> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        assert!(
            texts.iter().any(|t| t == "当前来源未提供字节统计"),
            "missing wire_bytes must show real unavailable reason, got: {texts:?}"
        );
        assert!(
            !texts.iter().any(|t| t == "等待范围数据"),
            "missing wire_bytes must NOT show permanent fake 等待范围数据"
        );

        // Hover inside detail chart -> HUD must display unavailable message, not vanish.
        let hover_pt = chart_rect.center();
        let hovered = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events: vec![egui::Event::PointerMoved(hover_pt)],
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.timeline(ui, false);
                });
            },
        );
        let unavailable_count = hovered
            .shapes
            .iter()
            .filter(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "当前来源未提供字节统计"))
            .count();
        assert!(
            unavailable_count >= 2,
            "expected unavailable reason on both chart and crosshair HUD, got {unavailable_count}"
        );
        set_remote_timeline_frame(&ctx, None);
    }

    #[test]
    fn build_133_hover_skips_synchronous_filtered_scan_when_plot_pending() {
        use source::packet_filter::{
            FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet,
        };
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/demo_traffic.pcap");
        let session = source::open(&fixture).unwrap();
        let (start, last) = session.time_bounds(session.active_section).unwrap();
        app.load(session, "demo".into());
        app.packet_filters = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("TCP".into()),
            }],
        )
        .unwrap();
        app.plot_detail.set_pending_for_test(true);
        let grid = plot_ui::stable_grid((start, last + 0.01), 64);
        assert!(
            app.hover_bin_counts(&ctx, false, grid, 0).is_none(),
            "pending plot must not trigger synchronous filtered_protocol_bins scan on hover cache miss"
        );
    }

    #[test]
    fn build_133_compact_track_label_caches_short_and_truncated_results() {
        let ctx = egui::Context::default();
        let long = "com.example.VeryLongServiceProcessNameWithDistinctSuffix42";
        let font = egui::FontId::proportional(12.0);
        let mut first_long = String::new();
        let mut second_long = String::new();
        let mut cache_len = 0usize;
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let p = ui.painter();
                assert_eq!(compact_track_label(p, "curl", 90.0, &font), "curl");
                first_long = compact_track_label(p, long, 72.0, &font).to_owned();
                assert!(first_long.contains('…'));
                assert!(first_long.len() < long.len());
                second_long = compact_track_label(p, long, 72.0, &font).to_owned();
                let cache = ctx.data(|d| {
                    d.get_temp::<std::sync::Arc<
                        std::sync::Mutex<std::collections::HashMap<CompactLabelKey, CompactLabelEntry>>,
                    >>(egui::Id::new("timeline-compact-label-cache"))
                });
                cache_len = cache.map_or(0, |c| c.lock().unwrap().len());
            });
        });
        assert_eq!(first_long, second_long);
        assert_eq!(cache_len, 2);
    }

    #[test]
    fn build_133_overview_keyboard_guards_modified_arrows_and_consumes_keys() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let raw = source::sample().raw(0).unwrap();
        let mut session = Session::new_live(SourceMetadata {
            backend: "overview-kb".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![
                Observation {
                    timestamp_ticks: Some(0),
                    ticks_per_second: Some(1_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: raw.len() as u32,
                    data: raw.clone(),
                },
                Observation {
                    timestamp_ticks: Some(20_000),
                    ticks_per_second: Some(1_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: raw.len() as u32,
                    data: raw,
                },
            ])
            .unwrap();
        app.load(session, "kb".into());
        app.follow_live = false;
        app.view = (4.0, 10.0);
        app.overview_context = Some((0.0, 20.0));
        let mut overview_rect = Rect::NOTHING;
        let run = |app: &mut Analyzer,
                   events: Vec<egui::Event>,
                   modifiers: egui::Modifiers,
                   rect_out: &mut Rect| {
            let mut key_left_after = false;
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(800.0, 400.0))),
                    events,
                    modifiers,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let top = ui.next_widget_position();
                        app.timeline(ui, true);
                        let bottom = ui.next_widget_position();
                        *rect_out = Rect::from_min_max(
                            Pos2::new(
                                track_chart_left(Rect::from_min_max(
                                    top,
                                    Pos2::new(780.0, bottom.y),
                                )),
                                top.y,
                            ),
                            Pos2::new(780.0, bottom.y),
                        );
                        key_left_after = ctx.input(|i| {
                            i.key_pressed(egui::Key::ArrowLeft)
                                || i.key_pressed(egui::Key::ArrowRight)
                                || i.key_pressed(egui::Key::Plus)
                                || i.key_pressed(egui::Key::Minus)
                        });
                    });
                },
            );
            key_left_after
        };

        // Click overview to focus it.
        run(&mut app, vec![], egui::Modifiers::NONE, &mut overview_rect);
        let click_pt = overview_rect.center();
        let click = |pressed| egui::Event::PointerButton {
            pos: click_pt,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        run(
            &mut app,
            vec![egui::Event::PointerMoved(click_pt), click(true)],
            egui::Modifiers::NONE,
            &mut overview_rect,
        );
        run(&mut app, vec![click(false)], egui::Modifiers::NONE, &mut overview_rect);

        // Cmd+ArrowLeft must NOT pan overview and must NOT consume the key.
        let before = app.view;
        let cmd = egui::Modifiers::COMMAND;
        let remaining = run(
            &mut app,
            vec![egui::Event::Key {
                key: egui::Key::ArrowLeft,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: cmd,
            }],
            cmd,
            &mut overview_rect,
        );
        assert_eq!(app.view, before, "Cmd+ArrowLeft must not pan overview");
        assert!(remaining, "Cmd+ArrowLeft must not be consumed by overview");

        // Plain ArrowRight pans view and consumes the key.
        let remaining = run(
            &mut app,
            vec![egui::Event::Key {
                key: egui::Key::ArrowRight,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            egui::Modifiers::NONE,
            &mut overview_rect,
        );
        assert!(app.view.0 > before.0, "ArrowRight must pan view forward");
        assert!(!remaining, "ArrowRight must be consumed by overview");

        // Minus zooms out and consumes the key.
        let span_before = app.view.1 - app.view.0;
        let remaining = run(
            &mut app,
            vec![egui::Event::Key {
                key: egui::Key::Minus,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            egui::Modifiers::NONE,
            &mut overview_rect,
        );
        assert!(
            app.view.1 - app.view.0 > span_before,
            "Minus must zoom out overview view"
        );
        assert!(!remaining, "Minus must be consumed by overview");
    }

    #[test]
    fn build_133_latest_label_clamps_left_edge_and_dodges_selection_pill() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let origin = 1_700_000_000_000_000_000i128;
        let mut source = RemoteTimelineFrame::new(origin, (0.0, 10.0), Some(0.05));
        source.is_local_paged = true;
        let bins = TimelineProtocolBins {
            wire_bytes: None,
            origin_ns: origin,
            start_ns: origin,
            end_ns: origin + 10_000_000_000,
            width_ns: 1_000_000_000,
            bins: 10,
            protocols: vec![("UDP".into(), vec![1; 10])].into(),
        };
        source.detail = Some(bins);
        app.follow_live = true;
        app.view = (0.0, 10.0);
        // Selection near left edge so its duration pill sits near rect.left().
        app.selection = Some((0.0, 2.5));
        set_remote_timeline_frame(&ctx, Some(source));

        let mut chart_left = 0.0_f32;
        let out = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let top = ui.next_widget_position();
                    app.timeline(ui, false);
                    let full = Rect::from_min_max(top, Pos2::new(ui.max_rect().right(), top.y + 80.0));
                    chart_left = track_chart_left(full);
                });
            },
        );
        let latest_rect = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "最新" => {
                    Some(Rect::from_min_size(t.pos, t.galley.size()))
                }
                _ => None,
            })
            .expect("最新 label must be painted");
        assert!(
            latest_rect.left() >= chart_left + 3.9,
            "最新 label left ({}) must stay clamped inside rect.left() + 4 ({})",
            latest_rect.left(),
            chart_left + 4.0
        );
        let pill_rect = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Rect(r) if r.fill == with_alpha(TIME_SELECTION, 222) => Some(r.rect),
                _ => None,
            })
            .expect("selection duration pill must be painted");
        assert!(
            !latest_rect.intersects(pill_rect),
            "最新 label ({latest_rect:?}) must not overlap selection duration pill ({pill_rect:?})"
        );
        set_remote_timeline_frame(&ctx, None);
    }

    #[test]
    fn hover_hud_does_not_panic_in_short_or_narrow_windows() {
        let ctx = egui::Context::default();
        let app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let origin = 1_700_000_000_000_000_000i128;
        let mut source = RemoteTimelineFrame::new(origin, (0.0, 10.0), Some(10.0));
        source.is_local_paged = true;
        source.detail = Some(TimelineProtocolBins {
            wire_bytes: None,
            origin_ns: origin,
            start_ns: origin,
            end_ns: origin + 10_000_000_000,
            width_ns: 1_000_000_000,
            bins: 10,
            protocols: vec![
                ("TCP".into(), vec![5; 10]),
                ("UDP".into(), vec![3; 10]),
                ("DNS".into(), vec![2; 10]),
                ("TLS".into(), vec![1; 10]),
                ("QUIC".into(), vec![1; 10]),
            ]
            .into(),
        });
        let grid = plot_ui::stable_grid((0.0, 10.0), 10);

        for (screen_size, chart_rect, pointer) in [
            (
                egui::vec2(600.0, 120.0),
                Rect::from_min_max(Pos2::new(60.0, 90.0), Pos2::new(580.0, 118.0)),
                Pos2::new(200.0, 104.0),
            ),
            (
                egui::vec2(120.0, 120.0),
                Rect::from_min_max(Pos2::new(60.0, 90.0), Pos2::new(112.0, 118.0)),
                Pos2::new(86.0, 104.0),
            ),
        ] {
            let mut hovered = false;
            for _ in 0..2 {
                let _ = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, screen_size)),
                        events: vec![egui::Event::PointerMoved(pointer)],
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default()
                            .frame(egui::Frame::NONE)
                            .show(ctx, |ui| {
                                let response = ui.allocate_rect(chart_rect, egui::Sense::hover());
                                if response.hover_pos().is_some() {
                                    hovered = true;
                                }
                                app.show_detail_crosshair_hud(
                                    ui,
                                    chart_rect,
                                    (0.0, 10.0),
                                    grid,
                                    &response,
                                    Some(&source),
                                    false,
                                    None,
                                );
                            });
                    },
                );
            }
            assert!(
                hovered,
                "chart rect {chart_rect:?} must register hover for pointer {pointer:?}"
            );
        }
    }
}
