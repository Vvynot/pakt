use super::*;

const LIVE_OVERVIEW_REFRESH: std::time::Duration = std::time::Duration::from_millis(33);
const LIVE_DETAIL_REFRESH: std::time::Duration = std::time::Duration::from_millis(16);
const BAR_FILL_ALPHA: u8 = 50;
const CURVE_FILL_ALPHA: u8 = 44;
const FILL_BOTTOM_ALPHA: u8 = 5;
pub(super) const CONTEXT_SLATE: Color32 = Color32::from_rgb(102, 116, 137);

pub(super) fn tint_context_shape(shape: &mut egui::Shape) {
    match shape {
        egui::Shape::Mesh(mesh) => {
            for vertex in &mut Arc::make_mut(mesh).vertices {
                let alpha = if vertex.color.a() >= 128 {
                    92
                } else if vertex.color.a() <= FILL_BOTTOM_ALPHA {
                    3
                } else {
                    26
                };
                vertex.color = with_alpha(CONTEXT_SLATE, alpha);
            }
        }
        egui::Shape::Vec(shapes) => shapes.iter_mut().for_each(tint_context_shape),
        _ => {}
    }
}

pub(super) fn soften_shape(shape: &mut egui::Shape, alpha_scale: f32) {
    let alpha_scale = alpha_scale.clamp(0.0, 1.0);
    match shape {
        egui::Shape::Mesh(mesh) => {
            for vertex in &mut Arc::make_mut(mesh).vertices {
                vertex.color = vertex.color.gamma_multiply(alpha_scale);
            }
        }
        egui::Shape::Vec(shapes) => {
            for shape in shapes {
                soften_shape(shape, alpha_scale);
            }
        }
        _ => {}
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct StableGrid {
    pub start: f64,
    pub step: f64,
    pub bins: usize,
}
#[cfg(test)]
#[derive(Clone, Copy, PartialEq)]
pub(super) struct GroupKey {
    pub grid: StableGrid,
    pub span_ns: i64,
    pub width: u32,
    pub height: u32,
    pub ppp: u32,
    pub style: u8,
}

impl StableGrid {
    pub(super) fn edge(self, index: usize) -> f64 {
        self.start + index as f64 * self.step
    }

    pub(super) fn range(self) -> (f64, f64) {
        (self.start, self.edge(self.bins))
    }

    pub(super) fn bin_index(self, time: f64) -> Option<usize> {
        if !time.is_finite() || time < self.start || time >= self.edge(self.bins) {
            return None;
        }
        let mut index = (((time - self.start) / self.step).floor() as usize).min(self.bins - 1);
        // Subtracting the origin can round a sample next to a boundary.
        if index > 0 && time < self.edge(index) {
            index -= 1;
        } else if index + 1 < self.bins && time >= self.edge(index + 1) {
            index += 1;
        }
        Some(index)
    }
}

/// Choose a binary width from the time span and screen budget alone. A
/// binary multiple keeps a shared edge identical when indexed counting fills
/// just part of the grid or a neighbor viewport starts at another bucket.
pub(super) fn stable_grid(range: (f64, f64), target: usize) -> StableGrid {
    let span = chart_span(range).max(navigation::MIN_SPAN);
    let magnitude = range.0.abs().max(range.1.abs());
    let minimum_step = magnitude.next_up() - magnitude;
    let desired = (span / target.max(1) as f64).max(minimum_step);
    let step = 2.0_f64.powf(desired.log2().ceil());
    let start_index = (range.0 / step).floor();
    // The grid is a display query: include the bin beginning exactly at the
    // viewport edge so an event there can be rendered. Selection queries stay
    // half-open and do not use this expansion.
    let end_index = (range.1 / step).floor() + 1.0;
    StableGrid {
        start: start_index * step,
        step,
        bins: ((end_index - start_index) as usize).max(1),
    }
}

pub(super) fn chart_span(range: (f64, f64)) -> f64 {
    (((range.1 - range.0) * 1e9).round().max(1.0)) / 1e9
}

/// Keep the clip and latest marker on the same physical pixel boundary. The
/// renderer rounds scissor rectangles, so flooring first prevents a future-side
/// pixel from leaking beyond the marker at fractional logical coordinates.
pub(super) fn latest_pixel_edge(rect: Rect, range: (f64, f64), end: f64, ppp: f32) -> f32 {
    let span = (range.1 - range.0).max(1e-9);
    let fraction = ((end - range.0) / span).clamp(0.0, 1.0) as f32;
    let x = rect.left() + fraction * rect.width();
    pixel_floor(x, ppp.max(0.1)).clamp(rect.left(), rect.right())
}

/// A timestamp at a clipped right edge still needs a visible pixel on the
/// observed side. This is a display marker, not an interval or a new sample.
pub(super) fn endpoint_pixel(rect: Rect, range: (f64, f64), time: f64, ppp: f32) -> Option<Rect> {
    if !time.is_finite() || time < range.0 || time > range.1 {
        return None;
    }
    let edge = latest_pixel_edge(rect, range, time, ppp);
    let pixel = 1.0 / ppp.max(0.1);
    let left = (edge - pixel).max(rect.left());
    Some(Rect::from_min_max(
        Pos2::new(left, rect.bottom() - 4.0),
        Pos2::new((left + pixel).min(rect.right()), rect.bottom() - 1.0),
    ))
}

fn plot_trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("PA_PLOT_TRACE").is_some())
}

fn hash_address<H: std::hash::Hasher>(addr: &source::Address, hasher: &mut H) {
    use std::hash::Hash;
    match addr {
        source::Address::Mac(mac) => {
            0u8.hash(hasher);
            mac.hash(hasher);
        }
        source::Address::Ip(ip) => {
            1u8.hash(hasher);
            ip.hash(hasher);
        }
    }
}

fn hash_address_direction<H: std::hash::Hasher>(dir: source::AddressDirection, hasher: &mut H) {
    use std::hash::Hash;
    let tag: u8 = match dir {
        source::AddressDirection::Source => 0,
        source::AddressDirection::Destination => 1,
        source::AddressDirection::Either => 2,
    };
    tag.hash(hasher);
}

fn hash_filter_condition<H: std::hash::Hasher>(
    condition: &source::packet_filter::FilterCondition,
    hasher: &mut H,
) {
    use source::packet_filter::{AddressKind, FilterPredicate, FilterRelation, UnknownField};
    use std::hash::Hash;

    let rel_tag: u8 = match condition.relation {
        FilterRelation::Is => 0,
        FilterRelation::IsNot => 1,
    };
    rel_tag.hash(hasher);

    match &condition.predicate {
        FilterPredicate::Projected(group) => { 33u8.hash(hasher); group.hash(hasher); }
        FilterPredicate::TransportFlow(key) => {
            0u8.hash(hasher);
            key.section.hash(hasher);
            key.interface.hash(hasher);
            key.vlan.hash(hasher);
            std::mem::discriminant(&key.protocol).hash(hasher);
            key.a.hash(hasher);
            key.b.hash(hasher);
        }
        FilterPredicate::Application(app) => {
            1u8.hash(hasher);
            app.hash(hasher);
        }
        FilterPredicate::Interface { section, interface } => {
            2u8.hash(hasher);
            section.hash(hasher);
            interface.hash(hasher);
        }
        FilterPredicate::LinkType(kind) => {
            3u8.hash(hasher);
            kind.hash(hasher);
        }
        FilterPredicate::Truncated(value) => {
            4u8.hash(hasher);
            value.hash(hasher);
        }
        FilterPredicate::Protocol(label) => {
            5u8.hash(hasher);
            label.hash(hasher);
        }
        FilterPredicate::Icmpv4(kind) => {
            6u8.hash(hasher);
            kind.hash(hasher);
        }
        FilterPredicate::Address { direction, matcher } => {
            7u8.hash(hasher);
            hash_address_direction(*direction, hasher);
            match matcher {
                source::AddressMatcher::Exact(addr) => {
                    0u8.hash(hasher);
                    hash_address(addr, hasher);
                }
                source::AddressMatcher::Cidr { network, prefix } => {
                    1u8.hash(hasher);
                    network.hash(hasher);
                    prefix.hash(hasher);
                }
            }
        }
        FilterPredicate::Port { direction, range } => {
            8u8.hash(hasher);
            hash_address_direction(*direction, hasher);
            range.start().hash(hasher);
            range.end().hash(hasher);
        }
        FilterPredicate::CapturedLength(range) => {
            9u8.hash(hasher);
            range.start().hash(hasher);
            range.end().hash(hasher);
        }
        FilterPredicate::ProcessName(name) => {
            10u8.hash(hasher);
            name.hash(hasher);
        }
        FilterPredicate::ProcessId(pid) => {
            11u8.hash(hasher);
            pid.hash(hasher);
        }
        FilterPredicate::Direction(dir) => {
            12u8.hash(hasher);
            let tag: u8 = match dir {
                protocol_analyzer_core::PacketDirection::Inbound => 0,
                protocol_analyzer_core::PacketDirection::Outbound => 1,
            };
            tag.hash(hasher);
        }
        FilterPredicate::TextContains(text) => {
            13u8.hash(hasher);
            text.hash(hasher);
        }
        FilterPredicate::Unknown(field) => {
            14u8.hash(hasher);
            match field {
                UnknownField::Protocol => 0u8.hash(hasher),
                UnknownField::Icmpv4 => 1u8.hash(hasher),
                UnknownField::Address { direction, kind } => {
                    2u8.hash(hasher);
                    hash_address_direction(*direction, hasher);
                    let kind_tag: u8 = match kind {
                        AddressKind::Ip => 0,
                        AddressKind::Mac => 1,
                    };
                    kind_tag.hash(hasher);
                }
                UnknownField::Port(direction) => {
                    3u8.hash(hasher);
                    hash_address_direction(*direction, hasher);
                }
                UnknownField::ProcessName => 4u8.hash(hasher),
                UnknownField::ProcessId => 5u8.hash(hasher),
                UnknownField::Direction => 6u8.hash(hasher),
            }
        }
    }
}

fn packet_filter_hash(filter: &source::packet_filter::PacketFilterSet) -> u64 {
    if filter.is_empty() {
        return 0;
    }
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for group in filter.groups() {
        0xFE_u8.hash(&mut hasher);
        group.len().hash(&mut hasher);
        for row in &group {
            0xFD_u8.hash(&mut hasher);
            row.len().hash(&mut hasher);
            for condition in row {
                hash_filter_condition(condition, &mut hasher);
            }
        }
    }
    hasher.finish().max(1)
}

#[derive(Clone, Copy, PartialEq)]
struct Key {
    bytes: bool,
    cutoff: Option<(f64,Option<(f64,usize)>)>,
    generation: u64,
    section: u32,
    filter_hash: u64,
    grid: StableGrid,
    span: f64,
    width: u32,
    height: u32,
    ppp: u32,
    style: u8,
    tail_quant: u32,
}

/// Keep the submitted geometry at its last device-pixel origin. A stationary
/// frame can submit the same mesh Arc without cloning and translating vertices.
pub(super) struct PlacedPlot {
    local: egui::Shape,
    placed: Option<(egui::Vec2, egui::Shape)>,
}

impl Default for PlacedPlot {
    fn default() -> Self {
        Self {
            local: egui::Shape::Noop,
            placed: None,
        }
    }
}

impl PlacedPlot {
    pub(super) fn set(&mut self, shape: egui::Shape) {
        self.local = shape;
        self.placed = None;
    }

    pub(super) fn at(&mut self, x: f32, y: f32, ppp: f32) -> egui::Shape {
        let origin = egui::vec2(pixel_edge(x, ppp), pixel_edge(y, ppp));
        if let Some((_, shape)) = self.placed.as_ref().filter(|(old, _)| *old == origin) {
            return shape.clone();
        }
        let mut shape = self.local.clone();
        if origin != egui::Vec2::ZERO {
            shape.translate(origin);
        }
        self.placed = Some((origin, shape.clone()));
        shape
    }
}

struct PartialBinScan {
    start_bits: u64,
    step_bits: u64,
    next_offset: usize,
    counts: std::collections::BTreeMap<String, usize>,
}

#[allow(clippy::too_many_arguments)]
fn scan_protocol_metric_bins(
    packets: &[source::Packet],
    range: &source::TrackRange<'_>,
    start: f64,
    end: f64,
    bins: usize,
    bytes: bool,
    deadline: Instant,
    check_mask: usize,
    partial: &mut Option<PartialBinScan>,
) -> (std::collections::BTreeMap<String, Vec<usize>>, usize, bool) {
    if bins == 0 || !start.is_finite() || !end.is_finite() || end <= start {
        *partial = None;
        return (std::collections::BTreeMap::new(), bins, false);
    }
    let total = range.count();
    if total == 0 {
        *partial = None;
        return (std::collections::BTreeMap::new(), bins, false);
    }
    let step = (end - start) / bins as f64;
    let start_bits = start.to_bits();
    let step_bits = step.to_bits();
    let resume = partial
        .take()
        .filter(|p| p.start_bits == start_bits && p.step_bits == step_bits && p.next_offset <= total);
    let offset = resume.as_ref().map_or(0, |p| p.next_offset);
    let mut data = std::collections::BTreeMap::<&str, Vec<usize>>::new();
    if let Some(prev) = &resume {
        for (proto, &count) in &prev.counts {
            let series = data
                .entry(proto.as_str())
                .or_insert_with(|| vec![0; bins]);
            series[0] = series[0].saturating_add(count);
        }
    }
    let span = end - start;
    let max_slot = bins.saturating_sub(1);
    let mut processed = 0usize;
    for id in range.page_ids(offset, total - offset) {
        let row = &packets[id];
        let slot = (((row.time - start) / span * bins as f64).floor() as usize).min(max_slot);
        if processed > 0 && (processed & check_mask) == 0 && Instant::now() >= deadline {
            if slot > 0 {
                let owned = data
                    .into_iter()
                    .map(|(name, mut counts)| {
                        counts.truncate(slot);
                        (name.to_owned(), counts)
                    })
                    .collect();
                return (owned, slot, true);
            }
            let counts = data
                .into_iter()
                .filter_map(|(name, counts)| (counts[0] > 0).then(|| (name.to_owned(), counts[0])))
                .collect();
            *partial = Some(PartialBinScan {
                start_bits,
                step_bits,
                next_offset: offset + processed,
                counts,
            });
            return (std::collections::BTreeMap::new(), 0, true);
        }
        let entry = data
            .entry(row.protocol.as_str())
            .or_insert_with(|| vec![0; bins]);
        entry[slot] = entry[slot].saturating_add(if bytes {
            row.original_len as usize
        } else {
            1
        });
        processed += 1;
    }
    let owned = data
        .into_iter()
        .map(|(name, counts)| (name.to_owned(), counts))
        .collect();
    (owned, bins, false)
}

pub(super) struct PlotCache {
    key: Option<Key>,
    bins_scope: Option<(u64, u32, bool, bool, u64)>,
    last_cutoff: Option<(f64, Option<(f64, usize)>)>,
    revision: Option<source::DataRevision>,
    geometry: PlacedPlot,
    context_geometry: Option<PlacedPlot>,
    revision_checked: Instant,
    report_at: Instant,
    builds: u64,
    hits: u64,
    query_us: u128,
    build_us: u128,
    order: Option<[usize; 7]>,
    order_section: Option<(u64, u32)>,
    order_updated: Instant,
    bins: TrackBins,
    partial_scan: Option<PartialBinScan>,
    indexed_packets: usize,
    pending: bool,
    cached_filter: Option<(source::packet_filter::PacketFilterSet, u64)>,
}
impl Default for PlotCache {
    fn default() -> Self {
        Self {
            key: None,
            bins_scope: None,
            last_cutoff: None,
            revision: None,
            geometry: PlacedPlot::default(),
            context_geometry: None,
            revision_checked: Instant::now(),
            report_at: Instant::now(),
            builds: 0,
            hits: 0,
            query_us: 0,
            build_us: 0,
            order: None,
            order_section: None,
            order_updated: Instant::now(),
            bins: TrackBins::default(),
            partial_scan: None,
            indexed_packets: 0,
            pending: false,
            cached_filter: None,
        }
    }
}
impl PlotCache {
    /// Cached per-protocol bin counts aligned to the last settled `StableGrid`,
    /// allowing hover tooltips to read already-computed bins without re-scanning.
    pub(crate) fn cached_bins(&self) -> Option<&std::collections::BTreeMap<String, Vec<usize>>> {
        if self.pending {
            return None;
        }
        self.bins.grid.map(|_| &self.bins.protocol_map)
    }

    pub(crate) fn cached_grid(&self) -> Option<StableGrid> {
        if self.pending {
            return None;
        }
        self.bins.grid
    }

    pub(super) fn is_pending(&self) -> bool {
        self.pending
    }

    fn filter_hash(&mut self, filter: &source::packet_filter::PacketFilterSet) -> u64 {
        if filter.is_empty() {
            self.cached_filter = None;
            return 0;
        }
        if let Some((cached, hash)) = &self.cached_filter {
            if cached == filter {
                return *hash;
            }
        }
        let hash = packet_filter_hash(filter);
        self.cached_filter = Some((filter.clone(), hash));
        hash
    }
}
#[cfg(test)]
impl PlotCache {
    pub(super) fn stats(&self) -> (u64, u64) {
        (self.builds, self.hits)
    }

    pub(super) fn set_pending_for_test(&mut self, pending: bool) {
        self.pending = pending;
    }
}

impl Analyzer {
    pub(super) fn paint_chart(
        &mut self,
        ui: &egui::Ui,
        rect: Rect,
        range: (f64, f64),
        overview: bool,
    ) -> StableGrid {
        self.paint_chart_layer(ui, rect, range, overview, false)
    }

    pub(super) fn paint_context_chart(&mut self, ui: &egui::Ui, rect: Rect, range: (f64, f64)) {
        self.paint_chart_layer(ui, rect, range, false, true);
    }

    fn paint_chart_layer(
        &mut self,
        ui: &egui::Ui,
        rect: Rect,
        range: (f64, f64),
        overview: bool,
        context: bool,
    ) -> StableGrid {
        let started = Instant::now();
        let ppp = ui.ctx().pixels_per_point().max(0.1);
        let grid = stable_grid(range, density_bins(rect.width(), ppp));
        let span = chart_span(range);
        let style = if overview { 0 } else { self.chart_style as u8 };
        let revision = self.session.data_revision();
        let live_end = if overview && self.session.format() == "live" {
            Some(self.session.duration())
        } else {
            self.live_follow_endpoint()
        };
        let support_start = if !overview && range.0 < 0.0 {
            latest_pixel_edge(rect, range, self.timeline_support_start(), ppp)
        } else {
            rect.left()
        };
        let empty_filter = source::packet_filter::PacketFilterSet::default();
        let filter = if context {
            &empty_filter
        } else {
            &self.packet_filters
        };
        // The vivid and muted unfiltered detail share bins and the live refresh clock.
        let cache = if overview {
            &mut self.plot_overview
        } else if filter.is_empty() {
            &mut self.plot_context
        } else {
            &mut self.plot_detail
        };
        let filter_hash = cache.filter_hash(filter);
        theme::sync_thread_language(ui.ctx());
        let bytes=timeline_ui::byte_mode(ui.ctx());
        let cutoff=self.replay_active.then_some((self.playhead,self.replay_cursor));
        let tail_seconds = live_end
            .filter(|_| cutoff.is_none())
            .and_then(|end| partial_tail_bin(grid, end));
        let key = Key {
            bytes,
            cutoff,
            generation: self.session_generation,
            section: self.session.active_section,
            filter_hash,
            grid,
            span,
            width: rect.width().to_bits(),
            height: rect.height().to_bits(),
            ppp: ppp.to_bits(),
            style,
            tail_quant: tail_bin_quant(grid.step, tail_seconds),
        };
        let grid_end = grid.edge(grid.bins);
        let structural = cache.key != Some(key);
        let live = self.session.format() == "live";
        let refresh_interval = if overview {
            LIVE_OVERVIEW_REFRESH
        } else {
            LIVE_DETAIL_REFRESH
        };
        let check_revision =
            structural || !live || cache.revision_checked.elapsed() >= refresh_interval;
        let changed = check_revision
            && cache.revision.is_none_or(|old| {
                old != revision
                    && self
                        .session
                        .track_changed_since(
                            old,
                            self.session.active_section,
                            source::TrackScope::Overall,
                            grid.start,
                            grid_end,
                        )
                        .unwrap_or(true)
            });
        let rebuild = structural || changed || cache.pending;
        if check_revision {
            cache.revision_checked = Instant::now();
        }
        cache.query_us += started.elapsed().as_micros();
        if rebuild {
            let build_start = Instant::now();
            let pixels_per_bin = (grid.step / span) as f32 * rect.width();
            let bins_scope = (
                key.generation,
                key.section,
                key.bytes,
                key.cutoff.is_some(),
                key.filter_hash,
            );
            let reset = cache.bins_scope != Some(bins_scope)
                || cache.indexed_packets > self.session.packets.len();
            if reset {
                cache.bins.clear();
                cache.partial_scan = None;
                cache.bins_scope = Some(bins_scope);
                cache.last_cutoff = cutoff;
                cache.indexed_packets = self.session.packets.len();
            } else {
                if cache.last_cutoff != cutoff {
                    if let Some((a, b)) = cache.last_cutoff.zip(cutoff) {
                        cache
                            .bins
                            .invalidate_range(a.0.min(b.0), a.0.max(b.0).next_up());
                    }
                    cache.partial_scan = None;
                    cache.last_cutoff = cutoff;
                }
                if cache.indexed_packets < self.session.packets.len() {
                    for packet in &self.session.packets[cache.indexed_packets..] {
                        if packet.section == self.session.active_section && packet.time.is_finite()
                        {
                            cache.bins.invalidate_time(packet.time);
                        }
                    }
                    cache.partial_scan = None;
                    cache.indexed_packets = self.session.packets.len();
                }
            }
            let filter_query = (!filter.is_empty()).then(|| source::session_worker::FrameQuery {
                section: self.session.active_section,
                scope: source::session_worker::PageScope::Overall,
                protocol: source::session_worker::ProtocolQuery::All,
                filter: filter.clone(),
                text: String::new(),
            });
            let overall_query =
                (filter_query.is_none() && (bytes || cutoff.is_some())).then(|| {
                    source::session_worker::FrameQuery {
                        section: self.session.active_section,
                        scope: source::session_worker::PageScope::Overall,
                        protocol: source::session_worker::ProtocolQuery::All,
                        filter: Default::default(),
                        text: String::new(),
                    }
                });
            let mut incomplete = false;
            let query_deadline = Instant::now() + std::time::Duration::from_millis(4);
            let bins_cache = &mut cache.bins;
            let partial_scan = &mut cache.partial_scan;
            let classes = bins_cache.update_protocols(grid, |start, end, bins| {
                if incomplete {
                    return (Default::default(), 0);
                }
                if bytes || cutoff.is_some() {
                    let query = filter_query
                        .as_ref()
                        .or(overall_query.as_ref())
                        .expect("query initialized");
                    if !query.filter.is_empty()
                        && self.session.should_prepare_frame_query(query, start, end)
                    {
                        let (_, ready) = self.session.filtered_protocol_bins_bounded(
                            query,
                            start,
                            end,
                            bins,
                            Some(query_deadline),
                        );
                        if !ready {
                            incomplete = true;
                            return (Default::default(), 0);
                        }
                    }
                    let (data, completed, hit_deadline) =
                        self.session.with_frame_range(query, start, end, |range| {
                            let range = if let Some((t, step)) = cutoff {
                                range.through(t, step)
                            } else {
                                range
                            };
                            scan_protocol_metric_bins(
                                &self.session.packets,
                                &range,
                                start,
                                end,
                                bins,
                                bytes,
                                query_deadline,
                                4095,
                                partial_scan,
                            )
                        });
                    if hit_deadline {
                        incomplete = true;
                    }
                    return (data, completed);
                }
                if let Some(query) = &filter_query {
                    let (raw, ready) = self.session.filtered_protocol_bins_bounded(
                        query,
                        start,
                        end,
                        bins,
                        Some(query_deadline),
                    );
                    if !ready {
                        incomplete = true;
                        return (Default::default(), 0);
                    }
                    (raw, bins)
                } else {
                    (
                        self.session
                            .protocol_bins(self.session.active_section, start, end, bins),
                        bins,
                    )
                }
            });
            let order_section = (self.session_generation, self.session.active_section);
            let refresh_order = cache.order.is_none()
                || cache.order_section != Some(order_section)
                || (self.session.format() == "live"
                    && cache.order_updated.elapsed() >= std::time::Duration::from_secs(5));
            if refresh_order {
                let totals = bucket_totals(
                    self.session
                        .protocol_counts(self.session.active_section)
                        .into_iter()
                        .flatten()
                        .map(|(name, count)| (name.as_str(), *count)),
                );
                cache.order = Some(protocol_order(&[totals]));
                cache.order_section = Some(order_section);
                cache.order_updated = Instant::now();
            }
            let mut shape = metric_shape_with_tail(
                classes,
                cache.order.expect("order initialized"),
                pixels_per_bin,
                rect.height(),
                ppp,
                style,
                grid.step,
                bytes,
                tail_seconds,
            );
            if !bytes && !overview && !incomplete && show_event_ticks(grid.step) {
                // Singletons add an exact-time tick. Even a large column's
                // timestamp collision stays bounded by the existing bins.
                let points = classes
                    .iter()
                    .enumerate()
                    .filter(|(_, values)| values.iter().sum::<usize>() == 1)
                    .filter_map(|(index, _)| {
                        let id = if let Some(query) = &filter_query {
                            self.session
                                .filtered_time_indices(
                                    query,
                                    grid.edge(index),
                                    grid.edge(index + 1),
                                )
                                .into_iter()
                                .next()
                        } else {
                            self.session
                                .time_indices(
                                    self.session.active_section,
                                    grid.edge(index),
                                    grid.edge(index + 1),
                                )
                                .next()
                        };
                        id.map(|id| &self.session.packets[id])
                    })
                    .map(|packet| {
                        (
                            ((packet.time - grid.start) / span) as f32 * rect.width(),
                            protocol_bucket(&packet.protocol),
                        )
                    });
                shape = with_event_ticks(shape, points, rect.height(), ppp);
            }
            cache.geometry.set(shape);
            cache.context_geometry = None;
            cache.pending = incomplete;
            if incomplete {
                cache.key = None;
                theme::request_paced_repaint(ui.ctx(), 16);
            } else {
                cache.key = Some(key);
                cache.revision = Some(revision);
                cache.indexed_packets = self.session.packets.len();
            }
            cache.builds += 1;
            cache.build_us += build_start.elapsed().as_micros();
        } else {
            cache.hits += 1;
            if check_revision {
                cache.revision = Some(revision);
                cache.indexed_packets = self.session.packets.len();
            }
        }
        let x = rect.left() + ((grid.start - range.0) / span) as f32 * rect.width();
        let geometry = if context {
            cache.context_geometry.get_or_insert_with(|| {
                let mut shape = cache.geometry.local.clone();
                tint_context_shape(&mut shape);
                PlacedPlot {
                    local: shape,
                    placed: None,
                }
            })
        } else {
            &mut cache.geometry
        };
        let shape = geometry.at(x, rect.top(), ppp);
        let right = live_end.map_or(rect.right(), |time| {
            latest_pixel_edge(rect, range, time, ppp)
        });
        let clip = Rect::from_min_max(
            Pos2::new(support_start.min(right), rect.top()),
            Pos2::new(right, rect.bottom()),
        );
        ui.painter().with_clip_rect(clip).add(shape);
        if plot_trace_enabled() && cache.report_at.elapsed().as_secs() >= 5 {
            eprintln!(
                "PLOT_TRACE kind={} builds={} hits={} query_us={} build_us={} bins={} step_s={}",
                if overview { "overview" } else { "detail" },
                cache.builds,
                cache.hits,
                cache.query_us,
                cache.build_us,
                grid.bins,
                grid.step
            );
            cache.report_at = Instant::now();
        }
        grid
    }
}

/// Half-open bin under the pointer, in the same stable grid used for painting.
#[cfg(test)]
pub(super) fn hover_bin(
    grid: StableGrid,
    range: (f64, f64),
    rect: Rect,
    x: f32,
) -> Option<(f64, f64)> {
    if !x.is_finite() || x < rect.left() || x >= rect.right() || rect.width() <= 0.0 {
        return None;
    }
    let time = range.0 + ((x - rect.left()) / rect.width()) as f64 * (range.1 - range.0);
    let i = grid.bin_index(time)?;
    Some((grid.edge(i), grid.edge(i + 1)))
}

#[cfg(test)]
pub(super) fn format_bin_tooltip(
    start: f64,
    end: f64,
    clock_caption: Option<&str>,
    counts: impl IntoIterator<Item = (impl AsRef<str>, usize)>,
) -> String {
    format_metric_tooltip_localized(
        crate::i18n::Language::ZhCn,
        false,
        start,
        end,
        clock_caption,
        counts,
    )
}

pub(super) fn format_metric_tooltip(
    bytes: bool,
    start: f64,
    end: f64,
    clock_caption: Option<&str>,
    counts: impl IntoIterator<Item = (impl AsRef<str>, usize)>,
) -> String {
    format_metric_tooltip_localized(
        theme::thread_language(),
        bytes,
        start,
        end,
        clock_caption,
        counts,
    )
}

pub(super) fn format_metric_tooltip_localized(
    lang: crate::i18n::Language,
    bytes: bool,
    start: f64,
    end: f64,
    clock_caption: Option<&str>,
    counts: impl IntoIterator<Item = (impl AsRef<str>, usize)>,
) -> String {
    use std::fmt::Write;
    let mut text =
        clock_caption.map_or_else(|| format!("{start:.6} s —\n{end:.6} s"), str::to_owned);
    let seconds = end - start;
    if seconds.is_finite() && seconds > 0.0 {
        if lang.is_en() {
            let _ = write!(
                text,
                "\nBin width {} · [start, end)",
                format_bin_width(seconds)
            );
        } else {
            let _ = write!(text, "\n桶宽 {} · 左闭右开", format_bin_width(seconds));
        }
    }
    let mut total = 0usize;
    let mut largest = 0usize;
    for (name, count) in counts {
        total = total.saturating_add(count);
        largest = largest.max(count);
        let _ = write!(
            text,
            "\n{}: {count}{}",
            name.as_ref(),
            if bytes { " B" } else { "" }
        );
    }
    if lang.is_en() {
        let _ = write!(text, "\nTotal: {total}{}", if bytes { " B" } else { "" });
    } else {
        let _ = write!(text, "\n合计: {total}{}", if bytes { " B" } else { "" });
    }
    if seconds.is_finite() && seconds > 0.0 {
        let rate = total as f64 / seconds;
        if bytes {
            if lang.is_en() {
                let _ = write!(text, "\nAvg {}/s", timeline_ui::volume(rate));
            } else {
                let _ = write!(text, "\n平均 {}/秒", timeline_ui::volume(rate));
            }
        } else if lang.is_en() {
            let _ = write!(text, "\nAvg {:.3} pkt/s", rate);
        } else {
            let _ = write!(text, "\n平均 {:.3} 包/秒", rate);
        }
        if largest as f64 / seconds > RATE_COMPRESSION_START * if bytes { 1000.0 } else { 1.0 } {
            let _ = write!(
                text,
                "{}",
                crate::i18n::t(lang, " (peaks compressed)", "（高峰高度已压缩）")
            );
        }
    }
    text
}

pub(super) fn format_bin_width(seconds: f64) -> String {
    let (quantity, unit) = if seconds >= 1.0 {
        (seconds, "s")
    } else if seconds >= 1e-3 {
        (seconds * 1e3, "ms")
    } else if seconds >= 1e-6 {
        (seconds * 1e6, "µs")
    } else {
        (seconds * 1e9, "ns")
    };
    let value = format!("{quantity:.3}");
    format!(
        "{} {unit}",
        value.trim_end_matches('0').trim_end_matches('.')
    )
}

const RATE_COMPRESSION_START: f64 = 10_000.0;
pub(super) fn rate_axis_tooltip(ctx: &egui::Context) -> &'static str {
    theme::sync_thread_language(ctx);
    crate::i18n::tr(
        ctx,
        "All protocols share one baseline; the Y-axis shows average packet rate per bucket. Rates above 10,000 pkt/s are smoothly compressed; hover to read exact values.",
        "各协议使用同一基线，纵轴为固定的每桶平均包速率。10,000 包/秒以上平滑压缩，悬停可读实际数值。",
    )
}

pub(super) fn plot_headroom(height: f32) -> f32 {
    (height * 0.25).min(16.0)
}

pub(super) fn rate_height(rate: f64, height: f32) -> f32 {
    // The exponential above the knee shares the logarithm's slope at 10,000
    // pps and approaches the plot top without making equal-height plateaus.
    const LOG_RATE_KNEE: f64 = 9.210440366976517;
    let headroom = f64::from(plot_headroom(height));
    let base = f64::from(height) - headroom;
    let log_rate = rate.max(0.0).ln_1p();
    let upper = 0.8 * headroom;
    let slope = base / LOG_RATE_KNEE;
    if upper <= 0.0 || log_rate <= LOG_RATE_KNEE {
        return (log_rate * slope) as f32;
    }
    (base - upper * (-slope * (log_rate - LOG_RATE_KNEE) / upper).exp_m1()) as f32
}

pub(super) fn show_event_ticks(seconds: f64) -> bool {
    seconds <= 0.001
}

/// Bin counts keyed by a stable grid. Pan reuses overlap and requests only exposed
/// contiguous runs. Call invalidate_range for data changed since the last query.
#[derive(Default)]
pub(super) struct TrackBins {
    grid: Option<StableGrid>,
    values: Vec<Option<[usize; 7]>>,
    counts: Vec<[usize; 7]>,
    protocol_map: std::collections::BTreeMap<String, Vec<usize>>,
}
impl TrackBins {
    pub(super) fn invalidate_range(&mut self, start: f64, end: f64) {
        if let Some(grid) = self.grid {
            for (i, value) in self.values.iter_mut().enumerate() {
                let a = grid.start + i as f64 * grid.step;
                let b = grid.start + (i + 1) as f64 * grid.step;
                if a < end && b > start {
                    *value = None;
                }
            }
        }
    }
    pub(super) fn invalidate_time(&mut self, time: f64) {
        if let Some(i) = self.grid.and_then(|grid| grid.bin_index(time)) {
            self.values[i] = None;
        }
    }
    pub(super) fn clear(&mut self) {
        self.grid = None;
        self.values.clear();
        self.protocol_map.clear();
    }
    fn shift_grid(&mut self, grid: StableGrid) -> bool {
        if self.grid == Some(grid) {
            return false;
        }
        let shift = self
            .grid
            .filter(|old| old.step == grid.step)
            .and_then(|old| {
                let offset = (grid.start - old.start) / grid.step;
                let rounded = offset.round();
                ((offset - rounded).abs() < 1e-6 && rounded.abs() < isize::MAX as f64)
                    .then_some(rounded as isize)
            });
        let old_len = self.values.len();
        self.values.resize(old_len.max(grid.bins), None);
        if let Some(shift) = shift {
            let source = shift.max(0) as usize;
            let target = (-shift).max(0) as usize;
            let keep = old_len
                .saturating_sub(source)
                .min(grid.bins.saturating_sub(target));
            if keep > 0 {
                self.values.copy_within(source..source + keep, target);
                self.values[..target].fill(None);
                self.values[target + keep..].fill(None);
                for series in self.protocol_map.values_mut() {
                    let s_old = series.len();
                    series.resize(s_old.max(grid.bins), 0);
                    let s_keep = s_old
                        .saturating_sub(source)
                        .min(grid.bins.saturating_sub(target));
                    if s_keep > 0 {
                        series.copy_within(source..source + s_keep, target);
                        series[..target].fill(0);
                        series[target + s_keep..].fill(0);
                    } else {
                        series.fill(0);
                    }
                    series.truncate(grid.bins);
                }
            } else {
                self.values.fill(None);
                self.protocol_map.clear();
            }
        } else {
            self.values.fill(None);
            self.protocol_map.clear();
        }
        self.values.truncate(grid.bins);
        true
    }
    #[cfg(test)]
    pub(super) fn update<F>(&mut self, grid: StableGrid, mut query: F) -> &[[usize; 7]]
    where
        F: FnMut(f64, f64, usize) -> Vec<[usize; 7]>,
    {
        self.shift_grid(grid);
        let mut i = 0;
        while i < self.values.len() {
            if self.values[i].is_some() {
                i += 1;
                continue;
            }
            let start = i;
            while i < self.values.len() && self.values[i].is_none() {
                i += 1;
            }
            loop {
                let next =
                    (i..(i + 3).min(self.values.len())).find(|&index| self.values[index].is_none());
                let Some(next) = next else { break };
                i = next + 1;
                while i < self.values.len() && self.values[i].is_none() {
                    i += 1;
                }
            }
            let a = grid.start + start as f64 * grid.step;
            let b = grid.start + i as f64 * grid.step;
            let fetched = query(a, b, i - start);
            assert_eq!(
                fetched.len(),
                i - start,
                "track bin query must return one value per bin"
            );
            for (slot, counts) in self.values[start..i].iter_mut().zip(fetched) {
                *slot = Some(counts);
            }
        }
        self.grid = Some(grid);
        self.counts.clear();
        self.counts.extend(
            self.values
                .iter()
                .map(|value| value.expect("all bins filled")),
        );
        &self.counts
    }
    pub(super) fn update_protocols<F>(&mut self, grid: StableGrid, mut query: F) -> &[[usize; 7]]
    where
        F: FnMut(f64, f64, usize) -> (std::collections::BTreeMap<String, Vec<usize>>, usize),
    {
        let mut touched = self.shift_grid(grid);
        let mut i = 0;
        while i < self.values.len() {
            if self.values[i].is_some() {
                i += 1;
                continue;
            }
            let start = i;
            while i < self.values.len() && self.values[i].is_none() {
                i += 1;
            }
            // Nearby invalid bins share one indexed query. Avoid bridging larger
            // clean runs, which would needlessly repeat their binary searches.
            loop {
                let next =
                    (i..(i + 3).min(self.values.len())).find(|&index| self.values[index].is_none());
                let Some(next) = next else { break };
                i = next + 1;
                while i < self.values.len() && self.values[i].is_none() {
                    i += 1;
                }
            }
            let a = grid.start + start as f64 * grid.step;
            let b = grid.start + i as f64 * grid.step;
            let run_len = i - start;
            let (raw, completed) = query(a, b, run_len);
            let completed = completed.min(run_len);
            if completed > 0 {
                let done_end = start + completed;
                for series in self.protocol_map.values_mut() {
                    if series.len() < grid.bins {
                        series.resize(grid.bins, 0);
                    }
                    series[start..done_end].fill(0);
                }
                for (protocol, counts) in &raw {
                    let series = self
                        .protocol_map
                        .entry(protocol.clone())
                        .or_insert_with(|| vec![0; grid.bins]);
                    if series.len() < grid.bins {
                        series.resize(grid.bins, 0);
                    }
                    let copy_len = counts.len().min(completed);
                    series[start..start + copy_len].copy_from_slice(&counts[..copy_len]);
                }
                let fetched = bucket_bins(raw, completed);
                assert_eq!(
                    fetched.len(),
                    completed,
                    "track bin query must return one value per bin"
                );
                for (slot, counts) in self.values[start..done_end].iter_mut().zip(fetched) {
                    *slot = Some(counts);
                }
                touched = true;
            }
            if completed < run_len {
                break;
            }
        }
        if touched {
            self.protocol_map
                .retain(|_, series| series.iter().any(|&c| c > 0));
        }
        self.grid = Some(grid);
        self.counts.clear();
        self.counts.extend(
            self.values
                .iter()
                .map(|value| value.unwrap_or([0; 7])),
        );
        &self.counts
    }
}

/// Convert protocol-name bins into the palette's shared seven count columns.
pub(super) fn bucket_bins(
    protocols: impl IntoIterator<Item = (String, Vec<usize>)>,
    bins: usize,
) -> Vec<[usize; 7]> {
    let mut classes = vec![[0usize; 7]; bins];
    for (protocol, counts) in protocols {
        let bucket = protocol_bucket(&protocol);
        for (slot, count) in classes.iter_mut().zip(counts) {
            slot[bucket] = slot[bucket].saturating_add(count);
        }
    }
    classes
}

/// Map full-track protocol totals to the same palette columns as `bucket_bins`.
pub(super) fn bucket_totals<'a>(totals: impl IntoIterator<Item = (&'a str, usize)>) -> [usize; 7] {
    let mut buckets = [0usize; 7];
    for (name, count) in totals {
        let bucket = protocol_bucket(name);
        buckets[bucket] = buckets[bucket].saturating_add(count);
    }
    buckets
}

/// Rarer series remain closest to the baseline; ties have deterministic palette order.
pub(super) fn protocol_order(classes: &[[usize; 7]]) -> [usize; 7] {
    let mut totals = [0usize; 7];
    for values in classes {
        for (total, value) in totals.iter_mut().zip(values) {
            *total = total.saturating_add(*value);
        }
    }
    let mut order = [0, 1, 2, 3, 4, 5, 6];
    order.sort_by_key(|&i| (totals[i], i));
    order
}

/// Draw one one-pixel column per occupied display position. Coincident
/// protocols divide the marker vertically instead of overblending the same pixel.
/// Packet IDs, exact timestamps, and counts stay in the query and tooltip paths.
pub(super) fn point_columns(
    points: impl IntoIterator<Item = (f32, usize)>,
    y: (f32, f32),
    ppp: f32,
    alpha: u8,
) -> egui::Shape {
    let mut mesh = egui::epaint::Mesh::default();
    let top = (y.0 * ppp).round();
    let bottom = (y.1 * ppp).round();
    let mut column = None;
    let mut protocols = 0_u8;
    let mut draw = |x: i32, protocols: u8| {
        let distinct = protocols.count_ones() as f32;
        let mut start = top;
        let mut segment = 0;
        for bucket in (0..7).filter(|bucket| protocols & (1 << bucket) != 0) {
            segment += 1;
            let end = (top + (bottom - top) * segment as f32 / distinct).round();
            if end > start {
                mesh.add_colored_rect(
                    Rect::from_min_max(
                        Pos2::new(x as f32 / ppp, start / ppp),
                        Pos2::new((x + 1) as f32 / ppp, end / ppp),
                    ),
                    with_alpha(bucket_color(bucket), alpha),
                );
            }
            start = end;
        }
    };
    for (x, bucket) in points {
        let pixel = (x * ppp).floor() as i32;
        if let Some(previous) = column.filter(|&previous| previous != pixel) {
            draw(previous, protocols);
            protocols = 0;
        }
        column = Some(pixel);
        protocols |= 1 << bucket;
    }
    if let Some(column) = column {
        draw(column, protocols);
    }
    egui::Shape::mesh(mesh)
}

pub(super) fn with_event_ticks(
    density: egui::Shape,
    points: impl IntoIterator<Item = (f32, usize)>,
    height: f32,
    ppp: f32,
) -> egui::Shape {
    let event_ticks = point_columns(points, (height - 3.0, height - 1.0), ppp, 180);
    if matches!(&event_ticks, egui::Shape::Mesh(mesh) if mesh.is_empty()) {
        density
    } else {
        egui::Shape::Vec(vec![density, event_ticks])
    }
}

/// Each protocol uses its own bin-average rate against the same baseline.
pub(super) fn density_shape(
    classes: &[[usize; 7]],
    order: [usize; 7],
    bin_width: f32,
    height: f32,
    ppp: f32,
    style: u8,
    seconds: f64,
) -> egui::Shape {
    metric_shape(classes,order,bin_width,height,ppp,style,seconds,false)
}

pub(super) fn metric_shape(
    classes: &[[usize; 7]],
    order: [usize; 7],
    bin_width: f32,
    height: f32,
    ppp: f32,
    style: u8,
    seconds: f64,
    bytes: bool,
) -> egui::Shape {
    metric_shape_with_tail(classes, order, bin_width, height, ppp, style, seconds, bytes, None)
}

/// Identify a partially-elapsed rightmost bin at `data_end` so live renderers
/// normalize its rate by elapsed duration instead of causing a rhythmic tail drop.
pub(super) fn partial_tail_bin(grid: StableGrid, data_end: f64) -> Option<(usize, f64)> {
    if !data_end.is_finite() || !grid.step.is_finite() || grid.step <= 0.0 || grid.bins == 0 {
        return None;
    }
    let idx = grid.bin_index(data_end)?;
    let elapsed = data_end - grid.edge(idx);
    (elapsed.is_finite() && elapsed > 0.0 && elapsed < grid.step * 0.96).then_some((idx, elapsed))
}

/// Clamped effective divisor for a partial tail bin (at least 25% of step, and at
/// least min(50 ms, 50% of step)) so an early single packet cannot spike to
/// infinity while never inflating short live bins beyond their full step width.
pub(super) fn tail_bin_denom(
    seconds: f64,
    bytes: bool,
    tail_seconds: Option<(usize, f64)>,
) -> Option<(usize, f64)> {
    if !seconds.is_finite() || seconds <= 0.0 {
        return None;
    }
    let unit = if bytes { 1000.0 } else { 1.0 };
    let upper = seconds.max(1e-6);
    let floor = (seconds * 0.25)
        .max(0.05_f64.min(seconds * 0.5))
        .min(upper);
    tail_seconds.and_then(|(idx, elapsed)| {
        elapsed.is_finite().then(|| {
            let eff = elapsed.clamp(floor, upper);
            (idx, (eff * unit).max(1e-6))
        })
    })
}

pub(super) fn tail_bin_quant(step: f64, tail_seconds: Option<(usize, f64)>) -> u32 {
    if !step.is_finite() || step <= 0.0 {
        return 0;
    }
    tail_seconds.map_or(0u32, |(idx, elapsed)| {
        if !elapsed.is_finite() || elapsed <= 0.0 {
            return 0;
        }
        let step_q = ((elapsed / step.max(1e-9)) * 20.0)
            .round()
            .clamp(1.0, 20.0) as u32;
        ((idx as u32) << 8) | step_q
    })
}

pub(super) fn metric_shape_with_tail(
    classes: &[[usize; 7]],
    order: [usize; 7],
    bin_width: f32,
    height: f32,
    ppp: f32,
    style: u8,
    seconds: f64,
    bytes: bool,
    tail_seconds: Option<(usize, f64)>,
) -> egui::Shape {
    // At the same height, 1 packet/s corresponds to 1 kB/s. Rate
    // conversion affects paint only. Hover and export retain integral bytes.
    let unit = if bytes { 1000.0 } else { 1.0 };
    let full_denom = (seconds * unit).max(1e-6);
    let tail_override = tail_bin_denom(seconds, bytes, tail_seconds);
    let scale = |bin_idx: usize, n: usize| {
        if n == 0 {
            0.0
        } else {
            let denom = tail_override
                .filter(|&(idx, _)| idx == bin_idx)
                .map_or(full_denom, |(_, d)| d);
            rate_height(n as f64 / denom, height).max(1.0 / ppp)
        }
    };
    egui::Shape::mesh(stacked_mesh_impl(
        classes, order, bin_width, height, ppp, style, false, scale,
    ))
}

/// Sparkline renderer with adaptive local/canvas peak normalization so even
/// low-rate nodes (e.g. a few packets over 30s) show clear, readable pulses
/// without painting a flat 1pt baseline across empty zero-count buckets.
#[allow(clippy::too_many_arguments)]
pub(super) fn sparkline_shape(
    classes: &[[usize; 7]],
    order: [usize; 7],
    bin_width: f32,
    height: f32,
    ppp: f32,
    style: u8,
    seconds: f64,
    bytes: bool,
    ceiling_rate: f64,
    tail_seconds: Option<(usize, f64)>,
) -> egui::Shape {
    let unit = if bytes { 1000.0 } else { 1.0 };
    let full_denom = (seconds * unit).max(1e-6);
    let tail_override = tail_bin_denom(seconds, bytes, tail_seconds);
    let floor_ceiling = if bytes { 2.0 } else { 4.0 };
    let peak = ceiling_rate.max(floor_ceiling);
    let log_peak = (1.0 + peak).ln().max(1e-6);
    let usable = (height - 2.0).max(4.0);
    let min_px = (1.5 / ppp).max(1.25);
    let scale = |bin_idx: usize, n: usize| {
        if n == 0 {
            0.0
        } else {
            let denom = tail_override
                .filter(|&(idx, _)| idx == bin_idx)
                .map_or(full_denom, |(_, d)| d);
            let rate = n as f64 / denom;
            let norm = ((1.0 + rate).ln() / log_peak).clamp(0.0, 1.0) as f32;
            (norm * usable).max(min_px)
        }
    };
    egui::Shape::mesh(stacked_mesh_impl(
        classes, order, bin_width, height, ppp, style, false, scale,
    ))
}

#[cfg(test)]
fn stacked_mesh(
    classes: &[[usize; 7]],
    order: [usize; 7],
    bin_width: f32,
    height: f32,
    ppp: f32,
    style: u8,
    scale: impl Fn(usize) -> f32,
) -> egui::epaint::Mesh {
    stacked_mesh_impl(classes, order, bin_width, height, ppp, style, false, |_, n| {
        scale(n)
    })
}

/// Draw translucent fills first, followed by every protocol's contour. A
/// stable ordering across the complete mesh avoids color blocks at rank swaps.
fn stacked_mesh_impl(
    classes: &[[usize; 7]],
    order: [usize; 7],
    bin_width: f32,
    height: f32,
    ppp: f32,
    style: u8,
    draw_empty_baseline: bool,
    scale: impl Fn(usize, usize) -> f32,
) -> egui::epaint::Mesh {
    let mut fills = egui::epaint::Mesh::default();
    let mut contours = egui::epaint::Mesh::default();
    let x = |bin: f32| bin * bin_width;
    // One logical point remains visible on both standard and Retina screens.
    let stroke = 1.0_f32;
    let total_width = classes.len() as f32 * bin_width;
    let levels_at = |idx: usize| -> [f32; 7] {
        std::array::from_fn(|k| height - scale(idx, classes[idx][k]).min(height))
    };
    let active: [bool; 7] = std::array::from_fn(|bucket| classes.iter().any(|bin| bin[bucket] > 0));
    let fill_alpha = if style == 0 {
        BAR_FILL_ALPHA
    } else {
        CURVE_FILL_ALPHA
    };
    let fill_top_colors: [Color32; 7] =
        std::array::from_fn(|bucket| with_alpha(bucket_color(bucket), fill_alpha));
    let fill_bottom_colors: [Color32; 7] =
        std::array::from_fn(|bucket| with_alpha(bucket_color(bucket), FILL_BOTTOM_ALPHA));
    let contour_colors: [Color32; 7] =
        std::array::from_fn(|bucket| with_alpha(bucket_color(bucket), 240));
    let mut polylines: [Vec<Pos2>; 7] = std::array::from_fn(|_| Vec::new());
    let flush_bucket =
        |contours: &mut egui::epaint::Mesh, pts: &mut Vec<Pos2>, color: Color32| {
            emit_uniform_polyline(contours, pts, stroke, total_width, height, color);
            pts.clear();
        };
    let mut segment = |x0: f32, x1: f32, a: [f32; 7], b: [f32; 7]| {
        if x0 >= x1 {
            return;
        }
        for bucket in order.into_iter().rev() {
            let top = [a[bucket], b[bucket]];
            if top == [height, height] {
                if style == 0 || !draw_empty_baseline || !active[bucket] {
                    if style != 0 && !polylines[bucket].is_empty() {
                        flush_bucket(&mut contours, &mut polylines[bucket], contour_colors[bucket]);
                    }
                    continue;
                }
            } else {
                add_band_quad(
                    &mut fills,
                    [x0, x1],
                    top,
                    [height; 2],
                    fill_top_colors[bucket],
                    fill_bottom_colors[bucket],
                );
            }
            if style == 0 {
                let edge = top.map(|v| (v + stroke).min(height));
                add_band_quad(
                    &mut contours,
                    [x0, x1],
                    top,
                    edge,
                    contour_colors[bucket],
                    contour_colors[bucket],
                );
            } else {
                let y_cap = if top == [height, height] {
                    height - stroke
                } else {
                    height
                };
                let p0 = Pos2::new(x0, top[0].min(y_cap));
                let p1 = Pos2::new(x1, top[1].min(y_cap));
                let pts = &mut polylines[bucket];
                match pts.last().copied() {
                    Some(prev) if (prev.x - p0.x).abs() < 1e-3 && (prev.y - p0.y).abs() < 1e-3 => {
                        pts.push(p1);
                    }
                    Some(_) => {
                        flush_bucket(&mut contours, pts, contour_colors[bucket]);
                        pts.push(p0);
                        pts.push(p1);
                    }
                    None => {
                        pts.push(p0);
                        pts.push(p1);
                    }
                }
            }
        }
    };
    if style == 0 {
        let mut i = 0;
        while i < classes.len() {
            let levels = levels_at(i);
            let mut end = i + 1;
            while end < classes.len() && levels_at(end) == levels {
                end += 1;
            }
            segment(
                pixel_edge(x(i as f32), ppp),
                pixel_edge(x(end as f32), ppp),
                levels,
                levels,
            );
            i = end;
        }
    } else if !classes.is_empty() {
        let first = levels_at(0);
        segment(x(0.0), x(0.5), first, first);
        let mut i = 0;
        while i + 1 < classes.len() {
            let a = levels_at(i);
            let b = levels_at(i + 1);
            if a == b {
                let mut end = i + 1;
                while end + 1 < classes.len() && levels_at(end + 1) == a {
                    end += 1;
                }
                segment(x(i as f32 + 0.5), x(end as f32 + 0.5), a, a);
                i = end;
                continue;
            }
            let has_zero_transition = a
                .iter()
                .zip(b)
                .any(|(&a, b)| (a == height) != (b == height));
            let steps = if style == 2 {
                if has_zero_transition { 8 } else { 4 }
            } else if has_zero_transition {
                2
            } else {
                1
            };
            let center = i as f32 + 0.5;
            let mut prev_x = x(center);
            let mut prev = a;
            for j in 1..steps {
                let sample = j as f32 / steps as f32;
                let next = std::array::from_fn(|k| {
                    // A zero bucket stays empty from its own left boundary to
                    // its right; the curve descends/rises in the occupied side.
                    let t = if a[k] == height {
                        (2.0 * sample - 1.0).max(0.0)
                    } else if b[k] == height {
                        (2.0 * sample).min(1.0)
                    } else {
                        sample
                    };
                    if t == 0.0 {
                        a[k]
                    } else if t == 1.0 {
                        b[k]
                    } else {
                        let mix = if style == 2 {
                            t * t * (3.0 - 2.0 * t)
                        } else {
                            t
                        };
                        a[k] + (b[k] - a[k]) * mix
                    }
                });
                let sample_x = x(center + sample);
                segment(prev_x, sample_x, prev, next);
                prev_x = sample_x;
                prev = next;
            }
            // Keep exact subpixel knot positions and always emit the actual
            // right knot. Rounded samples could share a column and drop it.
            segment(prev_x, x(center + 1.0), prev, b);
            i += 1;
        }
        let last = levels_at(classes.len() - 1);
        segment(
            x(classes.len() as f32 - 0.5),
            x(classes.len() as f32),
            last,
            last,
        );
        for bucket in order.into_iter().rev() {
            if !polylines[bucket].is_empty() {
                flush_bucket(&mut contours, &mut polylines[bucket], contour_colors[bucket]);
            }
        }
    }
    fills.append(contours);
    fills
}

/// Emit a constant-perpendicular-width contour ribbon along the upper curve
/// boundary using shared clamped-miter vertices (pure 4-vertex quads, zero
/// overdraw and zero hammerhead ears on sharp spikes).
fn emit_uniform_polyline(
    mesh: &mut egui::epaint::Mesh,
    pts: &[Pos2],
    stroke: f32,
    max_x: f32,
    height: f32,
    color: Color32,
) {
    if pts.len() < 2 {
        return;
    }
    // Collapse duplicate and collinear consecutive points so plateaus emit a
    // single uniform quad and sharp bends stay crisp.
    let mut clean: Vec<Pos2> = Vec::with_capacity(pts.len());
    for &p in pts {
        if let Some(&last) = clean.last() {
            if (p.x - last.x).abs() <= 1e-5 && (p.y - last.y).abs() <= 1e-5 {
                continue;
            }
        }
        while clean.len() >= 2 {
            let a = clean[clean.len() - 2];
            let b = clean[clean.len() - 1];
            let d0 = b - a;
            let d1 = p - b;
            let cross = (d0.x * d1.y - d0.y * d1.x).abs();
            let scale = d0.length() * d1.length();
            if d0.dot(d1) > 0.0 && cross <= 1e-4 * scale.max(1e-6) {
                clean.pop();
            } else {
                break;
            }
        }
        clean.push(p);
    }
    if clean.len() < 2 {
        return;
    }
    let clamp_pos = |p: Pos2| Pos2::new(p.x.clamp(0.0, max_x.max(0.0)), p.y.clamp(0.0, height));
    let seg_normal = |a: Pos2, b: Pos2| -> Vec2 {
        let dx = b.x - a.x;
        let dy = b.y - a.y;
        let len = dx.hypot(dy);
        if len <= 1e-6 {
            Vec2::new(0.0, 1.0)
        } else {
            // Since dx >= 0, (-dy, dx)/len points downward/inward into the fill.
            Vec2::new(-dy / len, dx / len)
        }
    };
    let n_segs = clean.len() - 1;
    let normals: Vec<Vec2> = (0..n_segs)
        .map(|i| seg_normal(clean[i], clean[i + 1]))
        .collect();
    let mut inner: Vec<Pos2> = Vec::with_capacity(clean.len());
    for i in 0..clean.len() {
        let offset = if i == 0 {
            normals[0] * stroke
        } else if i == n_segs {
            normals[n_segs - 1] * stroke
        } else {
            let n0 = normals[i - 1];
            let n1 = normals[i];
            let bisector = n0 + n1;
            if bisector.length_sq() > 1e-6 {
                let dir = bisector.normalized();
                let cos_half = dir.dot(n0).clamp(0.25, 1.0);
                let miter_len = (stroke / cos_half).min(stroke * 1.45);
                dir * miter_len
            } else {
                Vec2::new(0.0, stroke)
            }
        };
        inner.push(clamp_pos(clean[i] + offset));
    }
    for i in 0..n_segs {
        let base = mesh.vertices.len() as u32;
        mesh.colored_vertex(inner[i], color);
        mesh.colored_vertex(clean[i], color);
        mesh.colored_vertex(clean[i + 1], color);
        mesh.colored_vertex(inner[i + 1], color);
        mesh.add_triangle(base, base + 1, base + 2);
        mesh.add_triangle(base, base + 2, base + 3);
    }
}

fn add_band_quad(
    mesh: &mut egui::epaint::Mesh,
    x: [f32; 2],
    top: [f32; 2],
    bottom: [f32; 2],
    top_color: Color32,
    bottom_color: Color32,
) {
    if top == bottom {
        return;
    }
    let base = mesh.vertices.len() as u32;
    mesh.colored_vertex(Pos2::new(x[0], bottom[0]), bottom_color);
    mesh.colored_vertex(Pos2::new(x[0], top[0]), top_color);
    mesh.colored_vertex(Pos2::new(x[1], top[1]), top_color);
    mesh.colored_vertex(Pos2::new(x[1], bottom[1]), bottom_color);
    mesh.add_triangle(base, base + 1, base + 2);
    mesh.add_triangle(base, base + 2, base + 3);
}

#[cfg(test)]
mod stacking_tests {
    use super::*;

    #[test]
    fn aligned_right_edge_has_a_display_bin_and_an_inside_pixel() {
        let range = (0.0, 1.0);
        let grid = stable_grid(range, 8);
        assert!(grid.bin_index(range.1).is_some());
        assert!(grid.edge(grid.bins) > range.1);
        let rect = Rect::from_min_max(Pos2::new(10.0, 10.0), Pos2::new(110.0, 50.0));
        for ppp in [1.0, 2.0] {
            let mark = endpoint_pixel(rect, range, range.1, ppp).unwrap();
            assert!(mark.width() > 0.0);
            assert!(mark.right() <= rect.right());
            assert!(mark.left() < rect.right());
        }
        assert!(endpoint_pixel(rect, range, 1.1, 1.0).is_none());
    }

    #[test]
    fn live_detail_clip_stops_at_latest_pixel_for_every_style() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        for ppp in [1.0, 2.0, 3.0] {
            let ctx = egui::Context::default();
            ctx.set_pixels_per_point(ppp);
            let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
            let bytes = source::sample().raw(0).unwrap();
            let packet = |time| Observation {
                timestamp_ticks: Some(time),
                ticks_per_second: Some(1000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: bytes.len() as u32,
                data: bytes.clone(),
            };
            let mut session = Session::new_live(SourceMetadata {
                backend: "test".into(),
                interface: None,
                clock: None,
            })
            .unwrap();
            session.append_live(vec![packet(0), packet(6)]).unwrap();
            app.load(session, "test".into());
            app.follow_live = true;
            let rect = Rect::from_min_size(Pos2::new(100.2, 30.0), egui::vec2(600.3, 62.0));
            let range = (-0.001, 0.011);
            let expected = latest_pixel_edge(rect, range, 0.006, ppp);
            for style in [ChartStyle::Bars, ChartStyle::Line, ChartStyle::Smooth] {
                app.chart_style = style;
                let out = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(
                            Pos2::ZERO,
                            egui::vec2(900.0, 300.0),
                        )),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            app.paint_chart(ui, rect, range, false);
                        });
                    },
                );
                let mesh = out
                    .shapes
                    .iter()
                    .find(|shape| matches!(shape.shape, egui::Shape::Vec(_)))
                    .unwrap();
                assert_eq!(mesh.clip_rect.right(), expected);
                assert_eq!(
                    mesh.clip_rect.left(),
                    latest_pixel_edge(rect, range, 0.0, ppp)
                );
                assert!((expected * ppp).fract().abs() < 0.0001);
                assert!(expected <= rect.left() + 0.6 * rect.width());
                let grid = app.plot_context.bins.grid.unwrap();
                let expected_bins = bucket_bins(
                    app.session
                        .protocol_bins(0, grid.start, grid.edge(grid.bins), grid.bins),
                    grid.bins,
                );
                assert_eq!(app.plot_context.bins.counts, expected_bins);

                let mut tinted = mesh.shape.clone();
                tint_context_shape(&mut tinted);
                assert_ne!(tinted, mesh.shape);
                let builds = app.plot_context.stats().0;
                app.packet_filters = source::packet_filter::PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::Is,
                        predicate: FilterPredicate::Protocol("UDP".into()),
                    }],
                )
                .unwrap();
                let out = ctx.run(Default::default(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.paint_context_chart(ui, rect, range);
                    });
                });
                let context = out
                    .shapes
                    .iter()
                    .find(|shape| matches!(shape.shape, egui::Shape::Vec(_)))
                    .unwrap();
                assert_eq!(context.clip_rect, mesh.clip_rect);
                assert_eq!(context.shape, tinted);
                assert_eq!(app.plot_context.stats().0, builds);
                app.packet_filters = Default::default();
            }
            // A late packet changes its original bucket, not the latest edge.
            app.session.append_live(vec![packet(3)]).unwrap();
            app.plot_context.revision_checked = Instant::now() - LIVE_DETAIL_REFRESH;
            let out = ctx.run(Default::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.paint_chart(ui, rect, range, false);
                });
            });
            let mesh = out
                .shapes
                .iter()
                .find(|shape| matches!(shape.shape, egui::Shape::Vec(_)))
                .unwrap();
            assert_eq!(mesh.clip_rect.right(), expected);
            let grid = app.plot_context.bins.grid.unwrap();
            assert_eq!(
                app.plot_context.bins.counts,
                bucket_bins(
                    app.session
                        .protocol_bins(0, grid.start, grid.edge(grid.bins), grid.bins),
                    grid.bins
                )
            );
            app.follow_live = false;
            let out = ctx.run(Default::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.paint_chart(ui, rect, range, false);
                });
            });
            let mesh = out
                .shapes
                .iter()
                .find(|shape| matches!(shape.shape, egui::Shape::Vec(_)))
                .unwrap();
            assert_eq!(mesh.clip_rect.right(), rect.right());
        }
    }

    fn density_peak_at(mesh: &egui::epaint::Mesh, x: f32, bottom: f32) -> f32 {
        let mut top = bottom;
        for indices in mesh.indices.chunks_exact(3) {
            for (i, j) in [(0, 1), (1, 2), (2, 0)] {
                let a = mesh.vertices[indices[i] as usize].pos;
                let b = mesh.vertices[indices[j] as usize].pos;
                if x >= a.x.min(b.x) && x <= a.x.max(b.x) {
                    let y = if a.x == b.x {
                        a.y.min(b.y)
                    } else {
                        a.y + (b.y - a.y) * ((x - a.x) / (b.x - a.x))
                    };
                    top = top.min(y);
                }
            }
        }
        bottom - top
    }

    #[test]
    fn main_and_overview_keep_peak_height_across_pan_and_live_spikes() {
        use protocol_analyzer_core::{Observation, SourceMetadata};

        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let mut session = Session::new_live(SourceMetadata {
            backend: "scale-repro".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        let bytes = source::sample().raw(0).unwrap();
        let packet = |tick| Observation {
            timestamp_ticks: Some(tick),
            ticks_per_second: Some(1024),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        };
        let group = |first_bin: u64, base| {
            (0..128)
                .flat_map(|i| {
                    let count = if i == 64 { 3 } else { base };
                    (0..count).map(move |_| packet((first_bin + i) * 512))
                })
                .collect::<Vec<_>>()
        };
        session.append_live(group(0, 1)).unwrap();
        session.append_live(group(128, 2)).unwrap();
        app.load(session, "synthetic".into());

        let rect = Rect::from_min_size(Pos2::new(12.0, 20.0), egui::vec2(768.0, 80.0));
        let peak_x = rect.left() + (64.5 / 128.0) * rect.width();
        let render = |app: &mut Analyzer, range, overview| {
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(900.0, 200.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .show(ctx, |ui| {
                            let grid = app.paint_chart(ui, rect, range, overview);
                            assert_eq!(grid.step, 0.5);
                        })
                        .inner
                },
            );
            let mesh = output
                .shapes
                .iter()
                .find_map(|item| match &item.shape {
                    egui::Shape::Mesh(mesh) => Some(mesh),
                    _ => None,
                })
                .unwrap();
            density_peak_at(mesh, peak_x, rect.bottom())
        };

        let styles = [ChartStyle::Bars, ChartStyle::Line, ChartStyle::Smooth];
        let reference = rate_height(6.0, rect.height());
        for (index, style) in styles.into_iter().enumerate() {
            app.chart_style = style;
            let first = render(&mut app, (0.0, 64.0), false);
            let first_overview = render(&mut app, (0.0, 64.0), true);
            let second = render(&mut app, (64.0, 128.0), false);
            let second_overview = render(&mut app, (64.0, 128.0), true);
            assert!((first - reference).abs() <= 0.5);
            assert!((first_overview - reference).abs() <= 0.5);
            assert_eq!(first, second);
            assert_eq!(first_overview, second_overview);

            // Append a compact burst outside the reference bin while following.
            app.follow_live = true;
            app.session
                .append_live(vec![packet(120 * 1024); 120 + index])
                .unwrap();
            app.plot_context.revision_checked = Instant::now() - LIVE_DETAIL_REFRESH;
            app.plot_overview.revision_checked = Instant::now() - LIVE_OVERVIEW_REFRESH;
            assert_eq!(second, render(&mut app, (64.0, 128.0), false));
            assert_eq!(second_overview, render(&mut app, (64.0, 128.0), true));
        }
    }

    #[test]
    fn equal_mean_rates_keep_height_when_bucket_width_doubles_in_every_style() {
        let fine = [[2, 1, 0, 0, 0, 0, 0]; 8];
        let coarse = [[4, 2, 0, 0, 0, 0, 0]; 4];
        let height = 80.0;
        for style in 0..=2 {
            let measure = |counts: &[[usize; 7]], width, seconds| {
                let egui::Shape::Mesh(mesh) = density_shape(
                    counts,
                    protocol_order(counts),
                    width,
                    height,
                    2.0,
                    style,
                    seconds,
                ) else {
                    panic!("expected density mesh")
                };
                density_peak_at(&mesh, 12.0, height)
            };
            let peak = measure(&fine, 4.0, 0.25);
            assert_eq!(peak, measure(&coarse, 8.0, 0.5));
            assert!((peak - rate_height(8.0, height)).abs() <= 0.5);
        }
    }

    #[test]
    fn exact_bin_edges_do_not_reassign_after_pan_or_incremental_update() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let mut session = Session::new_live(SourceMetadata {
            backend: "bin-edge-test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        let bytes = source::sample().raw(0).unwrap();
        let packet = |tick| Observation {
            timestamp_ticks: Some(tick),
            ticks_per_second: Some(1024),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        };
        session
            .append_live(vec![packet(0), packet(128), packet(256), packet(512)])
            .unwrap();
        let grid = stable_grid((0.01, 0.51), 4);
        let next = stable_grid((0.14, 0.64), 4);
        assert_eq!(grid.step, 0.125);
        assert_eq!(next.step, grid.step);
        let mut cache = TrackBins::default();
        let query = |start, end, n| bucket_bins(session.protocol_bins(0, start, end, n), n);
        let first = cache.update(grid, query).to_vec();
        let second = cache.update(next, query);
        assert_eq!(first[1..], second[..first.len() - 1]);
        let (start, end) = next.range();
        assert_eq!(second, query(start, end, next.bins));
        assert_eq!(
            second
                .iter()
                .map(|bin| bin.iter().sum::<usize>())
                .collect::<Vec<_>>(),
            [1, 1, 0, 1, 0]
        );
        assert_eq!(next.bin_index(0.25), Some(1));
        assert_eq!(next.bin_index(0.25_f64.next_down()), Some(0));
        let crossing_zero = stable_grid((-0.5, 0.5), 8);
        assert_eq!(crossing_zero.bin_index(0.25), Some(6));
        assert_eq!(crossing_zero.bin_index(0.25_f64.next_down()), Some(5));
    }

    #[test]
    fn nearby_dirty_bins_are_queried_together_without_changing_counts() {
        let grid = StableGrid {
            start: 0.0,
            step: 1.0,
            bins: 12,
        };
        let mut values = [[0usize; 7]; 12];
        let mut cache = TrackBins::default();
        cache.update(grid, |start, end, _| {
            values[start as usize..end as usize].to_vec()
        });
        for i in [0usize, 2, 5, 10] {
            values[i][0] = i + 1;
            cache.invalidate_time(i as f64 + 0.5);
        }
        let mut ranges = Vec::new();
        let actual = cache.update(grid, |start, end, _| {
            ranges.push((start as usize, end as usize));
            values[start as usize..end as usize].to_vec()
        });
        assert_eq!(ranges, [(0, 6), (10, 11)]);
        assert_eq!(actual, values);
    }

    #[test]
    fn placed_mesh_reuses_a_device_pixel_and_does_not_accumulate_pan_error() {
        let mut placement = PlacedPlot::default();
        placement.set(point_columns([(0.1, 0)], (1.2, 13.1), 1.25, 190));
        let get = |plot: &mut PlacedPlot, x, y| match plot.at(x, y, 1.25) {
            egui::Shape::Mesh(mesh) => mesh,
            _ => panic!("expected mesh"),
        };
        let original = get(&mut placement, 3.1, 5.1);
        assert!(std::sync::Arc::ptr_eq(
            &original,
            &get(&mut placement, 3.2, 5.15)
        ));
        for i in 0..200 {
            let _ = get(&mut placement, i as f32 * 0.7, 5.1);
        }
        assert_eq!(get(&mut placement, 3.1, 5.1).vertices, original.vertices);
        assert!(original.vertices.iter().all(|vertex| {
            [vertex.pos.x, vertex.pos.y].into_iter().all(|p| {
                let scaled = p * 1.25;
                (scaled - scaled.round()).abs() < 1e-5
            })
        }));
    }

    #[test]
    fn coincident_sparse_points_have_disjoint_translucent_protocol_segments() {
        let egui::Shape::Mesh(mesh) = point_columns(
            [(0.1, 0), (0.11, 0), (0.2, 1), (0.9, 0)],
            (0.0, 12.0),
            1.25,
            190,
        ) else {
            panic!("expected mesh");
        };
        assert_eq!(mesh.indices.len(), 18);
        assert!(mesh.vertices.iter().all(|v| v.color.a() == 190));
        let rect = |i: usize| {
            let mut rect = Rect::NOTHING;
            for vertex in &mesh.vertices[i * 4..(i + 1) * 4] {
                rect.extend_with(vertex.pos);
            }
            rect
        };
        assert_eq!(rect(0).bottom(), rect(1).top());
        assert_eq!(rect(0).right(), rect(2).left());
    }

    #[test]
    fn curve_samples_share_subpixel_edges_without_horizontal_cracks() {
        let classes = [[1, 3, 0, 0, 0, 0, 0], [2, 1, 0, 0, 0, 0, 0]];
        for style in [1, 2] {
            let mesh = stacked_mesh(
                &classes,
                protocol_order(&classes),
                7.3,
                80.0,
                1.25,
                style,
                |n| n as f32 * 5.0,
            );
            let mut ranges = std::collections::BTreeMap::<u32, u32>::new();
            for quad in mesh.vertices.chunks_exact(4) {
                if quad[1].color.a() != CURVE_FILL_ALPHA {
                    continue;
                }
                assert_eq!(quad[0].color.a(), FILL_BOTTOM_ALPHA);
                assert_eq!(quad[3].color.a(), FILL_BOTTOM_ALPHA);
                let left = quad[0].pos.x.to_bits();
                let right = quad[3].pos.x.to_bits();
                assert!(right > left);
                assert_eq!(ranges.insert(left, right).unwrap_or(right), right);
            }
            let ranges = ranges.into_iter().collect::<Vec<_>>();
            assert_eq!(ranges.len(), if style == 1 { 3 } else { 6 });
            assert!(ranges.windows(2).all(|pair| pair[0].1 == pair[1].0));
        }
    }

    #[test]
    fn smooth_curve_reaches_every_bucket_center_without_seams() {
        let classes = [
            [3, 0, 0, 0, 0, 0, 0],
            [1, 0, 0, 0, 0, 0, 0],
            [4, 0, 0, 0, 0, 0, 0],
        ];
        for (ppp, width) in [(1.0, 2.0), (1.0, 3.0), (2.0, 1.5), (2.0, 3.3), (2.0, 6.7)] {
            let height = 80.0;
            let mesh = stacked_mesh(
                &classes,
                protocol_order(&classes),
                width,
                height,
                ppp,
                2,
                |n| n as f32 * 5.0,
            );
            let fills: Vec<_> = mesh
                .vertices
                .chunks_exact(4)
                .filter(|quad| quad[1].color.a() == CURVE_FILL_ALPHA)
                .collect();
            for pair in fills.windows(2) {
                assert_eq!(
                    pair[0][2].pos, pair[1][1].pos,
                    "mesh seam at {ppp}×, bin {width}pt"
                );
            }
            for (bin, values) in classes.iter().enumerate() {
                let center = Pos2::new(width * (bin as f32 + 0.5), height - values[0] as f32 * 5.0);
                assert!(fills
                    .iter()
                    .any(|piece| (piece[1].pos - center).length() < 1e-5
                        || (piece[2].pos - center).length() < 1e-5));
            }
        }
    }

    #[test]
    fn flat_contours_keep_their_width_on_both_sides_of_a_step() {
        // Repro from a 30 s capture: a long constant-rate run followed
        // by a sharp drop grew a solid triangle across the whole plateau.
        let mut bins = vec![[0; 7]; 3];
        bins.extend([[80, 0, 0, 0, 0, 0, 0]; 125]);
        bins.extend([[15, 0, 0, 0, 0, 0, 0]; 80]);
        bins.extend([[0; 7]; 3]);
        for style in [1, 2] {
            for (ppp, width) in [(1.0, 2.5), (1.25, 3.2), (2.2, 1.8)] {
                let mesh = stacked_mesh(
                    &bins, protocol_order(&bins), width, 100.0, ppp, style, |n| n as f32,
                );
                let mut plateaus = 0;
                for quad in mesh.vertices.chunks_exact(4) {
                    if quad[0].color.a() != 240 || quad[1].pos.y != quad[2].pos.y {
                        continue;
                    }
                    if quad[2].pos.x - quad[1].pos.x > width * 50.0 {
                        plateaus += 1;
                        assert_eq!(quad[0].pos.y - quad[1].pos.y, 1.0);
                        assert_eq!(quad[3].pos.y - quad[2].pos.y, 1.0);
                    }
                }
                assert_eq!(plateaus, 2);
            }
        }
    }

    #[test]
    fn steep_curve_keeps_solid_normal_width_and_exact_height() {
        let classes = [
            [8, 0, 0, 0, 0, 0, 0],
            [8, 0, 0, 0, 0, 0, 0],
            [2, 0, 0, 0, 0, 0, 0],
        ];
        let mesh = stacked_mesh(&classes, protocol_order(&classes), 4.0, 80.0, 2.0, 1, |n| {
            n as f32 * 5.0
        });
        let contour = mesh
            .vertices
            .chunks_exact(4)
            .find(|quad| quad[0].color.a() == 240 && quad[1].pos.x == 6.0 && quad[2].pos.x == 10.0)
            .unwrap();
        assert_eq!(contour[1].pos.y, 40.0);
        assert_eq!(contour[2].pos.y, 70.0);
        assert!(contour.iter().all(|v| v.color.a() == 240));
        let edge = contour[2].pos - contour[1].pos;
        let unit_n = Vec2::new(-edge.y / edge.length(), edge.x / edge.length());
        let start_thickness = (contour[0].pos - contour[1].pos).dot(unit_n);
        let end_thickness = (contour[3].pos - contour[2].pos).dot(unit_n);
        assert!((start_thickness - 1.0).abs() < 0.05);
        assert!((end_thickness - 1.0).abs() < 0.05);
        let incoming = mesh
            .vertices
            .chunks_exact(4)
            .find(|quad| quad[0].color.a() == 240 && quad[1].pos.x == 0.0 && quad[2].pos.x == 6.0)
            .unwrap();
        assert_eq!(incoming[2].pos, contour[1].pos);
        // Shared clamped-miter vertex keeps upper & inner joins watertight with zero overdraw.
        assert_eq!(incoming[3].pos, contour[0].pos);
        assert_eq!(incoming[0].pos.y - incoming[1].pos.y, 1.0);
    }

    #[test]
    fn curve_fill_leaves_each_known_zero_bucket_empty() {
        let classes = [
            [3, 1, 0, 0, 0, 0, 0],
            [0, 2, 0, 0, 0, 0, 0],
            [3, 3, 0, 0, 0, 0, 0],
        ];
        let width = 7.7;
        for ppp in [1.0, 2.0] {
            for style in [1, 2] {
                let mesh = stacked_mesh(
                    &classes,
                    protocol_order(&classes),
                    width,
                    80.0,
                    ppp,
                    style,
                    |n| n as f32 * 5.0,
                );
                let color = with_alpha(bucket_color(0), CURVE_FILL_ALPHA);
                let spans: Vec<_> = mesh
                    .vertices
                    .chunks_exact(4)
                    .filter(|piece| piece[1].color == color)
                    .collect();
                assert!(!spans.is_empty());
                assert!(spans
                    .iter()
                    .all(|piece| piece[3].pos.x <= width || piece[0].pos.x >= width * 2.0));
            }
        }
    }

    #[test]
    fn hover_uses_the_same_half_open_stable_bin_as_the_chart() {
        let grid = StableGrid {
            start: 0.0,
            step: 0.5,
            bins: 4,
        };
        let rect = Rect::from_min_max(Pos2::new(10.0, 0.0), Pos2::new(110.0, 20.0));
        assert_eq!(hover_bin(grid, (0.0, 2.0), rect, 10.0), Some((0.0, 0.5)));
        assert_eq!(hover_bin(grid, (0.0, 2.0), rect, 35.0), Some((0.5, 1.0)));
        assert_eq!(hover_bin(grid, (0.0, 2.0), rect, 110.0), None);
        let text = format_bin_tooltip(
            0.5,
            1.0,
            Some("12:30:00.5 – 12:30:01"),
            [("TCP".to_owned(), 2), ("DNS".to_owned(), 3)],
        );
        assert!(text.starts_with("12:30:00.5 – 12:30:01\n"));
        assert!(text.contains("桶宽 500 ms · 左闭右开"));
        assert!(text.contains("TCP: 2") && text.contains("DNS: 3") && text.contains("合计: 5"));
        assert_eq!(format_bin_width(2.0), "2 s");
        assert_eq!(format_bin_width(0.000_007_629_394_531_25), "7.629 µs");
        assert_eq!(
            format_bin_width(0.000_000_119_209_289_550_781_25),
            "119.209 ns"
        );
    }

    #[test]
    fn tooltip_reports_the_per_protocol_compression_and_keeps_exact_counts() {
        let total_only = format_bin_tooltip(0.0, 1.0, None, [("TCP", 6_000), ("DNS", 6_000)]);
        assert!(!total_only.contains("高峰高度已压缩"));
        let one_protocol = format_bin_tooltip(0.0, 1.0, None, [("TCP", 50_000)]);
        assert!(one_protocol.contains("高峰高度已压缩"));
        assert!(one_protocol.contains("TCP: 50000"));
        assert!(one_protocol.contains("平均 50000.000 包/秒"));

        let en_packets = format_metric_tooltip_localized(
            crate::i18n::Language::En,
            false,
            0.0,
            1.0,
            None,
            [("TCP", 50_000)],
        );
        assert!(en_packets.contains("Bin width 1 s · [start, end)"));
        assert!(en_packets.contains("Total: 50000"));
        assert!(en_packets.contains("Avg 50000.000 pkt/s (peaks compressed)"));

        let en_bytes = format_metric_tooltip_localized(
            crate::i18n::Language::En,
            true,
            0.0,
            1.0,
            None,
            [("TCP", 2_000)],
        );
        assert!(en_bytes.contains("Total: 2000 B"));
        assert!(en_bytes.contains("Avg ") && en_bytes.contains("/s"));
    }

    #[test]
    fn incremental_bins_fetch_only_exposed_and_invalidated_ranges() {
        let mut cache = TrackBins::default();
        let mut requests = Vec::new();
        let mut run = |grid, cache: &mut TrackBins| {
            cache
                .update(grid, |a, b, count| {
                    requests.push((a, b, count));
                    (0..count)
                        .map(|i| [(a as usize) + i, 0, 0, 0, 0, 0, 0])
                        .collect()
                })
                .to_vec()
        };
        let first = run(
            StableGrid {
                start: 0.0,
                step: 1.0,
                bins: 5,
            },
            &mut cache,
        );
        assert_eq!(
            first.iter().map(|v| v[0]).collect::<Vec<_>>(),
            [0, 1, 2, 3, 4]
        );
        let next = run(
            StableGrid {
                start: 2.0,
                step: 1.0,
                bins: 5,
            },
            &mut cache,
        );
        assert_eq!(
            next.iter().map(|v| v[0]).collect::<Vec<_>>(),
            [2, 3, 4, 5, 6]
        );
        cache.invalidate_range(3.1, 4.0);
        let next = run(
            StableGrid {
                start: 2.0,
                step: 1.0,
                bins: 5,
            },
            &mut cache,
        );
        assert_eq!(
            next.iter().map(|v| v[0]).collect::<Vec<_>>(),
            [2, 3, 4, 5, 6]
        );
        assert_eq!(requests, [(0.0, 5.0, 5), (5.0, 7.0, 2), (3.0, 4.0, 1)]);
    }

    #[test]
    fn dirty_bin_is_half_open_at_fractional_edges() {
        let grid = StableGrid {
            start: -0.4,
            step: 0.1,
            bins: 9,
        };
        let mut cache = TrackBins::default();
        cache.update(grid, |_, _, n| vec![[1; 7]; n]);
        let time = grid.start + 6.0 * grid.step;
        cache.invalidate_time(time.next_down());
        assert!(cache.values[5].is_none());
        assert!(cache.values[6].is_some());
        cache.update(grid, |_, _, n| vec![[1; 7]; n]);
        cache.invalidate_time(time);
        assert!(cache.values[5].is_some());
        assert!(cache.values[6].is_none());
    }

    #[test]
    fn compressed_rate_scale_keeps_low_rates_and_separates_high_peaks_in_all_styles() {
        assert_eq!(rate_height(0.0, 100.0), 0.0);
        assert!(rate_height(1.0, 100.0) < rate_height(10.0, 100.0));
        let rates = [10_000, 20_000, 50_000, 100_000];
        assert!((rate_height(RATE_COMPRESSION_START, 100.0) - 84.0).abs() < 0.001);
        for height in [22.0, 42.0, 100.0] {
            let heights = rates.map(|rate| rate_height(rate as f64, height));
            eprintln!("{height}pt plot: {rates:?} pps => {heights:?}pt");
            assert!(heights.windows(2).all(|pair| pair[1] - pair[0] > 0.5));
            assert!(rate_height(f64::INFINITY, height) < height);
        }
        for style in 0..=2 {
            let peaks = rates.map(|rate| {
                let values = [[rate, 0, 0, 0, 0, 0, 0]; 3];
                let egui::Shape::Mesh(mesh) = density_shape(
                    &values,
                    protocol_order(&values),
                    10.0,
                    100.0,
                    2.0,
                    style,
                    1.0,
                ) else {
                    panic!("density must use a mesh");
                };
                density_peak_at(&mesh, 15.0, 100.0)
            });
            assert!(peaks.windows(2).all(|pair| pair[1] > pair[0]));
        }
    }

    #[test]
    fn order_puts_rare_counts_first_with_stable_ties() {
        let order = protocol_order(&[[100, 4, 1, 0, 0, 0, 0], [20, 2, 0, 0, 0, 0, 0]]);
        assert!(order.iter().position(|&b| b == 2) < order.iter().position(|&b| b == 1));
        assert!(order.iter().position(|&b| b == 1) < order.iter().position(|&b| b == 0));
    }

    #[test]
    fn protocols_share_baseline_and_keep_order_through_rank_changes() {
        let classes = [[8, 2, 0, 0, 0, 0, 0], [2, 8, 0, 0, 0, 0, 0]];
        for style in 0..=2 {
            let mesh = stacked_mesh(
                &classes,
                protocol_order(&classes),
                10.0,
                100.0,
                1.0,
                style,
                |n| n as f32 * 5.0,
            );
            for x in [0.0, if style == 0 { 10.0 } else { 15.0 }] {
                let fills: Vec<_> = mesh
                    .vertices
                    .chunks_exact(4)
                    .filter(|q| q[0].pos.x == x && q[0].pos.y == 100.0)
                    .collect();
                assert!(fills
                    .iter()
                    .any(|q| q[1].pos.y == 60.0 || q[1].pos.y == 61.0));
                assert!(fills
                    .iter()
                    .any(|q| q[1].pos.y == 90.0 || q[1].pos.y == 91.0));
                assert_eq!(
                    fills.first().unwrap()[1].color,
                    with_alpha(
                        bucket_color(1),
                        if style == 0 {
                            BAR_FILL_ALPHA
                        } else {
                            CURVE_FILL_ALPHA
                        },
                    )
                );
                assert_eq!(
                    fills.first().unwrap()[0].color,
                    with_alpha(bucket_color(1), FILL_BOTTOM_ALPHA)
                );
            }
        }
    }

    #[test]
    fn fills_precede_stronger_contours_across_crossings_and_densities() {
        let classes = [
            [8, 2, 0, 0, 0, 0, 0],
            [2, 8, 0, 0, 0, 0, 0],
            [0; 7],
            [8, 2, 0, 0, 0, 0, 0],
        ];
        for ppp in [1.0, 2.0] {
            for style in 0..=2 {
                let mesh = stacked_mesh(
                    &classes,
                    protocol_order(&classes),
                    10.0,
                    100.0,
                    ppp,
                    style,
                    |n| n as f32 * 5.0,
                );
                let quads: Vec<_> = mesh.vertices.chunks_exact(4).collect();
                let boundary = quads.iter().position(|q| q[0].color.a() == 240).unwrap();
                let fill_alpha = if style == 0 {
                    BAR_FILL_ALPHA
                } else {
                    CURVE_FILL_ALPHA
                };
                assert!(quads[..boundary].iter().all(|q| {
                    q[1].color.a() == fill_alpha
                        && q[2].color.a() == fill_alpha
                        && q[0].color.a() == FILL_BOTTOM_ALPHA
                        && q[3].color.a() == FILL_BOTTOM_ALPHA
                }));
                assert!(quads[boundary..].iter().all(|q| q[0].color.a() == 240));
                assert!(quads[boundary..].iter().all(|q| q[1].color.a() == 240));
                for bucket in [0, 1] {
                    let contour = with_alpha(bucket_color(bucket), 240);
                    let pieces: Vec<_> = quads[boundary..]
                        .iter()
                        .filter(|q| q[0].color == contour)
                        .collect();
                    assert!(!pieces.is_empty());
                    if style != 0 {
                        assert_eq!(pieces.first().unwrap()[1].pos.x, 0.0);
                        assert_eq!(pieces.last().unwrap()[2].pos.x, 40.0);
                        // Adjacent segments without a zero-gap share watertight vertices.
                        for pair in pieces.windows(2) {
                            let same_x = (pair[0][2].pos.x - pair[1][1].pos.x).abs() <= 1e-4;
                            assert!(
                                !same_x
                                    || (pair[0][2].pos == pair[1][1].pos
                                        && pair[0][3].pos == pair[1][0].pos),
                                "style={style} ppp={ppp} bucket={bucket} p0={:?} p1={:?}",
                                pair[0].iter().map(|v| v.pos).collect::<Vec<_>>(),
                                pair[1].iter().map(|v| v.pos).collect::<Vec<_>>(),
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn curves_reach_zero_bucket_without_histogram_bars() {
        let classes = [[3, 0, 0, 0, 0, 0, 0], [0; 7], [3, 0, 0, 0, 0, 0, 0]];
        for style in [1, 2] {
            let mesh = stacked_mesh(
                &classes,
                protocol_order(&classes),
                10.0,
                100.0,
                1.0,
                style,
                |n| n as f32 * 10.0,
            );
            // Without an empty bottom baseline, the curve cleanly touches y=100 at the
            // zero-bucket boundary (x=10.0 and x=20.0) without emitting a flat bar at y=100.
            assert!(mesh
                .vertices
                .iter()
                .any(|v| v.pos == Pos2::new(10.0, 100.0)));
            assert!(mesh
                .vertices
                .iter()
                .any(|v| v.pos == Pos2::new(20.0, 100.0)));
            assert!(mesh
                .vertices
                .iter()
                .all(|v| (0.0..=30.0).contains(&v.pos.x) && (70.0..=100.0).contains(&v.pos.y)));
            assert!(mesh
                .vertices
                .chunks_exact(4)
                .any(|q| q[1].pos.y != q[2].pos.y));
        }
        let gap = [[3, 0, 0, 0, 0, 0, 0], [0; 7], [0; 7], [3, 0, 0, 0, 0, 0, 0]];
        for style in [1, 2] {
            let mesh = stacked_mesh(&gap, protocol_order(&gap), 10.0, 100.0, 1.0, style, |n| {
                n as f32 * 10.0
            });
            // Empty zero-gap buckets must NOT emit a bottom baseline strip.
            assert!(!mesh.vertices.chunks_exact(4).any(|q| {
                q[1].pos.x >= 15.0 && q[2].pos.x <= 25.0 && q[1].pos.y >= 99.0 && q[2].pos.y >= 99.0
            }));
        }
    }

    #[test]
    fn a_spike_does_not_change_other_bucket_heights() {
        let normal = [[100, 100, 0, 0, 0, 0, 0]; 3];
        let mut spike = normal;
        spike[2][0] = 50_000;
        for style in 0..=2 {
            let peak = |classes: &[[usize; 7]]| {
                let egui::Shape::Mesh(mesh) = density_shape(
                    classes,
                    protocol_order(classes),
                    10.0,
                    100.0,
                    1.0,
                    style,
                    1.0,
                ) else {
                    panic!("mesh")
                };
                density_peak_at(&mesh, 1.0, 100.0)
            };
            assert_eq!(peak(&normal), peak(&spike));
            assert!(peak(&normal) > 40.0);
        }
    }

    #[test]
    fn constant_runs_keep_mesh_size_bounded() {
        let classes = [[20, 10, 0, 0, 0, 0, 0]; 4096];
        for style in 0..=2 {
            let mesh = stacked_mesh(
                &classes,
                protocol_order(&classes),
                1.0,
                100.0,
                1.0,
                style,
                |n| n as f32,
            );
            assert!(
                mesh.vertices.len() <= 48,
                "style {style}: {}",
                mesh.vertices.len()
            );
        }
    }

    #[test]
    fn structural_packet_filter_hash_distinguishes_predicates_and_relations() {
        use source::packet_filter::{
            FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet,
        };
        assert_eq!(packet_filter_hash(&PacketFilterSet::default()), 0);
        let tcp_is = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("TCP".into()),
            }],
        )
        .unwrap();
        let tcp_not = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::IsNot,
                predicate: FilterPredicate::Protocol("TCP".into()),
            }],
        )
        .unwrap();
        let udp_is = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("UDP".into()),
            }],
        )
        .unwrap();
        assert_ne!(packet_filter_hash(&tcp_is), 0);
        assert_eq!(packet_filter_hash(&tcp_is), packet_filter_hash(&tcp_is));
        assert_ne!(packet_filter_hash(&tcp_is), packet_filter_hash(&tcp_not));
        assert_ne!(packet_filter_hash(&tcp_is), packet_filter_hash(&udp_is));
    }

    #[test]
    fn plot_cache_exposes_per_protocol_cached_bins_after_paint_chart() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/demo_traffic.pcap");
        let session = source::open(&fixture).unwrap();
        let (start, last) = session.time_bounds(session.active_section).unwrap();
        let range = (start, last + 0.001);
        app.load(session, "demo".into());
        let rect = Rect::from_min_size(Pos2::new(10.0, 10.0), egui::vec2(500.0, 60.0));
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(600.0, 200.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.paint_chart(ui, rect, range, false);
                });
            },
        );
        let grid = app.plot_context.cached_grid().expect("settled grid");
        let cached = app
            .plot_context
            .cached_bins()
            .expect("cached protocol bins");
        let expected = app.session.protocol_bins(
            app.session.active_section,
            grid.start,
            grid.edge(grid.bins),
            grid.bins,
        );
        assert_eq!(cached.len(), expected.len());
        for (proto, counts) in cached {
            assert_eq!(expected.get(proto), Some(counts));
        }
    }

    #[test]
    fn area_fills_fade_vertically_to_near_transparent_baseline_and_preserve_context_tint() {
        let classes = [[10, 4, 0, 0, 0, 0, 0], [18, 2, 0, 0, 0, 0, 0]];
        for style in 0..=2 {
            let expected_top = if style == 0 {
                BAR_FILL_ALPHA
            } else {
                CURVE_FILL_ALPHA
            };
            let mut shape = density_shape(
                &classes,
                protocol_order(&classes),
                12.0,
                80.0,
                2.0,
                style,
                1.0,
            );
            let egui::Shape::Mesh(ref mesh) = shape else {
                panic!("expected mesh");
            };
            let fill_quads: Vec<_> = mesh
                .vertices
                .chunks_exact(4)
                .filter(|q| q[1].color.a() == expected_top)
                .collect();
            assert!(!fill_quads.is_empty());
            assert!(fill_quads.iter().all(|q| {
                q[2].color.a() == expected_top
                    && q[0].color.a() == FILL_BOTTOM_ALPHA
                    && q[3].color.a() == FILL_BOTTOM_ALPHA
            }));
            tint_context_shape(&mut shape);
            let egui::Shape::Mesh(ref tinted) = shape else {
                panic!("expected tinted mesh");
            };
            assert!(tinted
                .vertices
                .iter()
                .any(|v| v.color == with_alpha(CONTEXT_SLATE, 26)));
            assert!(tinted
                .vertices
                .iter()
                .any(|v| v.color == with_alpha(CONTEXT_SLATE, 3)));
            assert!(tinted
                .vertices
                .iter()
                .any(|v| v.color == with_alpha(CONTEXT_SLATE, 92)));
        }
    }

    #[test]
    fn build_132_partial_tail_bin_prevents_sparkline_and_metric_tail_plunge() {
        let grid = StableGrid {
            start: 0.0,
            step: 1.0,
            bins: 4,
        };
        // Steady 100 pkt/s for bins 0..3; bin 3 is 0.25s elapsed with 25 packets (still 100 pkt/s!).
        let tail = partial_tail_bin(grid, 3.25).expect("partial tail bin must be detected");
        assert_eq!(tail.0, 3);
        assert!((tail.1 - 0.25).abs() < 1e-9);
        assert!(partial_tail_bin(grid, 3.98).is_none());

        let classes = [
            [100, 0, 0, 0, 0, 0, 0],
            [50, 0, 0, 0, 0, 0, 0],
            [100, 0, 0, 0, 0, 0, 0],
            [25, 0, 0, 0, 0, 0, 0],
        ];
        let order = protocol_order(&classes);
        let top_y_in_bin = |shape: &egui::Shape, bin: usize, bin_width: f32| -> f32 {
            let egui::Shape::Mesh(mesh) = shape else {
                panic!("expected mesh");
            };
            let x_mid = (bin as f32 + 0.5) * bin_width;
            mesh.indices
                .chunks_exact(3)
                .filter_map(|tri| {
                    let pts = [
                        mesh.vertices[tri[0] as usize].pos,
                        mesh.vertices[tri[1] as usize].pos,
                        mesh.vertices[tri[2] as usize].pos,
                    ];
                    let lo = pts[0].x.min(pts[1].x).min(pts[2].x);
                    let hi = pts[0].x.max(pts[1].x).max(pts[2].x);
                    (lo <= x_mid && x_mid <= hi)
                        .then(|| pts[0].y.min(pts[1].y).min(pts[2].y))
                })
                .fold(f32::INFINITY, f32::min)
        };
        let uncompensated = sparkline_shape(&classes, order, 10.0, 30.0, 2.0, 0, 1.0, false, 100.0, None);
        let compensated = sparkline_shape(&classes, order, 10.0, 30.0, 2.0, 0, 1.0, false, 100.0, Some(tail));
        let y_steady = top_y_in_bin(&compensated, 2, 10.0);
        let y_tail_comp = top_y_in_bin(&compensated, 3, 10.0);
        let y_tail_raw = top_y_in_bin(&uncompensated, 3, 10.0);
        assert!(
            (y_tail_comp - y_steady).abs() < 0.05,
            "compensated tail bin top y ({y_tail_comp}) must match steady rate ({y_steady})"
        );
        assert!(
            y_tail_raw > y_tail_comp + 4.0,
            "uncompensated tail bin ({y_tail_raw}) would visibly plunge below compensated ({y_tail_comp})"
        );

        let metric_comp = metric_shape_with_tail(&classes, order, 10.0, 60.0, 2.0, 0, 1.0, false, Some(tail));
        assert!(
            (top_y_in_bin(&metric_comp, 3, 10.0) - top_y_in_bin(&metric_comp, 2, 10.0)).abs() < 0.05
        );
    }

    #[test]
    fn build_133_tail_bin_denom_handles_short_live_bins_without_collapsing() {
        for seconds in [0.0078125_f64, 0.015625, 0.03125] {
            for bytes in [false, true] {
                let unit = if bytes { 1000.0 } else { 1.0 };
                let full_denom = seconds * unit;
                let expected_floor = (seconds * 0.25).max(0.05_f64.min(seconds * 0.5)) * unit;

                // Mid-bin elapsed (75% of step) scales linearly without clamping to 50 ms.
                let elapsed_mid = seconds * 0.75;
                let (idx, mid_denom) =
                    tail_bin_denom(seconds, bytes, Some((12, elapsed_mid))).unwrap();
                assert_eq!(idx, 12);
                assert!(mid_denom.is_finite() && mid_denom > 0.0);
                assert!(
                    mid_denom <= full_denom + 1e-12,
                    "tail denom {mid_denom} must never exceed full bin width {full_denom} for step={seconds}"
                );
                assert!(
                    (mid_denom - elapsed_mid * unit).abs() < 1e-9,
                    "expected exact elapsed scaling {}, got {mid_denom}",
                    elapsed_mid * unit
                );

                // Early-bin elapsed (10% of step) clamps to the proportional floor, still <= step.
                let (_, early_denom) =
                    tail_bin_denom(seconds, bytes, Some((12, seconds * 0.1))).unwrap();
                assert!(early_denom.is_finite() && early_denom > 0.0);
                assert!(early_denom <= full_denom + 1e-12);
                assert!(
                    (early_denom - expected_floor).abs() < 1e-9,
                    "expected floor {expected_floor}, got {early_denom}"
                );
            }

            // partial_tail_bin and tail_bin_quant stay finite and valid for short steps.
            let grid = StableGrid {
                start: 0.0,
                step: seconds,
                bins: 16,
            };
            let tail = partial_tail_bin(grid, 5.0 * seconds + 0.5 * seconds).unwrap();
            assert_eq!(tail.0, 5);
            assert!((tail.1 - 0.5 * seconds).abs() < 1e-12);
            let quant = tail_bin_quant(seconds, Some(tail));
            assert_eq!(quant >> 8, 5);
            assert_eq!(quant & 0xff, 10);
        }

        // Degenerate / non-finite inputs never produce NaN or panic.
        assert!(tail_bin_denom(0.0, false, Some((0, 0.001))).is_none());
        assert!(tail_bin_denom(f64::NAN, false, Some((0, 0.001))).is_none());
        assert!(tail_bin_denom(0.015625, false, Some((0, f64::NAN))).is_none());
        assert_eq!(tail_bin_quant(0.0, Some((0, 0.001))), 0);
        assert_eq!(tail_bin_quant(0.015625, Some((0, f64::NAN))), 0);
    }

    #[test]
    fn build_133_scan_protocol_metric_bins_respects_deadline_and_converges() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let raw = source::sample().raw(0).unwrap();
        let make_session = |timestamps: &[u64]| {
            let mut session = Session::new_live(SourceMetadata {
                backend: "budget-test".into(),
                interface: None,
                clock: None,
            })
            .unwrap();
            session
                .append_live(
                    timestamps
                        .iter()
                        .enumerate()
                        .map(|(i, &tick)| Observation {
                            timestamp_ticks: Some(tick),
                            ticks_per_second: Some(1000),
                            timestamp_offset_seconds: Some(0),
                            interface_id: 0,
                            section: 0,
                            linktype: 1,
                            original_len: 60 + (i as u32 % 17) * 10,
                            data: raw.clone(),
                        })
                        .collect(),
                )
                .unwrap();
            session
        };

        // Case 1: packets spread across 8 bins (multi-bin progressive completion).
        let spread: Vec<u64> = (0..80).map(|i| i * 100).collect(); // 0.0s..7.9s
        let session = make_session(&spread);
        let grid = StableGrid {
            start: 0.0,
            step: 1.0,
            bins: 8,
        };
        let query = source::session_worker::FrameQuery {
            section: 0,
            scope: source::session_worker::PageScope::Overall,
            protocol: source::session_worker::ProtocolQuery::All,
            filter: Default::default(),
            text: String::new(),
        };
        let expected = session.with_frame_range(&query, 0.0, 8.0, |range| {
            let mut partial = None;
            let (map, completed, hit) = scan_protocol_metric_bins(
                &session.packets,
                &range,
                0.0,
                8.0,
                8,
                true,
                Instant::now() + std::time::Duration::from_secs(10),
                4095,
                &mut partial,
            );
            assert_eq!(completed, 8);
            assert!(!hit);
            map
        });

        let mut track_bins = TrackBins::default();
        let mut partial = None;
        let mut frames = 0usize;
        let expired = Instant::now() - std::time::Duration::from_secs(1);
        loop {
            frames += 1;
            let mut incomplete = false;
            track_bins.update_protocols(grid, |start, end, bins| {
                let (data, completed, hit) =
                    session.with_frame_range(&query, start, end, |range| {
                        scan_protocol_metric_bins(
                            &session.packets,
                            &range,
                            start,
                            end,
                            bins,
                            true,
                            expired,
                            7,
                            &mut partial,
                        )
                    });
                if hit {
                    incomplete = true;
                }
                (data, completed)
            });
            if !incomplete {
                break;
            }
            assert!(frames < 32, "progressive multi-bin scan must converge");
        }
        assert!(frames > 1, "expired deadline must split work across frames");
        assert_eq!(track_bins.protocol_map, expected);

        // Case 2: all packets inside bin 0 (single-bin PartialBinScan resumption).
        let clustered: Vec<u64> = (0..40).map(|i| i * 5).collect(); // all in [0.0, 0.2s) -> bin 0
        let clustered_session = make_session(&clustered);
        let expected_clustered =
            clustered_session.with_frame_range(&query, 0.0, 4.0, |range| {
                let mut p = None;
                let (map, completed, hit) = scan_protocol_metric_bins(
                    &clustered_session.packets,
                    &range,
                    0.0,
                    4.0,
                    4,
                    true,
                    Instant::now() + std::time::Duration::from_secs(10),
                    4095,
                    &mut p,
                );
                assert_eq!(completed, 4);
                assert!(!hit);
                map
            });
        let grid4 = StableGrid {
            start: 0.0,
            step: 1.0,
            bins: 4,
        };
        let mut single_bins = TrackBins::default();
        let mut single_partial = None;
        let mut single_frames = 0usize;
        loop {
            single_frames += 1;
            let mut incomplete = false;
            single_bins.update_protocols(grid4, |start, end, bins| {
                let (data, completed, hit) =
                    clustered_session.with_frame_range(&query, start, end, |range| {
                        scan_protocol_metric_bins(
                            &clustered_session.packets,
                            &range,
                            start,
                            end,
                            bins,
                            true,
                            expired,
                            7,
                            &mut single_partial,
                        )
                    });
                if hit {
                    incomplete = true;
                }
                (data, completed)
            });
            if !incomplete {
                break;
            }
            assert!(single_frames < 32, "single-bin partial scan must converge");
        }
        assert!(single_frames > 1);
        assert!(single_partial.is_none());
        assert_eq!(single_bins.protocol_map, expected_clustered);
    }
}
