//! Investigation states belong to one recording and are dropped on source
//! changes. Capture continues while the selected evidence is being compared.
use super::*;
use crate::remote::range_view::Scope;
use protocol_analyzer_paged_history::comparison::{
    Comparison, Dimension, Entry, Metric, Report, Span, Subject, Volume, PAGE,
};
use std::collections::BTreeMap;

#[derive(Clone, PartialEq)]
struct Key {
    generation: u64,
    section: u32,
    filter: PacketFilterSet,
    scope: TrackScope,
    scope_filter: Result<PacketFilterSet, String>,
    spec: Comparison,
    through_id: u64,
}
impl Key {
    fn same_investigation(&self, next: &Self) -> bool {
        self.generation == next.generation
            && self.section == next.section
            && self.filter == next.filter
            && self.scope == next.scope
            && self.scope_filter == next.scope_filter
            && self.spec.periods == next.spec.periods
            && self.spec.through == next.spec.through
            && self.through_id <= next.through_id
    }
}
struct Return {
    map_options: topology_ui::indexed::PageOptions,
    neighbours: bool,
    main: MainView,
    mode: inspector_ui::AnalysisMode,
    parent: Option<Box<Return>>,
    view: (f64, f64),
    range: Option<(f64, f64)>,
    scope: TrackScope,
    filters: PacketFilterSet,
    quick_search: String,
    follow: bool,
    compare: bool,
    origin: i128,
    section: u32,
    previous_view: Option<(f64, f64)>,
    selected: Option<usize>,
    field: Option<(usize, usize)>,
    drawer: bool,
    replay: bool,
    head: f64,
    cursor: Option<(f64, usize)>,
    exact: Option<crate::remote::range_view::ReplayPoint>,
    list_follow: bool,
}
#[derive(Default)]
pub(super) struct State {
    pub comparing: bool,
    pub(super) reference: Option<(u32, Span)>,
    pub(super) dimension: Dimension,
    page: usize,
    worker: crate::local_viewport::ReaderWorker,
    running: Option<(Key, crate::local_viewport::ReaderTicket<Report>)>,
    updating: crate::swr::DelayedNotice,
    result: Option<(Key, Result<Report, String>)>,
    back: Option<Return>,
    frozen: Option<Key>,
    pinned: Option<(Key, crate::local_viewport::LocalPagedReaderSpec)>,
}
impl State {
    pub(super) fn shutdown(&mut self) {
        self.running = None;
        self.updating.clear();
        self.worker.shutdown();
        self.pinned = None;
    }

    pub(super) fn comparison_ready(&self) -> bool {
        self.result.as_ref().is_some_and(|(_, res)| res.is_ok())
    }
}
fn ns(origin: i128, t: f64) -> i128 {
    origin.saturating_add((t * 1e9).round() as i128)
}
fn relative(origin: i128, range: Span) -> (f64, f64) {
    (
        (range.0 - origin) as f64 / 1e9,
        (range.1 - origin) as f64 / 1e9,
    )
}
#[cfg(test)]
fn periods(
    available: Span,
    target: Span,
    picked: Option<Span>,
    explicit: bool,
) -> Result<[Span; 2], &'static str> {
    periods_localized(
        crate::i18n::Language::ZhCn,
        available,
        target,
        picked,
        explicit,
    )
}

fn periods_localized(
    lang: crate::i18n::Language,
    available: Span,
    target: Span,
    picked: Option<Span>,
    explicit: bool,
) -> Result<[Span; 2], &'static str> {
    let (start, end) = (target.0.max(available.0), target.1.min(available.1));
    if end <= start {
        return Err(crate::i18n::t(
            lang,
            "No comparable records in the current range",
            "当前范围内没有可对比的记录",
        ));
    }
    if let Some(base) = picked {
        if base.0 < available.0 || base.1 > available.1 || base.0 >= base.1 {
            return Err(crate::i18n::t(
                lang,
                "Baseline range is outside this recording's available span",
                "对照段超出了这份记录的可用范围",
            ));
        }
        if base == (start, end) {
            return Err(crate::i18n::t(
                lang,
                "Baseline pinned; brush another range above to compare",
                "已固定对照段，请在上方框选要比较的时段",
            ));
        }
        return Ok([(start, end), base]);
    }
    if start - (end - start) >= available.0 {
        return Ok([(start, end), (start - (end - start), start)]);
    }
    if !explicit && end - start >= 2 {
        let middle = start + (end - start) / 2;
        return Ok([(middle, end), (start, middle)]);
    }
    Err(crate::i18n::t(
        lang,
        "No preceding equal-length span. Pin this range as baseline, then brush another range.",
        "前面没有等长记录。可将这段设为对照，再框选另一段",
    ))
}
impl Analyzer {
    fn investigation_origin(&self) -> i128 {
        self.clock_origin().unwrap_or(0)
    }
    fn recorded_span(&self) -> Option<Span> {
        let (lo, mut hi) = if let Some(p) = self.viewport_provider.as_ref() {
            p.bounds.absolute()
        } else {
            let origin = self.investigation_origin();
            let (a, b) = self.session.time_bounds(self.session.active_section)?;
            (ns(origin, a), ns(origin, b) + 1)
        };
        if self.replay_active {
            hi = hi.min(ns(self.investigation_origin(), self.playhead) + 1);
        }
        (hi > lo).then_some((lo, hi))
    }
    fn clamp_comparison_view_to_recorded(&mut self) {
        if self.selection.is_some() {
            return;
        }
        let Some(available) = self.recorded_span() else {
            return;
        };
        let origin = self.investigation_origin();
        let (rec_start, rec_end) = relative(origin, available);
        if rec_end <= rec_start {
            return;
        }
        let span = (self.view.1 - self.view.0).max(navigation::MIN_SPAN);
        if self.view.1 > rec_end {
            let new_end = rec_end;
            let new_start = (new_end - span).max(rec_start);
            if new_end > new_start {
                self.view = (new_start, new_end);
            }
        }
    }
    pub(super) fn can_compare_periods(&self) -> bool {
        self.viewport_provider
            .as_ref()
            .is_none_or(|p| p.supports_comparison())
            && self.recorded_span().is_some()
    }
    pub(super) fn open_period_comparison(&mut self, ctx: &egui::Context) {
        self.investigation.comparing = true;
        self.investigation.page = 0;
        self.investigation.frozen = None;
        self.investigation.pinned = None;
        self.follow_live = false;
        self.live_frame = None;
        self.playing = false;
        self.clamp_comparison_view_to_recorded();
        ctx.request_repaint();
    }
    pub(super) fn investigation_back_label(
        &self,
        lang: crate::i18n::Language,
    ) -> Option<&'static str> {
        let back = self.investigation.back.as_ref()?;
        let show = (self.main_view != MainView::Topology && self.main_view != back.main)
            || (back.neighbours
                && self.main_view == MainView::Topology
                && !self.investigation.comparing);
        if !show {
            return None;
        }
        Some(if back.neighbours {
            crate::i18n::t(lang, "‹ Full Graph", "‹ 返回全图")
        } else if back.main == MainView::Diagnostics {
            crate::i18n::t(lang, "‹ Diagnostics", "‹ 返回分析")
        } else if back.compare {
            crate::i18n::t(lang, "‹ Compare", "‹ 返回对比")
        } else {
            crate::i18n::t(lang, "‹ Topology", "‹ 返回拓扑")
        })
    }
    pub(super) fn investigation_buttons(&mut self, ui: &mut egui::Ui) {
        let lang = crate::i18n::current(ui.ctx());
        if self.main_view == MainView::Topology && self.investigation.comparing {
            if ui
                .add(theme::control_button(crate::i18n::t(
                    lang,
                    "← Back to Topology",
                    "← 返回拓扑",
                )))
                .on_hover_text(crate::i18n::t(
                    lang,
                    "Exit time-range comparison and return to topology graph",
                    "退出时段对比并返回拓扑视图",
                ))
                .clicked()
            {
                self.investigation.comparing = false;
                self.investigation.page = 0;
                self.investigation.frozen = None;
                self.investigation.pinned = None;
                self.investigation.running = None;
                self.investigation.updating.clear();
            }
        }
        if self.investigation.back.as_ref().is_some_and(|back| {
            back.neighbours
                && (!self.has_active_packet_filters() || !self.paged_map.options.related_only)
        }) {
            self.investigation.back = None;
        }
        if let Some(title) = self.investigation_back_label(lang) {
            if ui.add(theme::control_button(title)).clicked() {
                self.return_to_relations(ui.ctx());
            }
        }
    }
    pub(super) fn drill_into(
        &mut self,
        ctx: &egui::Context,
        condition: PacketFilterSet,
        period: Option<Span>,
        open_frame: Option<u64>,
    ) {
        self.remember_route(false);
        self.enter_scope(ctx, condition, period);
        self.switch_to_packets(ctx);
        if let Some(index) = open_frame
            .and_then(|id| id.checked_sub(1))
            .and_then(|n| usize::try_from(n).ok())
        {
            self.jump_to_frame(ctx, index, false);
        }
        ctx.request_repaint();
    }
    pub(super) fn show_neighbours(&mut self, ctx: &egui::Context, condition: PacketFilterSet) {
        self.remember_route(true);
        self.enter_scope(ctx, condition, None);
        self.paged_map.options.page = 0;
        self.paged_map.options.search.clear();
        self.paged_map.options.related_only = true;
        ctx.request_repaint();
    }
    fn remember_route(&mut self, neighbours: bool) {
        let origin = self.investigation_origin();
        // Graph → neighbourhood → analysis → evidence. A new search on a
        // branch replaces that branch rather than retaining heavy reports.
        let parent = self
            .investigation
            .back
            .take()
            .filter(|b| {
                b.main == MainView::Topology
                    && (self.main_view == MainView::Diagnostics
                        || (!neighbours && self.main_view == MainView::Topology && b.neighbours))
            })
            .map(Box::new);
        self.investigation.back = Some(Return {
            map_options: self.paged_map.options.clone(),
            neighbours,
            main: self.main_view,
            mode: self.diagnostics_mode,
            parent,
            view: self.view,
            range: self.selection,
            scope: self.track_scope.clone(),
            filters: self.packet_filters.clone(),
            quick_search: self.packet_quick_search.clone(),
            follow: self.follow_live,
            compare: self.investigation.comparing,
            origin,
            section: self.session.active_section,
            previous_view: self.previous_view,
            selected: self.selected,
            field: self.selected_field,
            drawer: self.drawer_open,
            replay: self.replay_active,
            head: self.playhead,
            cursor: self.replay_cursor,
            exact: self.viewport_provider.as_ref().and_then(|v| v.exact_step()),
            list_follow: self.playback_list_follow,
        });
    }
    fn enter_scope(
        &mut self,
        ctx: &egui::Context,
        condition: PacketFilterSet,
        period: Option<Span>,
    ) {
        let origin = self.investigation_origin();
        if let Some(p) = period {
            let r = relative(origin, p);
            self.selection = Some(r);
            if r.0 < self.view.0 || r.1 > self.view.1 {
                self.view = (r.0, r.1.max(r.0 + navigation::MIN_SPAN));
            }
        }
        self.playing = false;
        self.follow_live = false;
        self.clear_analysis_origin(ctx);
        self.filter_panel_open = false;
        ctx.data_mut(|d| {
            d.insert_temp(
                egui::Id::new(("show-all-packets", self.session_generation)),
                false,
            )
        });
        let filtered = self.packet_filters.intersect(&condition);
        self.apply_packet_filters(filtered);
        workbench_integration::sync_packet_filter(
            ctx,
            self.session_generation,
            &self.packet_filters,
        );
        self.rebuild_filter();
    }
    fn return_to_relations(&mut self, ctx: &egui::Context) {
        let Some(back) = self.investigation.back.take() else {
            return;
        };
        if back.section != self.session.active_section {
            return;
        }
        let shift = (back.origin - self.investigation_origin()) as f64 / 1e9;
        self.follow_live = back.follow && self.view_is_appending();
        self.view = (back.view.0 + shift, back.view.1 + shift);
        self.selection = back.range.map(|(a, b)| (a + shift, b + shift));
        self.track_scope = match back.scope {
            TrackScope::Custom(id)
                if self
                    .custom_tracks
                    .iter()
                    .any(|track| track.id == id && track.visible) =>
            {
                TrackScope::Custom(id)
            }
            TrackScope::Custom(_) => TrackScope::Overall,
            other => other,
        };
        self.previous_view = back.previous_view.map(|(lo, hi)| (lo + shift, hi + shift));
        self.replay_active = back.replay;
        self.playing = false;
        self.playhead = back.head + shift;
        self.replay_cursor = back.cursor.map(|(time, id)| (time + shift, id));
        self.playback_list_follow = back.list_follow;
        self.pending_scroll_to_selected = None;
        self.jump_flash_target = None;
        if let Some(viewport) = self.viewport_provider.as_mut() {
            viewport.restore_step(back.exact);
        }
        self.drawer_open = false;
        self.selected = back.selected;
        self.selected_field = back.field;
        if back.drawer {
            if let Some(id) = back.selected {
                self.open_inspector_frame(id, false);
                self.selected_field = back.field;
            }
        }
        self.investigation.comparing = back.compare;
        self.paged_map.options = back.map_options;
        self.clear_analysis_origin(ctx);
        self.packet_quick_search = back.quick_search;
        self.apply_packet_filters(back.filters);
        workbench_integration::sync_packet_filter(
            ctx,
            self.session_generation,
            &self.packet_filters,
        );
        self.rebuild_filter();
        self.investigation.back = back.parent.map(|p| *p);
        self.diagnostics_mode = back.mode;
        self.switch_main_view(ctx, back.main);
        ctx.request_repaint();
    }
    pub(super) fn paint_intervals(
        &self,
        ui: &egui::Ui,
        rect: Rect,
        view: (f64, f64),
        overview: bool,
    ) {
        if !self.investigation.comparing || self.main_view != MainView::Topology || view.1 <= view.0
        {
            return;
        }
        let Some(support) = self.recorded_span() else {
            return;
        };
        let origin = self.investigation_origin();
        let (a, b) = self.workbench_time_range();
        let pinned = self
            .investigation
            .reference
            .filter(|v| v.0 == self.session.active_section)
            .map(|v| v.1);
        let lang = crate::i18n::current(ui.ctx());
        let spans = periods_localized(
            lang,
            support,
            (ns(origin, a), ns(origin, b)),
            pinned,
            self.selection.is_some(),
        )
        .ok();
        let painter = ui.painter().with_clip_rect(ui.clip_rect().intersect(rect));
        for (span, color) in [
            (
                spans.map(|p| p[1]).or(pinned),
                egui::Color32::from_rgb(105, 82, 172),
            ),
            (spans.map(|p| p[0]), theme::ACCENT),
        ] {
            let Some(range) = span else { continue };
            let (a, b) = relative(origin, range);
            if b <= view.0 || a >= view.1 {
                continue;
            }
            let ppp = ui.ctx().pixels_per_point().max(0.1);
            let x = |t: f64| {
                super::pixel_edge(
                    rect.left()
                        + (((t - view.0) / (view.1 - view.0)).clamp(0., 1.) as f32) * rect.width(),
                    ppp,
                )
            };
            let bar = Rect::from_min_max(
                egui::pos2(x(a), rect.top()),
                egui::pos2(x(b), rect.bottom()),
            );
            painter.rect_filled(bar, 0., color.gamma_multiply(0.058));
            painter.hline(
                bar.x_range(),
                rect.top() + 1.5,
                egui::Stroke::new(if overview { 2.0_f32 } else { 3.0_f32 }, color),
            );
        }
    }
    fn compare_key(&self, ctx: &egui::Context, periods: [Span; 2]) -> Key {
        let through_id = self
            .viewport_provider
            .as_ref()
            .map_or(self.session.packets.len() as u64, |p| p.through_id);
        let through = self.replay_active.then(|| {
            let exact = self
                .viewport_provider
                .as_ref()
                .and_then(|p| p.exact_step())
                .filter(|p| {
                    self.replay_cursor
                        .is_some_and(|(_, id)| id as u64 + 1 == p.packet_id)
                });
            exact.map_or(
                (
                    ns(self.investigation_origin(), self.playhead),
                    self.replay_cursor.map_or(through_id, |(_, i)| i as u64 + 1),
                ),
                |p| (p.time_ns, p.packet_id),
            )
        });
        let metric =
            if timeline_ui::timeline_metric(ctx) == timeline_ui::TimelineMetric::BytesPerSecond {
                Metric::Bytes
            } else {
                Metric::Packets
            };
        Key {
            generation: self.session_generation,
            section: self.session.active_section,
            filter: self.effective_packet_filters(),
            scope: self.track_scope.clone(),
            scope_filter: self.local_scope_filters(),
            through_id,
            spec: Comparison {
                periods,
                dimension: self.investigation.dimension,
                metric,
                page: self.investigation.page,
                through,
            },
        }
    }
    fn collect_comparison(&self, lang: crate::i18n::Language, key: &Key) -> Result<Report, String> {
        let query = self.frame_query(self.indexed_scope().ok_or_else(|| {
            crate::i18n::t(lang, "Preparing this track…", "正在准备这条轨道")
        })?);
        if self.custom_track_preparing() || self.packet_query_pending() {
            return Err(crate::i18n::t(
                lang,
                "Updating filter results…",
                "正在更新筛选结果",
            )
            .into());
        }
        for &span in &key.spec.periods {
            let (a, b) = relative(self.investigation_origin(), span);
            if self.session.should_prepare_frame_query(&query, a, b) {
                if !self
                    .session
                    .prepare_frame_query(&query, Instant::now() + Duration::from_millis(4))
                {
                    return Err(crate::i18n::t(
                        lang,
                        "Preparing filter index…",
                        "正在准备筛选索引",
                    )
                    .into());
                }
            }
        }
        let mut grouped = BTreeMap::<Subject, [Volume; 2]>::new();
        let mut report = Report::default();
        for (which, &span) in key.spec.periods.iter().enumerate() {
            let range = relative(self.investigation_origin(), span);
            self.session
                .with_frame_range(&query, range.0, range.1, |r| {
                    let r = if self.replay_active {
                        r.through(self.playhead, self.replay_cursor)
                    } else {
                        r
                    };
                    for i in r.ids() {
                        if i as u64 >= key.through_id {
                            continue;
                        }
                        let packet = &self.session.packets[i];
                        let ((src, dst), process) = self.session.packet_ips_and_process(i);
                        let direction = self.session.packet_direction(i);
                        report.unknown_direction |= direction.is_none();
                        let identity = protocol_analyzer_paged_history::membership::classify(
                            key.spec.dimension,
                            (src, dst),
                            process,
                            direction,
                            &packet.protocol,
                        );
                        grouped.entry(identity).or_default()[which]
                            .add(packet.original_len, i as u64 + 1);
                        report.totals[which].add(packet.original_len, i as u64 + 1);
                    }
                })
        }
        report.subjects = grouped.len();
        let mut rows = grouped
            .into_iter()
            .map(|(subject, samples)| Entry { subject, samples })
            .collect::<Vec<_>>();
        rows.sort_by(|a, b| {
            key.spec
                .change(b.samples)
                .abs()
                .total_cmp(&key.spec.change(a.samples).abs())
                .then_with(|| b.samples[0].bytes.cmp(&a.samples[0].bytes))
                .then_with(|| b.samples[0].packets.cmp(&a.samples[0].packets))
        });
        report.entries = rows
            .into_iter()
            .skip(key.spec.page * PAGE)
            .take(PAGE)
            .collect();
        Ok(report)
    }
    fn compare_read(&mut self, ctx: &egui::Context, key: &Key) -> Result<(), String> {
        if self
            .investigation
            .result
            .as_ref()
            .is_some_and(|(k, _)| k == key)
        {
            self.investigation.running = None;
            self.investigation.updating.clear();
            return Ok(());
        }
        if let Some((running_key, ticket)) = self.investigation.running.as_ref() {
            if running_key == key {
                let Some(reply) = ticket.poll() else {
                    return Ok(());
                };
                self.investigation.running = None;
                self.investigation.updating.clear();
                self.investigation.result = Some((key.clone(), reply));
                return Ok(());
            }
            self.investigation.running = None;
        }
        if let Some(provider) = self.viewport_provider.as_ref() {
            let reader_spec = if let Some((pinned_key, spec)) = &self.investigation.pinned {
                if pinned_key.same_investigation(key) {
                    spec.clone()
                } else {
                    self.investigation.pinned = None;
                    let [a, b] = key.spec.periods;
                    let section = provider.local_section();
                    let scope = Scope {
                        local_section: section,
                        start_ns: a.0.min(b.0),
                        end_ns: a.1.max(b.1),
                        through_id: key.through_id,
                        filter: crate::local_viewport::filter(
                            &key.scope_filter.clone()?,
                            section,
                        )?,
                    };
                    let spec = provider.local_paged_reader_spec(&scope)?;
                    self.investigation.pinned = Some((key.clone(), spec.clone()));
                    spec
                }
            } else {
                let [a, b] = key.spec.periods;
                let section = provider.local_section();
                let scope = Scope {
                    local_section: section,
                    start_ns: a.0.min(b.0),
                    end_ns: a.1.max(b.1),
                    through_id: key.through_id,
                    filter: crate::local_viewport::filter(&key.scope_filter.clone()?, section)?,
                };
                let spec = provider.local_paged_reader_spec(&scope)?;
                self.investigation.pinned = Some((key.clone(), spec.clone()));
                spec
            };
            let spec_clone = key.spec.clone();
            let ticket = self.investigation.worker.submit(
                "pa-intervals",
                ctx,
                reader_spec,
                move |reader, cancel| reader.compare(&spec_clone, cancel),
            )?;
            self.investigation.updating.arm(Instant::now());
            self.investigation.running = Some((key.clone(), ticket));
        } else {
            let lang = crate::i18n::current(ctx);
            self.investigation.updating.clear();
            self.investigation.result = Some((key.clone(), Ok(self.collect_comparison(lang, key)?)));
        }
        Ok(())
    }

    pub(super) fn comparison_canvas(&mut self, ui: &mut egui::Ui) {
        if self.follow_live && self.is_actively_streaming() {
            // Comparison needs stable intervals; never spawn threads every 60Hz frame.
            self.follow_live = false;
            self.live_frame = None;
        }
        // Clamp any lingering live-tail future headroom so target.1 never chases
        // advancing live commits every 33ms and cancels/flashes comparison reads.
        self.clamp_comparison_view_to_recorded();
        let ctx = ui.ctx().clone();
        let lang = crate::i18n::current(&ctx);
        let origin = self.investigation_origin();
        let Some(available) = self.recorded_span() else {
            ui.weak(crate::i18n::t(
                lang,
                "No comparable time span in this capture",
                "这份记录没有可比较的时间",
            ));
            return;
        };
        let raw = self.workbench_time_range();
        let target = (
            ns(origin, raw.0).max(available.0),
            ns(origin, raw.1).min(available.1),
        );
        let section = self.session.active_section;
        ui.horizontal(|ui| {
            theme::control_row(ui);
            if let Some(id) = workbench_bar::segmented_tabs(
                ui,
                self.investigation.dimension,
                &[
                    (
                        Dimension::Subject,
                        crate::i18n::t(lang, "App & Host", "应用与地址"),
                    ),
                    (Dimension::Peer, crate::i18n::t(lang, "Peer", "通信对象")),
                    (
                        Dimension::Protocol,
                        crate::i18n::t(lang, "Protocol", "协议"),
                    ),
                ],
                true,
            ) {
                self.investigation.dimension = id;
                self.investigation.page = 0;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        target.0 < target.1,
                        theme::control_button(crate::i18n::t(lang, "Set Baseline", "设为对照")),
                    )
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Pin the current range as baseline, then pick another period on the timeline",
                        "固定当前范围。再用时间轴选择另一段",
                    ))
                    .clicked()
                {
                    self.investigation.reference = Some((section, target));
                    self.investigation.frozen = None;
                    self.investigation.pinned = None;
                    self.investigation.running = None;
                    self.investigation.updating.clear();
                    self.investigation.page = 0;
                }
                if self.investigation.reference.is_some()
                    && ui
                        .add(theme::control_button(crate::i18n::t(
                            lang,
                            "Auto Baseline",
                            "自动对照",
                        )))
                        .clicked()
                {
                    self.investigation.reference = None;
                    self.investigation.frozen = None;
                    self.investigation.pinned = None;
                    self.investigation.running = None;
                    self.investigation.updating.clear();
                    self.investigation.page = 0;
                }
            });
        });
        let picked = self
            .investigation
            .reference
            .filter(|v| v.0 == section)
            .map(|v| v.1);
        let spans = match periods_localized(lang, available, target, picked, self.selection.is_some())
        {
            Err(message) => {
                ui.add_space(15.);
                if let Some(range) = picked {
                    ui.label(format!(
                        "{}  {}",
                        crate::i18n::t(lang, "Baseline", "对照"),
                        self.clock_span(relative(origin, range), 3, false, " – ")
                    ));
                }
                ui.weak(message);
                return;
            }
            Ok(spans) => spans,
        };
        let mut key = self.compare_key(&ctx, spans);
        // A new group/order/page reuses the same recording snapshot. Only
        // a change to the two periods, filters, source or replay cursor
        // opens a fresh reader. This remains true while capture continues.
        if let Some(old) = self.investigation.frozen.as_ref().filter(|k| {
            k.same_investigation(&key)
                && (self.viewport_provider.is_none() || self.investigation.pinned.is_some())
        }) {
            key.through_id = old.through_id;
            if old.spec.metric != key.spec.metric || old.spec.dimension != key.spec.dimension {
                key.spec.page = 0;
            }
        } else {
            self.investigation.pinned = None;
            // Preserve prior result for the same recording/section as SWR so
            // switching ranges, dimensions, or filters never flashes blank.
            if self.investigation.result.as_ref().is_some_and(|(k, _)| {
                k.generation != key.generation || k.section != key.section
            }) {
                self.investigation.result = None;
            }
            key.spec.page = 0;
        }
        self.investigation.page = key.spec.page;
        self.investigation.frozen = Some(key.clone());
        let labels = spans.map(|range| self.clock_span(relative(origin, range), 3, false, " – "));
        let compact = ui.available_width() < 810.;
        ui.add_space(5.);
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(
                theme::ACCENT_STRONG,
                format!("{}   {}", crate::i18n::t(lang, "Current", "本段"), labels[0]),
            );
            ui.add_space(10.);
            ui.colored_label(
                theme::MUTED,
                format!("{}   {}", crate::i18n::t(lang, "Baseline", "对照"), labels[1]),
            );
            let mode = if picked.is_some() {
                crate::i18n::t(lang, "Custom Range", "自选时段")
            } else if spans[0].0 == target.0 {
                crate::i18n::t(lang, "Previous Equal Span", "上一等长段")
            } else {
                crate::i18n::t(lang, "First Half vs Second Half", "前半段与后半段")
            };
            ui.weak(mode);
        });
        let read_err = self.compare_read(&ctx, &key).err();
        let swr_compatible = self
            .investigation
            .result
            .as_ref()
            .filter(|(k, _)| k.generation == key.generation && k.section == key.section);
        let exact_match = swr_compatible.is_some_and(|(k, _)| *k == key);
        if let Some(e) = read_err {
            if e.starts_with("正在") || e.starts_with("Preparing") || e.starts_with("Updating") {
                ctx.request_repaint_after(Duration::from_millis(45));
                if swr_compatible.is_none() {
                    ui.weak(e);
                    return;
                }
            } else {
                ui.weak(e);
                return;
            }
        }
        let Some((displayed_key, report)) = swr_compatible else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.weak(crate::i18n::t(
                    lang,
                    "Comparing both periods…",
                    "正在计算两段流量",
                ));
            });
            return;
        };
        let show_recalc = !exact_match
            && self
                .investigation
                .updating
                .visible(ui.ctx(), Duration::from_millis(400));
        let displayed_key = displayed_key.clone();
        let report = match report {
            Ok(v) => v,
            Err(e) => {
                ui.weak(if lang.is_en() {
                    format!("Unable to compare these periods. {e}")
                } else {
                    format!("无法比较这两个时段。{e}")
                });
                if ui
                    .add(theme::control_button(crate::i18n::t(lang, "Retry", "重试")))
                    .clicked()
                {
                    self.investigation.result = None;
                    self.investigation.frozen = None;
                    self.investigation.pinned = None;
                    self.investigation.running = None;
                    self.investigation.updating.clear();
                }
                return;
            }
        };
        let total = displayed_key.spec.rates(report.totals);
        let pages = report.subjects.div_ceil(PAGE).max(1);
        if exact_match && key.spec.page >= pages {
            self.investigation.page = 0;
            ctx.request_repaint();
            return;
        }
        let metric = displayed_key.spec.metric;
        ui.add_space(4.);
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!(
                "{}   {}    /    {}",
                crate::i18n::t(lang, "Total", "合计"),
                unit(lang, total[0], metric),
                unit(lang, total[1], metric)
            ));
            ui.colored_label(
                ink(total[0] - total[1]),
                signed(lang, total[0] - total[1], metric),
            );
            if show_recalc {
                ui.weak(crate::i18n::t(lang, "· Recalculating…", "· 正在重新计算…"));
            }
            if report.unknown_direction && displayed_key.spec.dimension != Dimension::Protocol {
                ui.weak(crate::i18n::t(
                    lang,
                    "Undirected flows are paired by address",
                    "方向未知的流量按地址配对",
                ));
            }
            if pages > 1 || key.spec.page > 0 {
                if ui
                    .add_enabled(
                        key.spec.page > 0,
                        theme::compact_button(crate::i18n::t(lang, "Prev", "上一页")),
                    )
                    .clicked()
                {
                    self.investigation.page = self.investigation.page.saturating_sub(1);
                }
                ui.label(format!("{} / {}", key.spec.page + 1, pages));
                if ui
                    .add_enabled(
                        key.spec.page + 1 < pages,
                        theme::compact_button(crate::i18n::t(lang, "Next", "下一页")),
                    )
                    .clicked()
                {
                    self.investigation.page += 1;
                }
            }
        });
        ui.add_space(5.);
        let width = ui.available_width() - 14.;
        let x = [0.012, 0.43, 0.63, 0.87, 0.985];
        let names = if compact {
            [
                crate::i18n::t(lang, "Subject", "对象"),
                crate::i18n::t(lang, "Current", "本段"),
                crate::i18n::t(lang, "Baseline", "对照"),
                crate::i18n::t(lang, "Delta", "变化"),
                crate::i18n::t(lang, "Frame", "原帧"),
            ]
        } else {
            [
                crate::i18n::t(lang, "Subject", "通信主体"),
                crate::i18n::t(lang, "Current Avg", "本段平均"),
                crate::i18n::t(lang, "Baseline Avg", "对照平均"),
                crate::i18n::t(lang, "Delta / s", "每秒变化"),
                crate::i18n::t(lang, "Sample", "原始帧"),
            ]
        };
        let (header, _) = ui.allocate_exact_size(egui::vec2(width, 26.), egui::Sense::hover());
        ui.painter().rect_filled(header, 4., theme::PANEL);
        for (i, name) in names.iter().enumerate() {
            ui.painter().text(
                egui::pos2(header.left() + x[i] * width, header.center().y),
                if i == 0 {
                    egui::Align2::LEFT_CENTER
                } else {
                    egui::Align2::RIGHT_CENTER
                },
                name,
                egui::FontId::proportional(12.5),
                theme::MUTED,
            );
        }
        if report.entries.is_empty() {
            ui.weak(crate::i18n::t(
                lang,
                "No matching packets in these two periods",
                "这两段内没有匹配的报文",
            ));
            return;
        }
        let peak = report
            .entries
            .iter()
            .map(|e| displayed_key.spec.change(e.samples).abs())
            .fold(1., f64::max);
        let mut open = None;
        egui::ScrollArea::vertical()
            .id_salt((
                "comparison-list",
                section,
                displayed_key.spec.page,
                displayed_key.spec.dimension as u8,
            ))
            .show_rows(ui, 37., report.entries.len(), |ui, indices| {
                for idx in indices {
                    let e = &report.entries[idx];
                    let [a, b] = displayed_key.spec.rates(e.samples);
                    let delta = a - b;
                    let (rect, response) =
                        ui.allocate_exact_size(egui::vec2(width, 37.), egui::Sense::click());
                    let expected = usize::from(e.samples[0].packets == 0);
                    let sample = e.samples[expected].example;
                    let enabled = protocol_analyzer_paged_history::membership::Group::at(
                        displayed_key.spec.dimension,
                        &e.subject,
                    )
                    .is_some();
                    let pos =
                        |col: usize| egui::pos2(rect.left() + x[col] * width, rect.center().y);
                    let detail = sample.map(|_| {
                        let hit = Rect::from_min_max(
                            egui::pos2(pos(3).x + 3., rect.top()),
                            rect.right_bottom(),
                        );
                        (
                            hit,
                            ui.interact(hit, response.id.with("evidence"), egui::Sense::click())
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(crate::i18n::t(
                                    lang,
                                    "Inspect the first matching frame in this range",
                                    "查看这一段的首个匹配帧",
                                )),
                        )
                    });
                    if response.hovered()
                        || detail.as_ref().is_some_and(|(_, d)| d.hovered())
                    {
                        ui.painter()
                            .rect_filled(rect, 5., theme::ACCENT.gamma_multiply(0.075));
                    }
                    let clip = Rect::from_min_max(
                        rect.left_top(),
                        egui::pos2(rect.left() + width * 0.27, rect.bottom()),
                    );
                    ui.painter()
                        .with_clip_rect(clip.intersect(ui.clip_rect()))
                        .text(
                            pos(0),
                            egui::Align2::LEFT_CENTER,
                            e.subject.label(),
                            egui::FontId::proportional(14.),
                            theme::INK,
                        );
                    let note = if e.samples[1].packets == 0 {
                        crate::i18n::t(lang, "New", "新增")
                    } else if e.samples[0].packets == 0 {
                        crate::i18n::t(lang, "Not seen", "本段未见")
                    } else {
                        ""
                    };
                    let text = if note.is_empty() {
                        signed(lang, delta, metric)
                    } else {
                        format!("{note}  {}", signed(lang, delta, metric))
                    };
                    let font = if compact { 12. } else { 14. };
                    for (col, label, color) in [
                        (1, unit(lang, a, metric), theme::INK),
                        (2, unit(lang, b, metric), theme::MUTED),
                        (3, text, ink(delta)),
                    ] {
                        let at = pos(col);
                        let left = if col == 1 {
                            clip.right()
                        } else {
                            pos(col - 1).x + 3.
                        };
                        let zone = Rect::from_min_max(
                            egui::pos2(left, rect.top()),
                            egui::pos2(at.x + 1., rect.bottom()),
                        );
                        let mut galley =
                            ui.painter()
                                .layout_no_wrap(label.clone(), theme::numeric(font), color);
                        if galley.size().x > zone.width() {
                            galley = ui.painter().layout_no_wrap(
                                label,
                                theme::numeric((font * zone.width() / galley.size().x).max(10.5)),
                                color,
                            );
                        }
                        let size = galley.size();
                        ui.painter()
                            .with_clip_rect(zone.intersect(ui.clip_rect()))
                            .galley(at - egui::vec2(size.x, size.y / 2.), galley, color);
                    }
                    let center = rect.left() + 0.755 * width;
                    let y = rect.bottom() - 3.;
                    let extent =
                        ((delta.abs() / peak).sqrt() * delta.signum()) as f32 * width * 0.111;
                    ui.painter().line_segment(
                        [egui::pos2(center, y - 2.), egui::pos2(center, y + 2.)],
                        egui::Stroke::new(1.0_f32, theme::HAIRLINE),
                    );
                    if delta != 0. {
                        ui.painter().line_segment(
                            [egui::pos2(center, y), egui::pos2(center + extent, y)],
                            egui::Stroke::new(2.4_f32, ink(delta)),
                        );
                    }
                    let single_click = if let (Some(n), Some((hit, detail))) = (sample, detail) {
                        ui.painter()
                            .with_clip_rect(ui.clip_rect().intersect(hit))
                            .text(
                                pos(4),
                                egui::Align2::RIGHT_CENTER,
                                format!("#{n}"),
                                theme::numeric(if compact { 11.5 } else { 13. }),
                                theme::ACCENT,
                            );
                        detail.clicked()
                    } else {
                        false
                    };
                    if single_click || response.clicked() && (enabled || sample.is_some()) {
                        open = Some((
                            e.subject.clone(),
                            displayed_key.spec.periods[expected],
                            if single_click || !enabled {
                                sample
                            } else {
                                None
                            },
                        ));
                    }
                    response
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(if lang.is_en() {
                            format!(
                                "{}\nCurrent  {} frames  ·  {} bytes\nBaseline  {} frames  ·  {} bytes",
                                e.subject.label(),
                                e.samples[0].packets,
                                e.samples[0].bytes,
                                e.samples[1].packets,
                                e.samples[1].bytes
                            )
                        } else {
                            format!(
                                "{}\n本段  {} 帧  ·  {} 字节\n对照  {} 帧  ·  {} 字节",
                                e.subject.label(),
                                e.samples[0].packets,
                                e.samples[0].bytes,
                                e.samples[1].packets,
                                e.samples[1].bytes
                            )
                        });
                }
            });
        if let Some((subject, period, frame)) = open {
            let Some(group) = protocol_analyzer_paged_history::membership::Group::at(
                displayed_key.spec.dimension,
                &subject,
            ) else {
                if frame.is_some() {
                    self.drill_into(&ctx, PacketFilterSet::default(), Some(period), frame);
                } else {
                    self.status = crate::i18n::t(
                        lang,
                        "This entry does not map to a filterable condition",
                        "这项统计无法对应到有效条件",
                    )
                    .into();
                }
                return;
            };
            let Ok(condition) = PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Projected(group),
                }],
            ) else {
                return;
            };
            self.drill_into(&ctx, condition, Some(period), frame);
        }
    }
}
fn unit(lang: crate::i18n::Language, v: f64, m: Metric) -> String {
    let suffix = if m == Metric::Bytes {
        "B/s"
    } else {
        crate::i18n::t(lang, "pkt/s", "帧/s")
    };
    let (n, prefix) = if v >= 1e9 {
        (v / 1e9, "G")
    } else if v >= 1e6 {
        (v / 1e6, "M")
    } else if v >= 1e3 {
        (v / 1e3, "k")
    } else {
        (v, "")
    };
    if n == 0. {
        return format!("0 {suffix}");
    }
    if n < 0.01 {
        return format!("<0.01 {suffix}");
    }
    format!(
        "{:.*} {prefix}{suffix}",
        if n >= 100. {
            0
        } else if n >= 10. {
            1
        } else {
            2
        },
        n
    )
}
fn signed(lang: crate::i18n::Language, v: f64, m: Metric) -> String {
    format!(
        "{}{}",
        if v > 0. {
            "+"
        } else if v < 0. {
            "−"
        } else {
            ""
        },
        unit(lang, v.abs(), m)
    )
}
fn ink(v: f64) -> egui::Color32 {
    if v > 0. {
        egui::Color32::from_rgb(20, 112, 103)
    } else if v < 0. {
        egui::Color32::from_rgb(83, 81, 158)
    } else {
        theme::MUTED
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paired_periods_never_count_unrecorded_lead_in_as_zero() {
        assert_eq!(
            periods((10, 100), (60, 80), None, true),
            Ok([(60, 80), (40, 60)])
        );
        assert!(periods((10, 100), (10, 60), None, true).is_err());
        assert_eq!(
            periods((10, 100), (10, 100), None, false),
            Ok([(55, 100), (10, 55)])
        );
        assert_eq!(
            periods((10, 100), (13, 20), Some((64, 79)), true),
            Ok([(13, 20), (64, 79)])
        );
        assert!(periods((10, 100), (13, 20), Some((0, 8)), true).is_err());
    }

    #[test]
    fn build_131_comparison_canvas_uses_segmented_tabs_for_dimensions() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.load_source(
            source::sample(),
            "sample".into(),
            ViewedSource::Example("sample"),
        );
        app.investigation.comparing = true;
        app.investigation.dimension = Dimension::Subject;
        app.investigation.page = 2;

        let run = |app: &mut Analyzer, events: Vec<egui::Event>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(760.0, 420.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.comparison_canvas(ui);
                    });
                },
            )
        };

        let output = run(&mut app, vec![]);
        let find_label = |label: &str| {
            output.shapes.iter().find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == label => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
        };
        assert!(find_label("应用与地址").is_some());
        assert!(find_label("通信对象").is_some());
        let proto_pos = find_label("协议").expect("协议 segmented tab must render");

        let _ = run(
            &mut app,
            vec![
                egui::Event::PointerMoved(proto_pos),
                egui::Event::PointerButton {
                    pos: proto_pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        let _ = run(
            &mut app,
            vec![egui::Event::PointerButton {
                pos: proto_pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert_eq!(app.investigation.dimension, Dimension::Protocol);
        assert_eq!(app.investigation.page, 0);
    }

    #[test]
    fn compare_key_tracks_edited_custom_track_and_return_restores_search_and_validates_scope() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load_source(
            source::sample(),
            "sample".into(),
            ViewedSource::Example("sample"),
        );

        let tcp = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("TCP".into()),
            }],
        )
        .unwrap();
        let udp = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("UDP".into()),
            }],
        )
        .unwrap();

        let track_id = app.add_custom_track("Web".into(), tcp);
        app.track_scope = TrackScope::Custom(track_id);
        let spans = [(10, 20), (0, 10)];
        let key_before = app.compare_key(&ctx, spans);
        app.custom_tracks
            .iter_mut()
            .find(|t| t.id == track_id)
            .unwrap()
            .filter = udp;
        let key_after = app.compare_key(&ctx, spans);
        assert!(
            key_before != key_after,
            "editing an active custom track must invalidate compare key"
        );
        assert!(!key_before.same_investigation(&key_after));

        // Drill-down saves packet_quick_search and validates deleted/hidden custom tracks on return.
        app.packet_quick_search = "example.com".into();
        app.remember_route(false);
        app.packet_quick_search = "temporary-drill".into();
        app.set_custom_track_visible(track_id, false);
        app.return_to_relations(&ctx);
        assert_eq!(app.packet_quick_search, "example.com");
        assert_eq!(app.track_scope, TrackScope::Overall);
    }
}
