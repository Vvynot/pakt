//! The workbench owns one bounded relationship result and at most one reader.
//! This stream is separate from packet navigation: a wide overview lookup must
//! never delay a user's click on a frame or an exact replay step.
use super::*;
use crate::local_viewport::{ReaderTicket, ReaderWorker};
use crate::remote::{feed::SourceId, range_view::Scope};
use protocol_analyzer_paged_history::topology::{Mode, Summary, View};

const LIVE_REFRESH: Duration = Duration::from_millis(300);
const LIVE_REFRESH_MAX: Duration = Duration::from_millis(2000);
const PAN_ZOOM_DEBOUNCE: Duration = Duration::from_millis(90);
const STALE_NOTICE_DELAY: Duration = Duration::from_millis(200);
const REORDER_INTERVAL: Duration = Duration::from_secs(2);
const TRANSIENT_RETRY_DELAY: Duration = Duration::from_millis(80);
const MAX_TRANSIENT_RETRIES: u8 = 6;

fn is_transient_topology_error(error: &str) -> bool {
    error.contains("视窗查询已取消")
        || error.contains("query cancelled")
        || error.contains("query canceled")
        || error.contains("SQLite 9:")
        || error.contains("SQLite 5:")
        || error.contains("SQLite 6:")
        || error.contains("database is locked")
        || error.contains("database table is locked")
        || error.contains("database is busy")
}

fn adaptive_refresh_interval(elapsed: Duration) -> Duration {
    crate::swr::adaptive_interval(LIVE_REFRESH, elapsed, 4, LIVE_REFRESH_MAX)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Key {
    generation: u64,
    source: SourceId,
    scope: Scope,
    map: View,
    motion: Option<(bool, u64)>,
}

impl Key {
    fn same_canvas(&self, other: &Self) -> bool {
        self.generation == other.generation && self.source == other.source
    }

    fn same_query_except_cards(&self, other: &Self) -> bool {
        self.same_canvas(other)
            && self.scope.local_section == other.scope.local_section
            && self.scope.filter == other.scope.filter
            && self.map.focus == other.map.focus
            && self.map.rank == other.map.rank
            && self.map.mode == other.map.mode
            && self.map.search == other.map.search
            && self.map.page == other.map.page
    }

    fn same_cards(&self, other: &Self) -> bool {
        self.same_query_except_cards(other) && self.map.cards == other.map.cards
    }

    fn is_pan_zoom_change(&self, other: &Self) -> bool {
        self.same_query_except_cards(other)
            && self.map.through == other.map.through
            && (self.map.cards != other.map.cards
                || self.map.interval != other.map.interval
                || self.map.edges_ns != other.map.edges_ns)
    }

    fn compatible(&self, other: &Self) -> bool {
        self.same_cards(other)
            && self.scope.through_id <= other.scope.through_id
            && match (self.map.through, other.map.through) {
                (None, None) => true,
                (Some(a), Some(b)) => a <= b,
                _ => false,
            }
            && ((self.map.interval == other.map.interval
                && self.map.edges_ns == other.map.edges_ns
                && self.map.through == other.map.through)
                || matches!((self.motion,other.motion),(Some((a,x)),Some((b,y))) if a==b && x.abs_diff(y)<=1_000
                    && self.map.interval.0 <= other.map.interval.0 && self.map.interval.1 <= other.map.interval.1))
    }
}

type Reply = Result<Summary, String>;
struct Running {
    key: Key,
    grid: plot_ui::StableGrid,
    data_end_ns: i128,
    ticket: ReaderTicket<Summary>,
}

#[derive(Default)]
pub(super) struct State {
    pub(super) options: topology_ui::indexed::PageOptions,
    pub(super) mode: Mode,
    pub(super) preview: bool,
    stale: bool,
    stale_notice: crate::swr::DelayedNotice,
    debounce: Option<(Key, Instant)>,
    worker: ReaderWorker,
    running: Option<Running>,
    last_reorder_at: Option<Instant>,
    last: Option<Key>,
    last_data_end_ns: Option<i128>,
    graph: topology_ui::TopologyGraph,
    marked_selected_ports: Option<std::collections::HashSet<u16>>,
    error: Option<String>,
    next_request: Option<Instant>,
    retry_after: Option<Instant>,
    transient_retries: u8,
    transient_retry_key: Option<Key>,
    fetch_started: Option<Instant>,
    last_duration: Duration,
}

impl State {
    pub(super) fn shutdown(&mut self) {
        self.running = None;
        self.debounce = None;
        self.fetch_started = None;
        self.next_request = None;
        self.retry_after = None;
        self.transient_retries = 0;
        self.transient_retry_key = None;
        self.worker.shutdown();
    }

    pub(super) fn current(&self) -> Option<&topology_ui::TopologyGraph> {
        self.last
            .as_ref()
            .filter(|_| self.error.is_none() && !self.stale)
            .map(|_| &self.graph)
    }

    pub(crate) fn current_or_stale(&self) -> Option<&topology_ui::TopologyGraph> {
        self.last
            .as_ref()
            .filter(|_| self.error.is_none())
            .map(|_| &self.graph)
    }

    pub(super) fn ensure_selected_ports(&mut self, ports: &std::collections::HashSet<u16>) {
        if self.graph.display_mode != Mode::Port {
            self.marked_selected_ports = None;
            return;
        }
        if self.marked_selected_ports.as_ref() != Some(ports) {
            self.graph.mark_selected_ports(ports);
            self.marked_selected_ports = Some(ports.clone());
        }
    }

    fn update_stale(&mut self, key: &Key, now: Instant, ctx: &egui::Context) {
        self.stale = self.last.as_ref().is_some_and(|old| !old.compatible(key));
        if self.stale {
            self.stale_notice.arm(now);
            self.preview = self.stale_notice.visible_at(now, ctx, STALE_NOTICE_DELAY);
        } else {
            self.stale_notice.clear();
            self.preview = false;
        }
    }

    fn prepare(&mut self, ctx: &egui::Context, key: &Key, live: bool) {
        self.prepare_at(ctx, key, live, Instant::now());
    }

    fn prepare_at(&mut self, ctx: &egui::Context, key: &Key, live: bool, now: Instant) {
        if self
            .last
            .as_ref()
            .is_some_and(|last| !last.same_canvas(key))
        {
            self.last = None;
            self.last_data_end_ns = None;
            self.graph = Default::default();
            self.marked_selected_ports = None;
            self.error = None;
            self.last_reorder_at = None;
            self.next_request = None;
            self.retry_after = None;
            self.transient_retries = 0;
            self.transient_retry_key = None;
            self.fetch_started = None;
            self.last_duration = Duration::ZERO;
            self.debounce = None;
            self.stale = false;
            self.stale_notice.clear();
            self.preview = false;
        }
        if self
            .transient_retry_key
            .as_ref()
            .is_some_and(|prior| *prior != *key && !(live && prior.compatible(key)))
        {
            self.transient_retries = 0;
            self.transient_retry_key = None;
            self.retry_after = None;
        }
        if self
            .running
            .as_ref()
            .is_some_and(|job| job.key != *key && !(live && job.key.compatible(key)))
        {
            self.running = None;
            self.fetch_started = None;
            self.next_request = None;
            self.transient_retries = 0;
            self.transient_retry_key = None;
            self.retry_after = None;
        }
        // Only surface "更新中…" (and block clicks) on the same generation/source
        // after >200ms so fast pan/zoom/filter updates never flash or swallow clicks.
        self.update_stale(key, now, ctx);
        // The toolbar resets "related only" if it sees an unfiltered graph.
        // During a focus transition the controls belong to the new selection,
        // even while the nodes and edges still show the previous result.
        if self.last.is_some() {
            self.graph.has_active_filter = key.map.focus.is_some();
        }
        if self.stale {
            self.next_request = None;
            self.error = None;
        }
    }

    fn poll(&mut self, now: Instant) -> Option<(Reply, Key, plot_ui::StableGrid, i128)> {
        let reply = self.running.as_ref()?.ticket.poll()?;
        let job = self.running.take().unwrap();
        if let Some(started) = self.fetch_started.take() {
            self.last_duration = now.saturating_duration_since(started);
        }
        Some((reply, job.key, job.grid, job.data_end_ns))
    }

    fn update_pan_zoom_debounce(
        &mut self,
        key: &Key,
        live: bool,
        now: Instant,
        ctx: &egui::Context,
    ) -> bool {
        // Re-entering live-follow (`old.motion.is_none()` -> `key.motion.is_some()`)
        // should refresh immediately instead of stalling behind a drag debounce.
        let pan_zoom = self.last.as_ref().is_some_and(|old| {
            old.is_pan_zoom_change(key)
                && !old.compatible(key)
                && !(old.motion.is_none() && key.motion.is_some())
        });
        if !pan_zoom {
            self.debounce = None;
            return false;
        }
        // During live-follow, `key.map.interval` advances at 60 Hz with the same
        // viewport span. Only restart the debounce deadline when the user actually
        // changes span/filters/scroll rather than every steady live tick, otherwise
        // the 90 ms deadline resets every 16 ms and starves topology updates forever.
        let should_reset = self
            .debounce
            .as_ref()
            .is_none_or(|(k, _)| !(k == key || (live && k.compatible(key))));
        if should_reset {
            self.debounce = Some((key.clone(), now + PAN_ZOOM_DEBOUNCE));
            self.stale_notice.restart(now);
            self.preview = false;
        }
        if let Some((_, due)) = self.debounce {
            if now < due {
                ctx.request_repaint_after(due - now);
                return true;
            }
            self.debounce = None;
        }
        false
    }

    fn preserve_order(&mut self, key: &Key, now: Instant, live: bool, hovering: bool) -> bool {
        let same = self.last.as_ref().is_some_and(|old| old.same_cards(key));
        let hold = live
            && same
            && self
                .last_reorder_at
                .is_some_and(|t| now.duration_since(t) < REORDER_INTERVAL);
        if !same || !(hovering || hold) {
            self.last_reorder_at = Some(now);
        }
        hovering || hold
    }

    fn record_query_error(
        &mut self,
        ctx: &egui::Context,
        completed: Key,
        error: String,
        live: bool,
        completed_at: Instant,
    ) {
        if is_transient_topology_error(&error) {
            let same_retry_scope = self
                .transient_retry_key
                .as_ref()
                .is_some_and(|prior| *prior == completed || (live && prior.compatible(&completed)));
            if !same_retry_scope {
                self.transient_retries = 0;
            }
            if self.transient_retries < MAX_TRANSIENT_RETRIES {
                // Do not permanently cache a benign cancellation or SQLITE_BUSY error;
                // schedule a bounded retry while keeping the prior valid graph intact.
                self.transient_retries = self.transient_retries.saturating_add(1);
                self.transient_retry_key = Some(completed);
                let delay = TRANSIENT_RETRY_DELAY * u32::from(self.transient_retries);
                self.retry_after = Some(completed_at + delay);
                ctx.request_repaint_after(delay);
                return;
            }
        }
        self.error = Some(error);
        self.retry_after = None;
        self.transient_retries = 0;
        self.transient_retry_key = None;
        self.next_request =
            live.then_some(completed_at + adaptive_refresh_interval(self.last_duration));
        self.last = Some(completed);
    }
}

impl Analyzer {
    pub(super) fn topology_context(&self) -> Result<PacketFilterSet, String> {
        let mut base = self.paged_track_filter()?;
        for node in self.packet_filters.topology_exclusions() {
            let banned = PacketFilterSet::new(FilterMode::All, vec![node.condition()])
                .map_err(|e| e.to_string())?;
            base = base.intersect(&banned);
        }
        if self.paged_map.mode == Mode::Port {
            for condition in self.packet_filters.topology_port_exclusions() {
                let banned = PacketFilterSet::new(FilterMode::All, vec![condition.clone()])
                    .map_err(|e| e.to_string())?;
                base = base.intersect(&banned);
            }
        }
        Ok(base)
    }

    pub(super) fn indexed_topology(
        &mut self,
        ctx: &egui::Context,
        canvas: Rect,
    ) -> Result<Option<&topology_ui::TopologyGraph>, String> {
        let options = topology_ui::indexed::options(ctx);
        self.paged_map.mode = options.mode;
        let focus = self.effective_packet_filters();
        let base = if options.related_only && !focus.is_empty() {
            self.local_scope_filters()?
        } else {
            self.topology_context()?
        };
        let interval = self.workbench_time_range();
        let provider = self.viewport_provider.as_ref().ok_or("当前录制不可用")?;
        let section = provider.local_section();
        let origin = i128::from(provider.bounds.first_ns);
        let to_ns = |t: f64| origin.saturating_add((t * 1_000_000_000.0).round() as i128);
        let (grid, edges_ns) = if let Some(aligned) = provider.aligned_timeline_grid(self.view) {
            aligned
        } else {
            let grid = plot_ui::stable_grid(self.view, topology_ui::SPARKLINE_BINS);
            let mut edges_ns = Vec::with_capacity(grid.bins + 1);
            for i in 0..=grid.bins {
                let ns = to_ns(grid.edge(i));
                let min = edges_ns.last().map_or(ns, |v: &i128| v.saturating_add(1));
                edges_ns.push(ns.max(min));
            }
            (grid, edges_ns)
        };
        let through = self.replay_active.then(|| {
            provider
                .exact_step()
                .filter(|p| {
                    self.replay_cursor
                        .is_some_and(|(_, id)| id as u64 + 1 == p.packet_id)
                })
                .map_or((to_ns(self.playhead), provider.through_id.max(1)), |p| {
                    (p.time_ns, p.packet_id)
                })
        });
        let start = to_ns(interval.0);
        let end = to_ns(interval.1).max(start.saturating_add(1));
        let (first, last) = provider.bounds.absolute();
        let mut scope = Scope {
            local_section: section,
            through_id: provider.through_id,
            start_ns: first,
            end_ns: last,
            filter: crate::local_viewport::filter(&base, section)?,
        };
        // Query boundaries are half-open even when all frames have the same
        // timestamp. The snapshot additionally applies the exact replay cursor.
        let mut cards = topology_ui::indexed::Layout::adaptive_for(canvas, &options).cards;
        if self.timeline_tracks_memo.animating {
            let held = self
                .paged_map
                .last
                .as_ref()
                .or_else(|| self.paged_map.running.as_ref().map(|job| &job.key))
                .filter(|prior| {
                    prior.generation == self.session_generation
                        && prior.source == provider.source
                        && prior.map.mode == self.paged_map.mode
                        && prior.map.rank == options.rank
                })
                .map(|prior| prior.map.cards);
            if let Some(held_cards) = held {
                cards = held_cards;
            }
        }
        let map = View {
            interval: (start, end),
            edges_ns,
            through,
            focus: crate::local_viewport::filter(&focus, section)?
                .local_expression
                .as_deref()
                .cloned(),
            cards,
            rank: options.rank,
            mode: self.paged_map.mode,
            search: options.search,
            page: options.page,
        };
        // Selection and visible history can straddle one another.
        let lo = start.min(map.edges_ns[0]).max(first);
        let hi = end.max(*map.edges_ns.last().unwrap()).min(last);
        if lo < hi {
            scope.start_ns = lo;
            scope.end_ns = hi;
        }
        let motion = (self.selection.is_none()
            && ((provider.is_appending() && self.follow_live) || self.playing))
            .then_some((
                self.playing,
                ((self.view.1 - self.view.0) * 1e9).round() as u64,
            ));
        let key = Key {
            generation: self.session_generation,
            source: provider.source.clone(),
            scope,
            map,
            motion,
        };
        let live = provider.is_appending() || self.playing;
        let state = &mut self.paged_map;
        state.prepare(ctx, &key, live);
        if let Some((reply, completed, grid, data_end_ns)) = state.poll(Instant::now()) {
            let completed_at = Instant::now();
            match reply {
                Ok(result) => {
                    let selected = workbench_integration::active_topology_selections(
                        ctx,
                        self.session_generation,
                    );
                    let mut graph = topology_ui::TopologyGraph::from_index(
                        result,
                        grid,
                        completed.map.page,
                        selected,
                        completed.map.focus.is_some(),
                    );
                    graph.set_display_mode(completed.map.mode);
                    graph.mark_projected(&focus);
                    graph.set_search(completed.map.search.clone());
                    let hovering = ctx.input(|i| {
                        i.pointer.hover_pos().is_some_and(|p| canvas.contains(p))
                            || i.pointer.any_down()
                    });
                    if state.preserve_order(&completed, completed_at, live, hovering) {
                        topology_ui::indexed::preserve_positions(&mut graph, &state.graph);
                    }
                    state.graph = graph;
                    state.marked_selected_ports = None;
                    state.last_data_end_ns = Some(data_end_ns);
                    state.error = None;
                    state.retry_after = None;
                    state.transient_retries = 0;
                    state.transient_retry_key = None;
                    state.next_request = live
                        .then_some(completed_at + adaptive_refresh_interval(state.last_duration));
                    state.last = Some(completed);
                }
                Err(error) => {
                    state.record_query_error(ctx, completed, error, live, completed_at);
                }
            }
        }
        // Advancing the recording cannot change these exact node counts or
        // sparklines when all new timestamps are beyond BOTH queried spans.
        if let Some(old) = state.last.as_mut().filter(|_| state.error.is_none()) {
            if old.generation == key.generation
                && old.source == key.source
                && old.motion.is_none()
                && old.map == key.map
                && old.scope.start_ns == key.scope.start_ns
                && old.scope.end_ns == key.scope.end_ns
                && old.scope.filter == key.scope.filter
                && old.scope.local_section == key.scope.local_section
                && provider.unchanged_before(old.scope.through_id, key.scope.end_ns)
            {
                old.scope.through_id = key.scope.through_id;
            }
        }
        let now = Instant::now();
        state.update_stale(&key, now, ctx);
        let data_end_ns = through.map_or(last - 1, |p| p.0.min(last - 1));
        if state.last.as_ref() == Some(&key) {
            state.debounce = None;
        } else if state.running.is_none() {
            let debouncing = state.update_pan_zoom_debounce(&key, live, now, ctx);
            if !debouncing {
                let wait = state
                    .retry_after
                    .filter(|&t| t > now)
                    .or_else(|| state.next_request.filter(|&t| live && t > now));
                if let Some(due) = wait {
                    ctx.request_repaint_after(due - now);
                } else {
                    state.retry_after = None;
                    let spec = provider.local_paged_reader_spec(&key.scope)?;
                    let params = key.map.clone();
                    let ticket =
                        state
                            .worker
                            .submit("pa-relationships", ctx, spec, move |reader, stop| {
                                reader.topology(&params, stop)
                            })?;
                    state.running = Some(Running {
                        key,
                        grid,
                        data_end_ns,
                        ticket,
                    });
                    state.fetch_started = Some(now);
                    state.next_request =
                        live.then_some(now + adaptive_refresh_interval(state.last_duration));
                }
            }
        }
        if let Some(error) = &state.error {
            return Err(error.clone());
        }
        if state.last.is_none() {
            return Ok(None);
        }
        if state.graph.display_mode == Mode::Port {
            let ports = workbench_integration::selected_ports_in_filter(&focus);
            state.ensure_selected_ports(&ports);
        } else {
            state.marked_selected_ports = None;
        }
        let graph = &mut state.graph;
        graph.view_range = Some(self.view);
        graph.selection = self.selection;
        graph.spark_style = self.chart_style as u8;
        graph.live_bounds = Some((0.0, (data_end_ns - origin) as f64 / 1e9));
        graph.spark_data_end = state
            .last_data_end_ns
            .map(|ns| (ns - origin) as f64 / 1e9);
        Ok(Some(graph))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_analyzer_paged_history::workbench::QueryExpr;

    fn key() -> Key {
        Key {
            generation: 1,
            source: SourceId {
                host: String::new(),
                profile: crate::local_viewport::PROFILE,
                profile_id: String::new(),
                generation: None,
                started_ns: None,
                session: "recording".into(),
                interface: "en0".into(),
            },
            scope: Scope {
                local_section: Some(0),
                through_id: 10,
                start_ns: 0,
                end_ns: 100,
                filter: Default::default(),
            },
            map: View {
                interval: (0, 100),
                edges_ns: vec![0, 50, 100],
                through: None,
                focus: None,
                rank: Default::default(),
                mode: Default::default(),
                cards: [8, 8],
                search: String::new(),
                page: 0,
            },
            motion: None,
        }
    }

    #[test]
    fn focus_layout_and_filter_keep_preview_but_a_different_recording_clears_it() {
        let ctx = egui::Context::default();
        let original = key();
        let mut state = State {
            last: Some(original.clone()),
            ..Default::default()
        };
        state.graph.view_range = Some((1., 2.));
        let now = Instant::now();
        let mut next = original.clone();
        next.map.focus = Some(QueryExpr::Protocol("TCP".into()));
        state.prepare_at(&ctx, &next, true, now);
        assert!(state.current().is_none() && !state.preview);
        assert!(state.graph.has_active_filter);
        assert_eq!(state.graph.view_range, Some((1., 2.)));
        state.prepare_at(&ctx, &next, true, now + Duration::from_millis(205));
        assert!(state.preview && state.current().is_none());
        next = original.clone();
        next.map.cards = [7, 7];
        state.prepare_at(&ctx, &next, false, now + Duration::from_millis(210));
        assert!(state.preview && state.graph.view_range.is_some());
        next = original.clone();
        next.scope.filter.protocol = Some("UDP".into());
        state.prepare_at(&ctx, &next, true, now + Duration::from_millis(220));
        assert!(state.preview && state.graph.view_range.is_some());
        state.prepare_at(&ctx, &original, true, now + Duration::from_millis(230));
        assert!(state.current().is_some() && !state.preview);
        assert!(!state.graph.has_active_filter);
        for change_source in [false, true] {
            state.last = Some(original.clone());
            state.graph.view_range = Some((1., 2.));
            next = original.clone();
            if change_source {
                next.source.session.push('2');
            } else {
                next.generation += 1;
            }
            state.prepare(&ctx, &next, true);
            assert!(state.graph.view_range.is_none() && state.last.is_none());
        }
    }

    #[test]
    fn live_rank_has_a_two_second_deadline_and_hover_does_not_extend_it() {
        let mut state = State::default();
        let mut next = key();
        let now = Instant::now();
        assert!(!state.preserve_order(&next, now, true, false));
        state.last = Some(next.clone());
        next.scope.through_id += 1;
        assert!(state.preserve_order(&next, now + Duration::from_millis(1999), true, false));
        let deadline = now + Duration::from_secs(2);
        assert!(state.preserve_order(&next, deadline, true, true));
        assert!(!state.preserve_order(&next, deadline, true, false));
        assert!(state.preserve_order(&next, deadline + LIVE_REFRESH, true, false));
        next.map.focus = Some(QueryExpr::Protocol("UDP".into()));
        assert!(!state.preserve_order(&next, deadline + LIVE_REFRESH, true, false));
        assert!(!state.preserve_order(&next, deadline + LIVE_REFRESH, false, false));
    }

    #[test]
    fn adaptive_refresh_and_mode_change_invalidation_respect_bounds() {
        assert_eq!(
            adaptive_refresh_interval(Duration::from_millis(10)),
            LIVE_REFRESH
        );
        assert_eq!(
            adaptive_refresh_interval(Duration::from_millis(200)),
            Duration::from_millis(800)
        );
        assert_eq!(
            adaptive_refresh_interval(Duration::from_millis(900)),
            LIVE_REFRESH_MAX
        );

        let app = key();
        let mut ip = app.clone();
        ip.map.mode = Mode::Ip;
        let mut port = app.clone();
        port.map.mode = Mode::Port;
        assert!(!app.same_cards(&ip));
        assert!(!app.compatible(&ip));
        assert!(!app.is_pan_zoom_change(&ip));
        assert!(!ip.same_cards(&port));
        assert!(!ip.compatible(&port));
    }

    #[test]
    fn build_131_stale_paged_topology_keeps_swr_graph_available() {
        let ctx = egui::Context::default();
        let original = key();
        let mut state = State {
            last: Some(original.clone()),
            ..Default::default()
        };
        state.graph.omitted_right = 5;
        state.graph.available_protocols = vec!["TCP".into(), "UDP".into()];
        state.graph.view_range = Some((0.0, 10.0));

        // Searching in 视图 ▾ marks paged_map stale while the async query runs.
        let now = Instant::now();
        let mut searching = original.clone();
        searching.map.search = "192.0.2.13".into();
        state.prepare_at(&ctx, &searching, false, now);
        assert!(state.stale);
        assert!(state.current().is_none());
        let swr = state
            .current_or_stale()
            .expect("SWR graph must stay available while stale");
        assert_eq!(swr.omitted_right, 5);
        assert_eq!(swr.available_protocols, vec!["TCP", "UDP"]);

        // Error or missing prior graph still yields None.
        state.error = Some("reader error".into());
        assert!(state.current_or_stale().is_none());
        state.error = None;
        state.last = None;
        assert!(state.current_or_stale().is_none());
    }

    #[test]
    fn build_132_live_follow_zoom_and_refollow_do_not_starve_debounce() {
        let ctx = egui::Context::default();
        let make_live_key = |start_s: i128, span_s: i128, through: u64| {
            let mut k = key();
            let start_ns = start_s * 1_000_000_000;
            let span_ns = span_s * 1_000_000_000;
            k.scope.through_id = through;
            k.scope.start_ns = start_ns;
            k.scope.end_ns = start_ns + span_ns;
            k.map.interval = (start_ns, start_ns + span_ns);
            k.map.edges_ns = vec![start_ns, start_ns + span_ns / 2, start_ns + span_ns];
            k.motion = Some((false, span_ns as u64));
            k
        };

        // 1. Live-follow zoomed from 30s -> 40s, followed by steady 60Hz (16ms) live ticks.
        let t0 = Instant::now();
        let mut state = State {
            last: Some(make_live_key(100, 30, 500)),
            ..Default::default()
        };
        let zoomed_0 = make_live_key(90, 40, 505);
        assert!(
            state.update_pan_zoom_debounce(&zoomed_0, true, t0, &ctx),
            "initial zoom change should arm the 90ms debounce"
        );
        // Simulate 60Hz ticks advancing the 40s window every 16ms: must NOT reset deadline!
        for frame in 1..=5 {
            let mut tick = make_live_key(90, 40, 505 + frame);
            let advance_ns = i128::from(frame) * 16_000_000;
            tick.map.interval.0 += advance_ns;
            tick.map.interval.1 += advance_ns;
            let now = t0 + Duration::from_millis(frame * 16);
            assert!(
                state.update_pan_zoom_debounce(&tick, true, now, &ctx),
                "frame {frame} (<90ms) should still be within the original 90ms debounce"
            );
        }
        // At 96ms (>90ms), debounce MUST expire even though the live window kept advancing.
        let mut tick6 = make_live_key(90, 40, 511);
        tick6.map.interval.0 += 96_000_000;
        tick6.map.interval.1 += 96_000_000;
        assert!(
            !state.update_pan_zoom_debounce(&tick6, true, t0 + Duration::from_millis(96), &ctx),
            "steady 60Hz live-follow must never starve the zoom debounce"
        );

        // 2. Actively dragging zoom span (40s -> 45s -> 50s) MUST keep debouncing until user stops.
        let drag_a = make_live_key(85, 45, 512);
        assert!(state.update_pan_zoom_debounce(&drag_a, true, t0, &ctx));
        let drag_b = make_live_key(80, 50, 513);
        assert!(state.update_pan_zoom_debounce(
            &drag_b,
            true,
            t0 + Duration::from_millis(50),
            &ctx
        ));
        assert!(
            state.update_pan_zoom_debounce(&drag_b, true, t0 + Duration::from_millis(100), &ctx),
            "changing span at +50ms must reset the 90ms deadline to +140ms"
        );
        assert!(
            !state.update_pan_zoom_debounce(&drag_b, true, t0 + Duration::from_millis(145), &ctx),
            "debounce must expire once span stops changing"
        );

        // 3. Re-entering live-follow from detached/paused history (`motion: None -> Some`) fires immediately.
        let mut paused = make_live_key(50, 30, 500);
        paused.motion = None;
        state.last = Some(paused);
        let resumed = make_live_key(100, 30, 520);
        assert!(
            !state.update_pan_zoom_debounce(&resumed, true, t0, &ctx),
            "resuming live-follow should refresh immediately without drag debounce"
        );
    }

    #[test]
    fn ensure_selected_ports_updates_in_place_and_caches_unchanged_set() {
        use std::collections::HashSet;
        let mut state = State::default();
        state.graph.set_display_mode(Mode::Port);
        let ports_443 = HashSet::from([443u16]);
        state.ensure_selected_ports(&ports_443);
        assert_eq!(state.marked_selected_ports.as_ref(), Some(&ports_443));
        // Repeated call with identical set keeps cached selection without changing state.
        state.ensure_selected_ports(&ports_443);
        assert_eq!(state.marked_selected_ports.as_ref(), Some(&ports_443));
        // Clearing selection updates the cached set in place.
        let empty = HashSet::new();
        state.ensure_selected_ports(&empty);
        assert_eq!(state.marked_selected_ports.as_ref(), Some(&empty));
        // Switching away from Port mode clears cached selected ports.
        state.graph.set_display_mode(Mode::Application);
        state.ensure_selected_ports(&ports_443);
        assert!(state.marked_selected_ports.is_none());
    }

    #[test]
    fn cards_only_change_debounces_and_transient_errors_are_recognized() {
        let ctx = egui::Context::default();
        let original = key();
        let mut state = State {
            last: Some(original.clone()),
            ..Default::default()
        };
        let mut resized = original.clone();
        resized.map.cards = [5, 5];
        assert!(original.is_pan_zoom_change(&resized));
        let t0 = Instant::now();
        assert!(state.update_pan_zoom_debounce(&resized, false, t0, &ctx));
        assert!(state.update_pan_zoom_debounce(
            &resized,
            false,
            t0 + Duration::from_millis(50),
            &ctx
        ));
        assert!(!state.update_pan_zoom_debounce(
            &resized,
            false,
            t0 + PAN_ZOOM_DEBOUNCE + Duration::from_millis(5),
            &ctx
        ));

        for transient in [
            "视窗查询已取消",
            "query cancelled",
            "SQLite 9: interrupted",
            "SQLite 5: database is locked",
            "SQLite 6: database table is locked",
        ] {
            assert!(
                is_transient_topology_error(transient),
                "expected transient: {transient}"
            );
        }
        assert!(!is_transient_topology_error("SQLite 1: no such table"));
    }

    #[test]
    fn transient_topology_retries_are_capped_and_reset_on_scope_change() {
        let ctx = egui::Context::default();
        let original = key();
        let now = Instant::now();
        let mut state = State::default();

        // Transient errors retry up to MAX_TRANSIENT_RETRIES without latching an error.
        for attempt in 1..=MAX_TRANSIENT_RETRIES {
            state.record_query_error(
                &ctx,
                original.clone(),
                "SQLite 5: database is locked".into(),
                false,
                now,
            );
            assert!(state.error.is_none());
            assert_eq!(state.transient_retries, attempt);
            assert_eq!(
                state.retry_after,
                Some(now + TRANSIENT_RETRY_DELAY * u32::from(attempt))
            );
            assert!(state.last.is_none());
        }

        // Next transient error on the same scope exhausts the cap and latches the error.
        state.record_query_error(
            &ctx,
            original.clone(),
            "SQLite 5: database is locked".into(),
            false,
            now,
        );
        assert_eq!(state.error.as_deref(), Some("SQLite 5: database is locked"));
        assert!(state.retry_after.is_none());
        assert_eq!(state.transient_retries, 0);
        assert!(state.transient_retry_key.is_none());
        assert_eq!(state.last.as_ref(), Some(&original));

        // Scope change resets in-flight transient retry budget for the new query.
        let mut other = original.clone();
        other.map.mode = Mode::Ip;
        state.error = None;
        state.record_query_error(
            &ctx,
            original.clone(),
            "视窗查询已取消".into(),
            false,
            now,
        );
        assert_eq!(state.transient_retries, 1);
        assert!(state.retry_after.is_some());
        state.prepare_at(&ctx, &other, false, now);
        assert_eq!(state.transient_retries, 0);
        assert!(state.transient_retry_key.is_none());
        assert!(state.retry_after.is_none());
    }
}
