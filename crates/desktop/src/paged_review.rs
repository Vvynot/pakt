//! A review is a pinned read of one committed prefix. The worker is driven
//! by the consumer: at most one page may be outstanding, irrespective of the
//! number of repaints. It never owns the recorder or the foreground query slot.
use super::*;
use crate::{
    local_viewport::{LocalPagedReaderSpec, ReaderTicket, ReaderWorker},
    remote::{feed::SourceId, range_view::Scope},
};
use protocol_analyzer_paged_history::review::{Page, Tab, View, PAGE};

const LOCAL_LIVE_REFRESH: Duration = Duration::from_millis(500);
const LOCAL_LIVE_REFRESH_MAX: Duration = Duration::from_millis(2000);
const REMOTE_LIVE_REFRESH: Duration = Duration::from_millis(700);
const REMOTE_LIVE_REFRESH_MAX: Duration = Duration::from_millis(4000);
const NOTICE_DELAY: Duration = Duration::from_millis(450);
const MAX_TRANSIENT_RETRIES: u8 = 6;
const TRANSIENT_RETRY_BASE_MS: u64 = 80;

fn is_benign_review_cancel(error: &str) -> bool {
    error.contains("视窗查询已取消")
        || error.contains("query cancelled")
        || error.contains("query canceled")
        || error.contains("SQLite 9")
        || error.contains("interrupted")
}

fn is_transient_review_busy(error: &str) -> bool {
    error.contains("SQLite 5")
        || error.contains("SQLite 6")
        || error.contains("database is locked")
        || error.contains("database table is locked")
        || error.contains("database is busy")
}

fn live_left_step_ns(span_ns: u64, remote: bool) -> i128 {
    const SEC: u64 = 1_000_000_000;
    let secs: i128 = if remote {
        if span_ns <= 15 * SEC {
            5
        } else if span_ns <= 60 * SEC {
            10
        } else if span_ns <= 180 * SEC {
            30
        } else {
            60
        }
    } else if span_ns <= 8 * SEC {
        2
    } else if span_ns <= 35 * SEC {
        5
    } else if span_ns <= 90 * SEC {
        10
    } else if span_ns <= 240 * SEC {
        30
    } else {
        60
    };
    secs * 1_000_000_000
}

fn adaptive_refresh_interval(elapsed: Duration, remote: bool) -> Duration {
    let (base, cap) = if remote {
        (REMOTE_LIVE_REFRESH, REMOTE_LIVE_REFRESH_MAX)
    } else {
        (LOCAL_LIVE_REFRESH, LOCAL_LIVE_REFRESH_MAX)
    };
    crate::swr::adaptive_interval(base, elapsed, 4, cap)
}

#[path = "ui/review_export.rs"]
mod export;
#[path = "ui/review_panel.rs"]
mod panel;

#[derive(Clone, PartialEq, Eq)]
struct Key {
    source: SourceId,
    generation: u64,
    scope: Scope,
    live: bool,
    replay: bool,
    selection: bool,
    window_ns: u64,
}
impl Key {
    // A change of absolute time when the live edge moves must not keep
    // canceling long analyses. An explicit user choice always supersedes it.
    fn same_subject(&self, next: &Self) -> bool {
        let (a, b) = (&self.scope, &next.scope);
        self.source == next.source
            && self.generation == next.generation
            && a.local_section == b.local_section
            && self.selection == next.selection
            && self.replay == next.replay
            && a.filter == b.filter
            && a.through_id <= b.through_id
            && (a.start_ns == b.start_ns && a.end_ns == b.end_ns
                || self.live
                    && next.live
                    && self.window_ns.abs_diff(next.window_ns) <= 1_000_000
                    && !self.selection
                    && !self.replay)
    }
    fn same_origin(&self, next: &Self) -> bool {
        self.source == next.source
            && self.generation == next.generation
            && self.scope.local_section == next.scope.local_section
    }
}
#[derive(Default)]
pub(super) struct State {
    key: Option<Key>,
    worker: ReaderWorker,
    pinned: Option<LocalPagedReaderSpec>,
    running: Option<(View, ReaderTicket<Page>)>,
    page: Option<Page>,
    error: Option<String>,
    error_key: Option<Key>,
    positions: [u32; 3],
    next_refresh: Option<Instant>,
    retry_after: Option<Instant>,
    transient_retries: u8,
    whole: bool,
    frozen: bool,
    hover_frozen: bool,
    list_rect: Option<Rect>,
    scan_started: Option<Instant>,
    last_scan_duration: Duration,
    // Keep the last verified table on screen while renewing a snapshot.
    previous: Option<(Key, Page)>,
    updating: crate::swr::DelayedNotice,
}
impl State {
    pub(super) fn shutdown(&mut self) {
        self.running = None;
        self.scan_started = None;
        self.next_refresh = None;
        self.retry_after = None;
        self.transient_retries = 0;
        self.updating.clear();
        self.worker.shutdown();
        self.pinned = None;
    }

    pub(super) fn ready(&self) -> bool {
        self.page
            .as_ref()
            .zip(self.key.as_ref())
            .is_some_and(|(page, key)| page.coverage.checked == key.scope.through_id)
    }
    pub(super) fn show_updating(&self, ctx: &egui::Context) -> bool {
        if self.previous.is_none() || self.hover_frozen {
            return false;
        }
        self.updating.visible(ctx, NOTICE_DELAY)
    }
    fn reset(&mut self) {
        *self = Self {
            whole: self.whole,
            worker: std::mem::take(&mut self.worker),
            ..Self::default()
        };
    }
    fn retain_previous_and_restart(&mut self, now: Instant) {
        if let Some((k, p)) = self.key.take().zip(self.page.take()) {
            self.previous = Some((k, p));
        }
        self.key = None;
        self.pinned = None;
        self.running = None;
        self.error = None;
        self.error_key = None;
        self.positions = [0; 3];
        self.next_refresh = None;
        self.retry_after = None;
        self.transient_retries = 0;
        self.frozen = false;
        self.hover_frozen = false;
        self.list_rect = None;
        self.scan_started = None;
        self.updating.arm(now);
    }
    fn clear_stale_error(&mut self, key: &Key) {
        if self.error.is_some() && self.error_key.as_ref() != Some(key) {
            self.error = None;
            self.error_key = None;
            self.retry_after = None;
            self.transient_retries = 0;
        }
    }
    fn record_error(&mut self, key: Option<Key>, error: String) {
        self.running = None;
        self.scan_started = None;
        self.retry_after = None;
        self.transient_retries = 0;
        self.updating.clear();
        self.hover_frozen = false;
        self.list_rect = None;
        if key.is_some() {
            self.pinned = None;
            if !self.ready() {
                self.key = None;
                self.page = None;
            }
        }
        self.error = Some(error);
        self.error_key = key;
    }
    fn update_hover_freeze(
        &mut self,
        key: &Key,
        view: View,
        same_origin: bool,
        changing: bool,
        pointer_in_table: bool,
        menu_open: bool,
    ) {
        let was_hover_frozen = self.hover_frozen;
        let can_hover_freeze = key.live
            && !self.frozen
            && view.page == 0
            && same_origin
            && !changing
            && self.displayed(view).is_some();
        self.hover_frozen =
            can_hover_freeze && (pointer_in_table || (was_hover_frozen && menu_open));
        if !self.hover_frozen {
            if self.previous.is_some() && self.ready() {
                self.previous = None;
                self.updating.clear();
            }
            if was_hover_frozen {
                self.next_refresh = None;
            }
        }
    }
    fn handle_worker_error(
        &mut self,
        ctx: &egui::Context,
        now: Instant,
        error: String,
    ) -> Result<(), String> {
        if is_benign_review_cancel(&error) {
            let delay = Duration::from_millis(TRANSIENT_RETRY_BASE_MS);
            self.retry_after = Some(now + delay);
            ctx.request_repaint_after(delay);
            return Ok(());
        }
        if is_transient_review_busy(&error) && self.transient_retries < MAX_TRANSIENT_RETRIES {
            self.transient_retries = self.transient_retries.saturating_add(1);
            let delay =
                Duration::from_millis(TRANSIENT_RETRY_BASE_MS * u64::from(self.transient_retries));
            self.retry_after = Some(now + delay);
            ctx.request_repaint_after(delay);
            return Ok(());
        }
        Err(error)
    }
    fn advance(
        &mut self,
        ctx: &egui::Context,
        provider: &viewport_provider::ViewportProvider,
        key: Key,
        view: View,
    ) -> Result<(), String> {
        let now = Instant::now();
        let origin_ref = self.key.as_ref().or_else(|| self.previous.as_ref().map(|(k, _)| k));
        let same_origin = origin_ref.is_none_or(|prior| prior.same_origin(&key));
        let changing = self
            .key
            .as_ref()
            .is_some_and(|prior| !prior.same_subject(&key));
        if !same_origin {
            self.reset();
        } else if changing {
            self.retain_previous_and_restart(now);
        }
        self.clear_stale_error(&key);
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        let pointer_in_table = self.list_rect.is_some_and(|r| {
            ctx.input(|i| i.pointer.hover_pos().is_some_and(|p| r.contains(p)))
        });
        let menu_open = ctx.is_context_menu_open() || ctx.memory(|m| m.any_popup_open());
        self.update_hover_freeze(&key, view, same_origin, changing, pointer_in_table, menu_open);
        if let Some((requested, ticket)) = &self.running {
            if *requested == view {
                let Some(reply) = ticket.poll() else {
                    return Ok(());
                };
                match reply {
                    Ok(result) => {
                        if result.view != view {
                            self.running = None;
                            return Err("分析页与请求不符".into());
                        }
                        self.transient_retries = 0;
                        self.retry_after = None;
                        if self
                            .key
                            .as_ref()
                            .is_some_and(|k| result.coverage.checked == k.scope.through_id)
                        {
                            if let Some(started) = self.scan_started.take() {
                                self.last_scan_duration = now.saturating_duration_since(started);
                            }
                            self.next_refresh = Some(
                                now + adaptive_refresh_interval(
                                    self.last_scan_duration,
                                    provider.is_remote_indexed(),
                                ),
                            );
                            if !self.hover_frozen {
                                self.previous = None;
                            }
                            self.updating.clear();
                        }
                        self.page = Some(result);
                    }
                    Err(error) => {
                        self.running = None;
                        return self.handle_worker_error(ctx, now, error);
                    }
                }
            } else {
                self.transient_retries = 0;
                self.retry_after = None;
            }
            self.running = None;
        }
        let done = self.ready() && self.page.as_ref().is_some_and(|result| result.view == view);
        if done {
            if self.frozen
                || self.hover_frozen
                || self.key.as_ref() == Some(&key)
                || view.page > 0
            {
                return Ok(());
            }
            if !key.live
                && self.key.as_ref().is_some_and(|old| {
                    old.same_origin(&key)
                        && old.scope.filter == key.scope.filter
                        && old.scope.start_ns == key.scope.start_ns
                        && old.scope.end_ns == key.scope.end_ns
                        && old.selection == key.selection
                        && old.replay == key.replay
                        && provider.unchanged_before(old.scope.through_id, key.scope.end_ns)
                })
            {
                return Ok(());
            }
            if let Some(t) = self.next_refresh.filter(|&due| due > now) {
                ctx.request_repaint_after(t - now);
                return Ok(());
            }
            self.previous = self.key.take().zip(self.page.take());
            self.pinned = None;
            self.updating.restart(now);
        }
        if let Some(due) = self.retry_after {
            if due > now {
                ctx.request_repaint_after(due - now);
                return Ok(());
            }
            self.retry_after = None;
        }
        // Partial scans, tab switches and frozen pages all read the same
        // prefix. Only an explicit reset or a completed live refresh repins it.
        if self.pinned.is_none() {
            self.pinned = Some(provider.local_paged_reader_spec(&key.scope)?);
            self.key = Some(key);
            self.scan_started = Some(now);
        }
        let spec = self.pinned.as_ref().unwrap().clone();
        let ticket = self
            .worker
            .submit("pa-evidence", ctx, spec, move |reader, stop| {
                reader.review(view, stop)
            })?;
        self.running = Some((view, ticket));
        Ok(())
    }
    fn displayed(&self, view: View) -> Option<(&Key, &Page)> {
        self.previous
            .as_ref()
            .filter(|(_, p)| p.view == view)
            .map(|(k, p)| (k, p))
            .or_else(|| {
                self.key
                    .as_ref()
                    .zip(self.page.as_ref())
                    .filter(|(_, p)| p.view == view)
            })
    }
}
impl Analyzer {
    fn review_key(&self) -> Result<Key, String> {
        let provider = self.viewport_provider.as_ref().ok_or("当前录制不可用")?;
        let filter =
            crate::local_viewport::filter(&self.local_scope_filters()?, provider.local_section())?;
        let range = self.workbench_time_range();
        let duration = provider.bounds.duration_seconds();
        let (start, end) = if self.review.whole {
            (0., duration + 1e-9)
        } else {
            range
        };
        let window_ns = if self.review.whole {
            0
        } else {
            ((end - start).max(0.0) * 1e9).round() as u64
        };
        let chasing_live_tail = (provider.is_appending() || self.playing)
            && !self.review.whole
            && self.selection.is_none()
            && end >= duration;
        let mut scope = provider.selection_scope((start, end), filter, None)?;
        if provider.is_appending()
            && !self.replay_active
            && !self.review.whole
            && self.selection.is_none()
            && (self.follow_live || chasing_live_tail)
        {
            let (bounds_start, bounds_end) = provider.bounds.absolute();
            if end >= duration {
                scope.end_ns = scope.end_ns.max(bounds_end);
            }
            let step = live_left_step_ns(window_ns, provider.is_remote_indexed());
            let quantized_start =
                (scope.start_ns - scope.start_ns.rem_euclid(step)).max(bounds_start);
            if quantized_start < scope.end_ns {
                scope.start_ns = quantized_start;
            }
        }
        Ok(Key {
            generation: self.session_generation,
            source: provider.source.clone(),
            scope,
            live: (provider.is_appending() || self.playing)
                && (self.follow_live || self.review.whole || chasing_live_tail),
            selection: self.selection.is_some() && !self.review.whole,
            replay: self.replay_active,
            window_ns,
        })
    }
    pub(super) fn review_view(&mut self, ui: &mut egui::Ui) {
        use inspector_ui::AnalysisMode;
        let tab = match self.diagnostics_mode {
            AnalysisMode::Connections => Tab::Flows,
            AnalysisMode::Transactions => Tab::Exchanges,
            _ => Tab::Notices,
        };
        let ctx = ui.ctx().clone();
        let view = View {
            tab,
            page: self.review.positions[tab as usize],
        };
        let result = match self.review_key() {
            Ok(key) => {
                let provider = self.viewport_provider.as_ref().unwrap();
                let res = self.review.advance(&ctx, provider, key.clone(), view);
                if let Err(ref e) = res {
                    self.review.record_error(Some(key), e.clone());
                }
                res
            }
            Err(e) => {
                self.review.record_error(None, e.clone());
                Err(e)
            }
        };
        if let Err(e) = result {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(theme::MUTED, e);
                if ui
                    .add(theme::compact_button(crate::i18n::tr(
                        ui.ctx(),
                        "Retry",
                        "重新读取",
                    )))
                    .clicked()
                {
                    self.review.reset();
                    ctx.request_repaint()
                }
            });
            return;
        }
        let latest_through = self
            .viewport_provider
            .as_ref()
            .map_or(0, |provider| provider.through_id);
        let (action, list_rect) = panel::draw(
            ui,
            &self.review,
            view,
            self.session_generation,
            self.selection.is_some(),
            self.selected.map(|id| id as u64 + 1),
            latest_through,
        );
        self.review.list_rect = list_rect;
        if let Some(action) = action {
            match action {
                panel::Action::All => {
                    self.review.whole = !self.review.whole;
                    self.review.retain_previous_and_restart(Instant::now());
                }
                panel::Action::Freeze => {
                    self.review.frozen = !self.review.frozen;
                    if self.review.frozen {
                        self.review.hover_frozen = false;
                    } else {
                        self.review.next_refresh = None;
                    }
                }
                panel::Action::Refresh => self.review.retain_previous_and_restart(Instant::now()),
                panel::Action::Page(page) => {
                    self.review.positions[tab as usize] = page;
                    self.review.frozen = true;
                    self.review.hover_frozen = false;
                }
                panel::Action::Find(frame) => {
                    if let Some((k, _)) = self.review.displayed(view) {
                        let window = (k.scope.start_ns, k.scope.end_ns);
                        self.review.frozen = true;
                        self.review.hover_frozen = false;
                        self.drill_into(
                            &ctx,
                            PacketFilterSet::default(),
                            Some(window),
                            Some(frame),
                        );
                    }
                }
                panel::Action::Filter(flow) => {
                    if let Some((k, _)) = self.review.displayed(view) {
                        let window = (k.scope.start_ns, k.scope.end_ns);
                        self.review.frozen = true;
                        self.review.hover_frozen = false;
                        self.drill_into(
                            &ctx,
                            PacketFilterSet::for_transport_flow(flow),
                            Some(window),
                            None,
                        );
                    }
                }
                panel::Action::Pin(flow) => {
                    self.pin_connection_track(flow);
                }
            }
            ctx.request_repaint();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key(start_ns: i128, end_ns: i128, through_id: u64, window_ns: u64, live: bool) -> Key {
        Key {
            source: SourceId {
                host: String::new(),
                profile: crate::local_viewport::PROFILE,
                profile_id: String::new(),
                generation: None,
                started_ns: None,
                session: "recording".into(),
                interface: "en0".into(),
            },
            generation: 1,
            scope: Scope {
                local_section: Some(0),
                through_id,
                start_ns,
                end_ns,
                filter: Default::default(),
            },
            live,
            replay: false,
            selection: false,
            window_ns,
        }
    }

    fn complete_page(view: View, through_id: u64) -> Page {
        let mut page = Page {
            view,
            ..Page::default()
        };
        page.coverage.checked = through_id;
        page
    }

    #[test]
    fn live_left_step_ns_tiers_for_local_and_remote() {
        const SEC: u64 = 1_000_000_000;
        const NS: i128 = 1_000_000_000;
        assert_eq!(live_left_step_ns(8 * SEC, false), 2 * NS);
        assert_eq!(live_left_step_ns(9 * SEC, false), 5 * NS);
        assert_eq!(live_left_step_ns(35 * SEC, false), 5 * NS);
        assert_eq!(live_left_step_ns(36 * SEC, false), 10 * NS);
        assert_eq!(live_left_step_ns(90 * SEC, false), 10 * NS);
        assert_eq!(live_left_step_ns(91 * SEC, false), 30 * NS);
        assert_eq!(live_left_step_ns(240 * SEC, false), 30 * NS);
        assert_eq!(live_left_step_ns(241 * SEC, false), 60 * NS);

        assert_eq!(live_left_step_ns(15 * SEC, true), 5 * NS);
        assert_eq!(live_left_step_ns(16 * SEC, true), 10 * NS);
        assert_eq!(live_left_step_ns(60 * SEC, true), 10 * NS);
        assert_eq!(live_left_step_ns(61 * SEC, true), 30 * NS);
        assert_eq!(live_left_step_ns(180 * SEC, true), 30 * NS);
        assert_eq!(live_left_step_ns(181 * SEC, true), 60 * NS);
    }

    #[test]
    fn adaptive_refresh_interval_respects_local_and_remote_bounds() {
        assert_eq!(
            adaptive_refresh_interval(Duration::from_millis(10), false),
            LOCAL_LIVE_REFRESH
        );
        assert_eq!(
            adaptive_refresh_interval(Duration::from_millis(100), false),
            LOCAL_LIVE_REFRESH
        );
        assert_eq!(
            adaptive_refresh_interval(Duration::from_millis(200), false),
            Duration::from_millis(800)
        );
        assert_eq!(
            adaptive_refresh_interval(Duration::from_millis(900), false),
            LOCAL_LIVE_REFRESH_MAX
        );
        assert_eq!(
            adaptive_refresh_interval(Duration::from_millis(50), true),
            REMOTE_LIVE_REFRESH
        );
        assert_eq!(
            adaptive_refresh_interval(Duration::from_millis(400), true),
            Duration::from_millis(1600)
        );
        assert_eq!(
            adaptive_refresh_interval(Duration::from_millis(2000), true),
            REMOTE_LIVE_REFRESH_MAX
        );
    }

    #[test]
    fn same_subject_persists_across_live_append_and_step_roll() {
        const S: i128 = 1_000_000_000;
        let window_ns = 10_000_000_000;
        let initial = sample_key(10 * S, 20 * S + 1, 100, window_ns, true);
        let appended = sample_key(10 * S, 21 * S + 1, 120, window_ns, true);
        let stepped = sample_key(15 * S, 25 * S + 1, 180, window_ns + 500_000, true);
        let zoomed = sample_key(15 * S, 35 * S + 1, 180, 20_000_000_000, true);
        assert!(initial.same_subject(&appended));
        assert!(appended.same_subject(&stepped));
        assert!(!stepped.same_subject(&zoomed));
    }

    #[test]
    fn hover_freeze_holds_previous_and_swaps_immediately_on_leave() {
        const S: i128 = 1_000_000_000;
        let view = View::default();
        let k1 = sample_key(0, 10 * S + 1, 100, 10_000_000_000, true);
        let k2 = sample_key(0, 11 * S + 1, 150, 10_000_000_000, true);
        let mut state = State {
            previous: Some((k1.clone(), complete_page(view, 100))),
            key: Some(k2.clone()),
            page: Some(complete_page(view, 150)),
            next_refresh: Some(Instant::now() + Duration::from_secs(5)),
            ..State::default()
        };
        state.updating.arm(Instant::now());

        // Opening an unrelated menu when not already hover-frozen does not freeze.
        state.update_hover_freeze(&k2, view, true, false, false, true);
        assert!(!state.hover_frozen);
        // Re-seed previous to test genuine hover-freeze holding a completed refresh.
        state.previous = Some((k1.clone(), complete_page(view, 100)));
        state.next_refresh = Some(Instant::now() + Duration::from_secs(5));
        state.update_hover_freeze(&k2, view, true, false, true, false);
        assert!(state.hover_frozen);
        assert_eq!(state.displayed(view).unwrap().0.scope.through_id, 100);

        // Moving into a context menu keeps the active hover freeze alive.
        state.update_hover_freeze(&k2, view, true, false, false, true);
        assert!(state.hover_frozen);
        assert_eq!(state.displayed(view).unwrap().0.scope.through_id, 100);

        // Leaving both table and menu swaps to the ready page and clears next_refresh.
        state.update_hover_freeze(&k2, view, true, false, false, false);
        assert!(!state.hover_frozen);
        assert!(state.previous.is_none());
        assert!(state.next_refresh.is_none());
        assert_eq!(state.displayed(view).unwrap().0.scope.through_id, 150);
    }

    #[test]
    fn error_key_latches_identical_key_and_clears_on_change_or_key_recovery() {
        const S: i128 = 1_000_000_000;
        let k1 = sample_key(0, 10 * S + 1, 100, 10_000_000_000, true);
        let k2 = sample_key(0, 11 * S + 1, 120, 10_000_000_000, true);
        let mut state = State::default();

        state.record_error(Some(k1.clone()), "boom".into());
        state.clear_stale_error(&k1);
        assert_eq!(state.error.as_deref(), Some("boom"));

        state.clear_stale_error(&k2);
        assert!(state.error.is_none());
        assert!(state.error_key.is_none());

        // A review_key() failure records error_key = None and clears once key succeeds.
        state.record_error(None, "transient key err".into());
        assert_eq!(state.error.as_deref(), Some("transient key err"));
        assert!(state.error_key.is_none());
        state.clear_stale_error(&k1);
        assert!(state.error.is_none());
    }

    #[test]
    fn displayed_never_shows_previous_page_under_different_page_number() {
        const S: i128 = 1_000_000_000;
        let page0 = View {
            tab: Tab::Flows,
            page: 0,
        };
        let page1 = View {
            tab: Tab::Flows,
            page: 1,
        };
        let key = sample_key(0, 10 * S + 1, 100, 10_000_000_000, false);
        let state = State {
            previous: Some((key.clone(), complete_page(page0, 100))),
            key: Some(key),
            page: None,
            ..State::default()
        };
        assert!(state.displayed(page0).is_some());
        assert!(
            state.displayed(page1).is_none(),
            "stale page 0 rows must not display under page 1 while page 1 loads"
        );
    }

    #[test]
    fn benign_cancel_is_ignored_and_transient_busy_respects_retry_cap() {
        let ctx = egui::Context::default();
        let now = Instant::now();
        let mut state = State::default();

        // 1. Benign cancel never latches an error or consumes the busy retry budget.
        for cancel in [
            "视窗查询已取消",
            "SQLite 9: interrupted",
            "query interrupted",
            "query cancelled",
        ] {
            assert!(is_benign_review_cancel(cancel));
            assert!(state.handle_worker_error(&ctx, now, cancel.into()).is_ok());
            assert!(state.error.is_none());
            assert_eq!(state.transient_retries, 0);
            assert!(state.retry_after.is_some());
        }

        // 2. Transient SQLITE_BUSY / SQLITE_LOCKED retries up to MAX_TRANSIENT_RETRIES
        //    with increasing backoff before surfacing the error.
        for busy in [
            "SQLite 5: database is locked",
            "SQLite 6: database table is locked",
            "database is locked",
            "database is busy",
        ] {
            assert!(is_transient_review_busy(busy));
        }
        assert!(!is_transient_review_busy("SQLite 1: no such table"));

        for attempt in 1..=MAX_TRANSIENT_RETRIES {
            assert!(state
                .handle_worker_error(&ctx, now, "SQLite 5: database is locked".into())
                .is_ok());
            assert_eq!(state.transient_retries, attempt);
            let expected_delay =
                Duration::from_millis(TRANSIENT_RETRY_BASE_MS * u64::from(attempt));
            assert_eq!(state.retry_after, Some(now + expected_delay));
        }
        // Exhausting the cap surfaces the error so review_view can latch record_error.
        let exhausted =
            state.handle_worker_error(&ctx, now, "SQLite 5: database is locked".into());
        assert_eq!(
            exhausted.as_ref().map_err(String::as_str),
            Err("SQLite 5: database is locked")
        );

        // Non-transient error surfaces immediately even with a fresh retry budget.
        state.retain_previous_and_restart(now);
        assert_eq!(state.transient_retries, 0);
        assert!(state.retry_after.is_none());
        assert_eq!(
            state
                .handle_worker_error(&ctx, now, "SQLite 1: no such table".into())
                .as_ref()
                .map_err(String::as_str),
            Err("SQLite 1: no such table")
        );
    }
}
