//! Shared live packet-list motion, hover-freeze, detached browsing, future-row
//! reveal, and floating-pill state machine used by both resident and paged lists.
use std::time::Instant;

use eframe::egui::{self, Pos2, Rect};

use crate::remote::range_view::{Filter as PagedFilter, Row as PagedRow};
use crate::{packet_list, theme};
use theme::request_paced_repaint;

use super::{reduce_workbench_motion, viewport_provider};

pub(super) const FUTURE_BUFFER_LIMIT: usize = 128;
/// Top strip inside the packet viewport (above and across the "回到最新" pill
/// bottom + 8pt margin) where hovering never newly triggers hover-freeze.
pub(super) const TOP_HOVER_DEADZONE_PX: f32 =
    theme::surfaces::FLOATING_PILL_TOP_INSET + theme::surfaces::FLOATING_PILL_HEIGHT + 8.0;

/// Lower portion of `pane_rect` eligible to newly trigger hover-freeze.
pub(super) fn hover_freeze_rect(pane_rect: Rect) -> Rect {
    let deadzone = TOP_HOVER_DEADZONE_PX.min((pane_rect.height() * 0.35).max(0.0));
    Rect::from_min_max(
        Pos2::new(
            pane_rect.left(),
            (pane_rect.top() + deadzone).min(pane_rect.bottom()),
        ),
        pane_rect.max,
    )
}

// A page is immutable for a given set of packet IDs within a recording section.
// Keep the merged page across repaints so animation never re-clones 128 summaries.
pub(super) struct PagedListPreview {
    pub(super) section: Option<u32>,
    pub(super) filter: Option<PagedFilter>,
    pub(super) tail: (u64, Option<u64>, Option<u64>, usize),
    pub(super) page_ids: Vec<u64>,
    pub(super) rows: Vec<PagedRow>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) enum LiveListMode {
    #[default]
    LiveFollowing,
    Detached {
        anchor_packet_id: u64,
        anchor_sub_row_px: f32,
        manual_pause: bool,
        detached_top_id: u64,
    },
}

/// High-level state transition produced by `LiveListMotionState::plan_pre_render`
/// so resident and paged packet lists share one state machine while supplying
/// their own anchor/page lookup.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum LiveListScrollAction {
    None,
    ResumeLive,
    EnterDetached {
        top_ord: usize,
        top_sub: f32,
        manual_pause: bool,
        hover_frozen: bool,
        restore_scroll: bool,
    },
}

pub(super) fn pointer_in_rect(ui: &egui::Ui, rect: Rect) -> Option<Pos2> {
    ui.input(|i| i.pointer.hover_pos())
        .filter(|pos| rect.contains(*pos))
}

pub(super) fn scroll_anchor_from_offset(offset: f32, pitch: f32) -> (usize, f32) {
    let top_ord = (offset / pitch).floor().max(0.0) as usize;
    let top_sub = (offset - top_ord as f32 * pitch).max(0.0);
    (top_ord, top_sub)
}

#[derive(Default)]
pub(super) struct LiveListMotionState {
    pub(super) mode: LiveListMode,
    pub(super) manual_pause: bool,
    /// True when frozen purely because pointer hovered inside `list_rect` while at top.
    pub(super) hover_frozen: bool,
    /// Suppresses immediate re-freeze after clicking "回到最新" / "继续实时" inside `pane_rect`
    /// until the pointer leaves `list_rect` completely (or explicit scroll detaches).
    pub(super) hover_resume_guard_pos: Option<Pos2>,
    /// Resident mode freeze ceiling: caps displayed packet count while frozen so newly arriving
    /// packets do not push past rows downward or shrink the scrollbar.
    pub(super) resident_ceiling_len: Option<usize>,
    /// Number of future rows revealed above the initial freeze point via upward wheel/scroll.
    pub(super) future_revealed: usize,
    /// Temporary stability hold only during pointer press-to-release or open popup/context menu.
    pub(super) transient_hold: Option<u64>,
    pub(super) paged_preview: Option<PagedListPreview>,
    pub(super) paged_scope: Option<(Option<u32>, Option<PagedFilter>)>,
    pub(super) last_top_id: Option<usize>,
    pub(super) prev_top_id: Option<usize>,
    pub(super) batch_count: usize,
    pub(super) batch_time: Option<Instant>,
    pub(super) last_scroll_offset: f32,
    pub(super) list_rect: Option<Rect>,
    pub(super) reset_scroll_to_top: bool,
}

impl LiveListMotionState {
    pub(super) fn is_detached(&self) -> bool {
        matches!(self.mode, LiveListMode::Detached { .. })
    }

    pub(super) fn update_hover_guard(&mut self, pointer_in_list: Option<Pos2>) -> bool {
        if pointer_in_list.is_none() {
            self.hover_resume_guard_pos = None;
            return false;
        }
        self.hover_resume_guard_pos.is_some()
    }

    pub(super) fn stability_hold(&self, ui: &egui::Ui) -> bool {
        let pointer_pressing_in_list = self
            .list_rect
            .is_some_and(|r| pointer_in_rect(ui, r).is_some())
            && ui.input(|i| i.pointer.any_down());
        pointer_pressing_in_list
            || ui.ctx().is_context_menu_open()
            || ui.ctx().memory(|m| m.any_popup_open())
    }

    pub(super) fn enter_detached(
        &mut self,
        anchor_packet_id: u64,
        anchor_sub_row_px: f32,
        manual_pause: bool,
        top_id: u64,
    ) {
        self.transient_hold = None;
        self.batch_time = None;
        self.hover_resume_guard_pos = None;
        self.mode = match self.mode {
            LiveListMode::Detached {
                detached_top_id, ..
            } => LiveListMode::Detached {
                anchor_packet_id,
                anchor_sub_row_px,
                manual_pause,
                detached_top_id,
            },
            LiveListMode::LiveFollowing => {
                self.future_revealed = 0;
                LiveListMode::Detached {
                    anchor_packet_id,
                    anchor_sub_row_px,
                    manual_pause,
                    detached_top_id: top_id,
                }
            }
        };
    }

    pub(super) fn resume_live_following(&mut self) {
        self.mode = LiveListMode::LiveFollowing;
        self.manual_pause = false;
        self.hover_frozen = false;
        self.resident_ceiling_len = None;
        self.future_revealed = 0;
        self.transient_hold = None;
        self.last_scroll_offset = 0.0;
        self.reset_scroll_to_top = true;
        self.batch_time = None;
    }

    pub(super) fn reset_for_inactive_live(&mut self) {
        self.mode = LiveListMode::LiveFollowing;
        self.hover_frozen = false;
        self.resident_ceiling_len = None;
        self.future_revealed = 0;
        self.transient_hold = None;
        self.manual_pause = false;
        self.batch_time = None;
        self.hover_resume_guard_pos = None;
    }

    /// Evaluate pre-render live-list transitions (reset, manual pause toggle,
    /// hover-leave resume, scrolled-down detach, or hover-freeze entry).
    pub(super) fn plan_pre_render(&mut self, ui: &egui::Ui, pitch: f32) -> LiveListScrollAction {
        let pre_pointer_in_list = self.list_rect.and_then(|r| pointer_in_rect(ui, r));
        let pre_pointer_in_trigger = self
            .list_rect
            .and_then(|r| pointer_in_rect(ui, hover_freeze_rect(r)));
        let pre_hover_suppressed = self.update_hover_guard(pre_pointer_in_list);
        if self.manual_pause {
            self.reset_scroll_to_top = false;
            self.hover_frozen = false;
            if let LiveListMode::Detached { manual_pause, .. } = &mut self.mode {
                *manual_pause = true;
                return LiveListScrollAction::None;
            }
            let (top_ord, top_sub) = scroll_anchor_from_offset(self.last_scroll_offset, pitch);
            return LiveListScrollAction::EnterDetached {
                top_ord,
                top_sub,
                manual_pause: true,
                hover_frozen: false,
                restore_scroll: false,
            };
        }
        if std::mem::take(&mut self.reset_scroll_to_top) {
            self.resume_live_following();
            self.reset_scroll_to_top = false;
            return LiveListScrollAction::ResumeLive;
        }
        if matches!(
            self.mode,
            LiveListMode::Detached {
                manual_pause: true,
                ..
            }
        ) {
            self.resume_live_following();
            self.reset_scroll_to_top = false;
            return LiveListScrollAction::ResumeLive;
        }
        if self.hover_frozen
            && pre_pointer_in_list.is_none()
            && !self.stability_hold(ui)
            && self.last_scroll_offset
                <= self.future_revealed as f32 * pitch + packet_list::ROW_HEIGHT * 0.5
        {
            self.resume_live_following();
            self.reset_scroll_to_top = false;
            return LiveListScrollAction::ResumeLive;
        }
        if !self.is_detached() && self.last_scroll_offset > packet_list::ROW_HEIGHT * 0.5 {
            let (top_ord, top_sub) = scroll_anchor_from_offset(self.last_scroll_offset, pitch);
            return LiveListScrollAction::EnterDetached {
                top_ord,
                top_sub,
                manual_pause: false,
                hover_frozen: false,
                restore_scroll: true,
            };
        }
        if !self.is_detached() && pre_pointer_in_trigger.is_some() && !pre_hover_suppressed {
            let (top_ord, top_sub) = scroll_anchor_from_offset(self.last_scroll_offset, pitch);
            return LiveListScrollAction::EnterDetached {
                top_ord,
                top_sub,
                manual_pause: false,
                hover_frozen: true,
                restore_scroll: false,
            };
        }
        LiveListScrollAction::None
    }

    /// Update detached anchor position and promote hover-freeze to scrolled-history
    /// detached browsing when the user scrolls below the revealed future buffer.
    pub(super) fn update_detached_anchor_and_hover(
        &mut self,
        pitch: f32,
        offset: f32,
        top_id: Option<u64>,
        top_sub: f32,
        update_anchor: bool,
    ) {
        if let LiveListMode::Detached {
            anchor_packet_id,
            anchor_sub_row_px,
            ..
        } = &mut self.mode
        {
            if update_anchor {
                if let Some(id) = top_id {
                    *anchor_packet_id = id;
                    *anchor_sub_row_px = top_sub;
                }
            }
            let freeze_y = self.future_revealed as f32 * pitch;
            if self.hover_frozen && offset > freeze_y + packet_list::ROW_HEIGHT * 0.5 {
                self.hover_frozen = false;
            }
        }
    }

    /// Compute `(rows_to_reveal, freeze_bounded)` for detached future-row catch-up.
    ///
    /// - When `hover_frozen` or `manual_pause` (`freeze_bounded == true`): future reveal
    ///   is strictly capped by `FUTURE_BUFFER_LIMIT` (128) and only responds to upward
    ///   wheel during hover-freeze.
    /// - When browsing history (`freeze_bounded == false`): allows unbounded catch-up in
    ///   chunks of 64 whenever near the top via upward wheel, upward scroll, or dragging
    ///   the scrollbar thumb to `offset <= 2.0`.
    pub(super) fn plan_future_reveal(
        &self,
        visible_start: usize,
        wheel: f32,
        offset: f32,
        baseline: Option<f32>,
        available_newer: usize,
        bounded_chunk: usize,
    ) -> (usize, bool) {
        let manual_pause = match self.mode {
            LiveListMode::Detached { manual_pause, .. } => manual_pause,
            LiveListMode::LiveFollowing => return (0, false),
        };
        let freeze_bounded = self.hover_frozen || manual_pause;
        if available_newer == 0 {
            return (0, freeze_bounded);
        }
        if freeze_bounded {
            let remaining = FUTURE_BUFFER_LIMIT.saturating_sub(self.future_revealed);
            if self.hover_frozen
                && !manual_pause
                && visible_start <= 4
                && wheel > 0.5
                && remaining > 0
            {
                (available_newer.min(remaining).min(bounded_chunk), true)
            } else {
                (0, true)
            }
        } else {
            let scrolled_up = baseline.is_some_and(|b| offset < b - 0.5);
            let wants_newer = visible_start <= 4 && (wheel > 0.5 || scrolled_up || offset <= 2.0);
            if wants_newer {
                (available_newer.min(64), false)
            } else {
                (0, false)
            }
        }
    }

    /// After reaching the top of a detached list with no more newer rows pending,
    /// either re-enter hover-freeze (if pointer stays in list) or resume `LiveFollowing`.
    /// Returns `true` when `LiveFollowing` was resumed.
    pub(super) fn settle_detached_top(
        &mut self,
        offset: f32,
        revealed_now: usize,
        has_more_newer: bool,
        pointer_in_list: Option<Pos2>,
        hover_suppressed: bool,
        live_head: Option<u64>,
        resident_total: Option<usize>,
    ) -> bool {
        let LiveListMode::Detached {
            manual_pause: false,
            detached_top_id,
            ..
        } = &mut self.mode
        else {
            return false;
        };
        if self.hover_frozen || offset > 2.0 || revealed_now > 0 || has_more_newer {
            return false;
        }
        if pointer_in_list.is_some() && !hover_suppressed {
            self.hover_frozen = true;
            self.future_revealed = 0;
            if let Some(total) = resident_total {
                self.resident_ceiling_len = Some(total);
            }
            if let Some(head) = live_head {
                *detached_top_id = head;
            }
            false
        } else {
            self.resume_live_following();
            self.reset_scroll_to_top = false;
            true
        }
    }

    /// Render the floating status/resume pill for manual pause, hover-freeze, or
    /// detached history browsing. Returns `true` when the user clicked the action button.
    pub(super) fn show_floating_pill(
        &mut self,
        ui: &mut egui::Ui,
        id_salt: impl std::hash::Hash,
        pane_rect: Rect,
        pending_from_detached_top: u64,
        dist_from_anchor: u64,
    ) -> bool {
        let LiveListMode::Detached { manual_pause, .. } = self.mode else {
            return false;
        };
        let lang = crate::i18n::current(ui.ctx());
        let pill_info: Option<(String, &str)> = if manual_pause {
            Some((
                if lang.is_en() {
                    format!(
                        "Paused · +{} new",
                        theme::grouped_u64(pending_from_detached_top)
                    )
                } else {
                    format!(
                        "已暂停刷新 · 新增 +{} 条",
                        theme::grouped_u64(pending_from_detached_top)
                    )
                },
                crate::i18n::t(lang, "Resume", "继续实时"),
            ))
        } else if self.hover_frozen {
            (pending_from_detached_top > 0).then(|| {
                (
                    if lang.is_en() {
                        format!(
                            "Hover paused · +{} new",
                            theme::grouped_u64(pending_from_detached_top)
                        )
                    } else {
                        format!(
                            "悬停已定格 · 新到 +{} 条",
                            theme::grouped_u64(pending_from_detached_top)
                        )
                    },
                    crate::i18n::t(lang, "Jump to Latest", "回到最新"),
                )
            })
        } else {
            Some((
                if lang.is_en() {
                    format!(
                        "Detached · +{} behind live",
                        theme::grouped_u64(dist_from_anchor.max(1))
                    )
                } else {
                    format!(
                        "已脱离最新 · 距最新 +{} 条",
                        theme::grouped_u64(dist_from_anchor.max(1))
                    )
                },
                crate::i18n::t(lang, "Jump to Latest", "回到最新"),
            ))
        };
        let Some((message, action_label)) = pill_info else {
            return false;
        };
        if theme::surfaces::floating_pill(ui, id_salt, pane_rect, &message, action_label) {
            self.resume_live_following();
            self.hover_resume_guard_pos = ui
                .input(|i| i.pointer.hover_pos().or_else(|| i.pointer.interact_pos()))
                .or(Some(pane_rect.center_top()));
            ui.ctx().request_repaint();
            true
        } else {
            false
        }
    }

    pub(super) fn arrival_motion(
        &mut self,
        ctx: &egui::Context,
        now: Instant,
        top: Option<usize>,
        new_count: usize,
    ) -> (f32, f32) {
        if let (Some(prev), Some(curr)) = (self.last_top_id, top) {
            if curr > prev {
                self.prev_top_id = Some(prev);
                self.batch_count = new_count.max(1);
                self.batch_time = Some(now);
            }
        }
        self.last_top_id = top;
        let Some(start) = self.batch_time else {
            return (0.0, 0.0);
        };
        let elapsed = now.saturating_duration_since(start).as_secs_f32();
        if elapsed >= theme::MOTION_HIGHLIGHT_SECS || reduce_workbench_motion(ctx) {
            self.batch_time = None;
            return (0.0, 0.0);
        }
        let slide = if elapsed < theme::MOTION_FAST_SECS {
            let shift = self.batch_count.min(2) as f32 * packet_list::ROW_HEIGHT;
            ((1.0 - theme::ease_out_cubic(elapsed / theme::MOTION_FAST_SECS)) * shift).round()
        } else {
            0.0
        };
        request_paced_repaint(ctx, 16);
        (
            slide,
            1.0 - theme::ease_out_cubic(elapsed / theme::MOTION_HIGHLIGHT_SECS),
        )
    }

    pub(super) fn paged_rows<'a>(
        &'a self,
        provider: &'a viewport_provider::ViewportProvider,
    ) -> &'a [PagedRow] {
        if !self.is_detached() {
            if let Some(preview) = &self.paged_preview {
                if preview.filter.as_ref() == provider.rows_filter() {
                    return &preview.rows;
                }
            }
        }
        &provider.rows
    }

    pub(super) fn prepare_paged_rows(
        &mut self,
        provider: &viewport_provider::ViewportProvider,
        preview_section: Option<u32>,
        replay: bool,
    ) {
        let filter = provider.rows_filter();
        let tail = (
            provider.through_id,
            provider.live_tail.latest_packet_id(),
            provider.live_tail.oldest_packet_id(),
            provider.live_tail.len(),
        );
        let page_ids = || provider.rows.iter().map(|row| row.packet_id);
        if replay || (preview_section.is_none() && page_ids().is_sorted_by(|a, b| a > b)) {
            self.paged_preview = None;
            return;
        }
        if self.paged_preview.as_ref().is_some_and(|page| {
            page.section == preview_section
                && page.filter.as_ref() == filter
                && page.tail == tail
                && page.page_ids.iter().copied().eq(page_ids())
        }) {
            return;
        }
        // Prefer the canonical row on overlap, including its detail lookup identity.
        let mut rows = provider.rows.clone();
        if let Some(section) = preview_section {
            rows.extend(
                provider.live_tail_newest_rows(section, crate::live_tail::IPC_TAIL_BATCH_LIMIT),
            );
        }
        rows.sort_by_key(|r| std::cmp::Reverse(r.packet_id));
        rows.dedup_by_key(|r| r.packet_id);
        self.paged_preview = Some(PagedListPreview {
            section: preview_section,
            filter: filter.cloned(),
            tail,
            page_ids: page_ids().collect(),
            rows,
        });
    }

    pub(super) fn select_paged_row(
        &self,
        provider: &mut viewport_provider::ViewportProvider,
        row: &PagedRow,
    ) -> Result<(), String> {
        // A long pause can outlive both the SQLite page and the IPC ring.
        // Resolve that recording-wide ID against the current committed prefix.
        if (self.is_detached() || self.transient_hold.is_some())
            && provider.is_local()
            && row.local_section == provider.local_section()
        {
            provider.select_local_packet_id(row.packet_id)
        } else {
            provider.select(row)
        }
    }

    pub(super) fn request_latest_page(&self, provider: &mut viewport_provider::ViewportProvider) {
        let Some((local_section, Some(filter))) = &self.paged_scope else {
            return;
        };
        if provider
            .rows
            .first()
            .is_none_or(|r| r.packet_id == provider.through_id)
        {
            return;
        }
        // Returning from a deep page also has to restore SQLite's page cursor.
        // The preview remains visible while this request is in flight.
        let (start_ns, end_ns) = provider.bounds.absolute();
        let scope = crate::remote::range_view::Scope {
            local_section: *local_section,
            through_id: provider.through_id,
            start_ns,
            end_ns,
            filter: filter.clone(),
        };
        if let Err(error) = provider.page(scope, None) {
            provider.error = Some(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hover_freeze_rect_excludes_top_deadzone_above_pill_bottom() {
        let pane = Rect::from_min_size(Pos2::new(0.0, 100.0), egui::vec2(800.0, 400.0));
        let trigger = hover_freeze_rect(pane);
        assert!((trigger.top() - (pane.top() + TOP_HOVER_DEADZONE_PX)).abs() < 0.01);
        assert!(!trigger.contains(Pos2::new(400.0, pane.top() + 4.0)));
        assert!(!trigger.contains(Pos2::new(400.0, pane.top() + 26.0)));
        assert!(!trigger.contains(Pos2::new(400.0, pane.top() + 48.0)));
        assert!(trigger.contains(pane.center()));
    }

    #[test]
    fn post_click_hover_guard_holds_until_pointer_leaves_list() {
        let mut motion = LiveListMotionState::default();
        motion.hover_resume_guard_pos = Some(Pos2::new(400.0, 126.0));
        // Sweeping far away inside pane_rect (upward/sideways/downward) stays suppressed.
        assert!(motion.update_hover_guard(Some(Pos2::new(400.0, 102.0))));
        assert!(motion.update_hover_guard(Some(Pos2::new(200.0, 320.0))));
        assert!(motion.hover_resume_guard_pos.is_some());
        // Leaving pane_rect completely clears the guard and re-arms normal hover-freeze.
        assert!(!motion.update_hover_guard(None));
        assert!(motion.hover_resume_guard_pos.is_none());
        assert!(!motion.update_hover_guard(Some(Pos2::new(400.0, 300.0))));
    }

    #[test]
    fn paged_preview_invalidates_when_provider_filter_changes() {
        use crate::remote::{
            feed::SourceId,
            range_view::RangeView,
            shared_view::TimeBounds,
        };
        use std::sync::Arc;

        let source = SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "preview-filter-key".into(),
            interface: "en0".into(),
        };
        let worker = RangeView::mock(source, Arc::new(|_| panic!("unexpected query"))).unwrap();
        let bounds = TimeBounds::new(1_000, 5_000).unwrap();
        let mut provider = viewport_provider::ViewportProvider::new(worker, bounds, 2);
        let mk_row = |id: u64, proto: &str| PagedRow {
            local_section: Some(0),
            packet_id: id,
            time_ns: 1_000 + id * 10,
            linktype: 1,
            captured_len: 60,
            original_len: 60,
            protocol: proto.into(),
            summary: format!("{proto} #{id}"),
            source_mac: None,
            destination_mac: None,
            source_ip: None,
            destination_ip: None,
            source_port: None,
            destination_port: None,
        };

        provider
            .sync_scopes((0.0, 5.0), None, PagedFilter::default())
            .unwrap();
        // Ascending rows cause prepare_paged_rows to populate paged_preview.
        provider.rows = vec![mk_row(1, "TCP"), mk_row(2, "UDP")];
        let mut motion = LiveListMotionState::default();
        motion.prepare_paged_rows(&provider, None, false);
        assert_eq!(
            motion.paged_preview.as_ref().and_then(|p| p.filter.as_ref()),
            Some(&PagedFilter::default())
        );
        assert_eq!(motion.paged_rows(&provider)[0].packet_id, 2);
        assert_eq!(motion.paged_rows(&provider)[0].protocol, "UDP");

        // Changing the active filter invalidates the cached preview even if page_ids match.
        let tcp = PagedFilter {
            protocol: Some("TCP".into()),
            ..PagedFilter::default()
        };
        provider.sync_scopes((0.0, 5.0), None, tcp.clone()).unwrap();
        assert!(motion.paged_rows(&provider).is_empty());

        provider.rows = vec![mk_row(1, "TCP"), mk_row(2, "TCP")];
        motion.prepare_paged_rows(&provider, None, false);
        assert_eq!(
            motion.paged_preview.as_ref().and_then(|p| p.filter.as_ref()),
            Some(&tcp)
        );
        assert_eq!(motion.paged_rows(&provider)[0].packet_id, 2);
        assert_eq!(motion.paged_rows(&provider)[0].protocol, "TCP");
    }
}
