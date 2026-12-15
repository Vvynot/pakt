//! Keep the original remote recording on its owner. The same workbench
//! consumes an immutable prefix between status updates, even during replay.
use super::*;
use crate::remote::{feed::SourceId, shared_view::TimeBounds};

impl SharedAnalyzer {
    pub(super) fn attach_indexed_remote(
        &mut self,
        identity: SourceId,
        count: u64,
        retry: bool,
        ctx: &egui::Context,
    ) {
        self.feed = None;
        self.initial_stopped_fit = None;
        let Some(remote) = self.remote_pane.as_mut() else {
            return;
        };
        let api = &self.local.remote;
        let fresh = self.identity.as_ref() != Some(&identity);
        let label = || ViewedSource::Remote(format!("{} · {}", identity.host, identity.interface));
        let stopped = api.selected_source_finished() == Some(true);
        if fresh {
            let mut session = match Session::new_live(identity.metadata()) {
                Ok(s) => s,
                Err(e) => {
                    self.feed_error = Some(RemoteFeedError::RequiresReload(e));
                    return;
                }
            };
            session.sections = vec![0];
            session.select_section(0);
            remote.load_source(
                session,
                crate::i18n::tr(ctx, "Waiting for first packet batch", "等待第一批报文").to_owned(),
                label(),
            );
            remote.time_reset_for_remote();
            self.identity = Some(identity);
            self.finished = None;
            self.finished_status = None;
            self.feed_error = None;
            self.source_ready = true;
            self.finalized_conflict = false;
            self.last_status_count = 0;
        }
        remote.remote_complete = false;
        remote.remote_catching_up = false;
        if count < self.last_status_count || self.finished.is_some_and(|(old, _)| count != old) {
            self.finalized_conflict = true;
            self.feed_error = Some(RemoteFeedError::RequiresReload(
                crate::i18n::tr(
                    ctx,
                    "Confirmed recording range changed; please reload",
                    "录制的已确认范围发生变化，请重新加载",
                )
                .into(),
            ));
            return;
        }
        if self.finalized_conflict {
            return;
        }
        self.last_status_count = count;
        remote.remote_appending = !stopped;
        if count == 0 {
            remote.status = if stopped {
                crate::i18n::tr(
                    ctx,
                    "Recording finished with no packets",
                    "录制已结束，没有报文",
                )
            } else {
                crate::i18n::tr(ctx, "Waiting for first packet batch", "等待第一批报文")
            }
            .into();
            return;
        }
        let first_page = remote.viewport_provider.is_none();
        let result = (|| -> Result<(), String> {
            let (first, last) = api.selected_time_bounds().ok_or_else(|| {
                crate::i18n::tr(
                    ctx,
                    "Waiting for remote recording timestamps",
                    "等待远端确认录制时间",
                )
                .to_owned()
            })?;
            let bounds = TimeBounds::new(first, last)?;
            if let Some(p) = remote.viewport_provider.as_mut() {
                if retry || self.status_needs_reconnect_restore {
                    p.retry_remote();
                    remote.paged_map = Default::default();
                    remote.review = Default::default();
                }
                let shift = (i128::from(p.bounds.first_ns) - i128::from(first)) as f64 / 1e9;
                let changed = p.advance_remote(bounds, count, stopped, api.selected_ordered_after())?;
                if changed {
                    if !remote.follow_live {
                        remote.view = (remote.view.0 + shift, remote.view.1 + shift);
                    }
                    remote.selection = remote.selection.map(|(a, b)| (a + shift, b + shift));
                    remote.playhead += shift;
                }
                if p.error.is_none() && p.through_id != count {
                    remote.remote_catching_up = true;
                    ctx.request_repaint_after(std::time::Duration::from_millis(80));
                }
            } else {
                let section = crate::local_viewport::Section::remote(bounds, count);
                let mut provider = viewport_provider::ViewportProvider::new_local(
                    api.start_range_view()?,
                    vec![section].into(),
                    count,
                )?;
                provider.advance_remote(bounds, count, stopped, api.selected_ordered_after())?;
                remote.viewport_provider = Some(provider);
                let duration = bounds.duration_seconds().max(0.001);
                remote.playhead = duration;
                if stopped {
                    // Keep the entire recording available to the overview and
                    // packet list. The map and main plot only need the last
                    // visible interval, even after a multi-hour recording.
                    remote.view = stopped_view(duration, remote.live_window_seconds);
                    remote.follow_live = false;
                } else {
                    remote.follow_latest()
                }
            }
            let provider_has_error = remote
                .viewport_provider
                .as_ref()
                .is_some_and(|p| p.error.is_some());
            if should_latch_finished(stopped, remote.remote_catching_up, provider_has_error) {
                self.finished = Some((count, true));
                // Keep a user inspection in place when recording stops.
                if remote.follow_live {
                    remote.follow_live = false;
                    remote.live_wall_anchor = None;
                    remote.live_frame = None;
                }
            }
            if first_page
                || fresh
                || self.status_needs_reconnect_restore
                || retry
                || self.feed_error.is_some()
                || stopped
            {
                remote.status = match api.selected_source_state() {
                    Some("interrupted") => crate::i18n::tr(
                        ctx,
                        "Remote recording was interrupted; saved packets remain viewable",
                        "远端录制曾中断，可查看已保存的报文",
                    ),
                    Some("failed") => crate::i18n::tr(
                        ctx,
                        "Remote recording failed; saved packets remain viewable",
                        "远端录制异常，可查看已保存的报文",
                    ),
                    Some("stopped") => crate::i18n::tr(
                        ctx,
                        "Recording finished; original file stays on remote host",
                        "录制已结束，原文件保存在远端",
                    ),
                    _ => crate::i18n::tr(ctx, "Recording on remote host", "正在远端录制"),
                }
                .into();
            }
            self.status_needs_reconnect_restore = false;
            Ok(())
        })();
        self.feed_error = result.err().map(RemoteFeedError::Retryable);
    }
}
fn should_latch_finished(stopped: bool, catching_up: bool, provider_has_error: bool) -> bool {
    stopped && !catching_up && !provider_has_error
}

fn stopped_view(duration: f64, span: f64) -> (f64, f64) {
    let span = if span.is_finite() && span > 0. { span } else { 30. };
    ((duration - span).max(0.), duration)
}

#[test]
fn finished_remote_opens_at_the_latest_window_but_keeps_short_recordings_whole() {
    assert_eq!(stopped_view(7260., 30.), (7230., 7260.));
    assert_eq!(stopped_view(7260., 90.), (7170., 7260.));
    assert_eq!(stopped_view(4.5, 30.), (0., 4.5));
    assert_eq!(stopped_view(45., f64::NAN), (15., 45.));
}

#[test]
fn remote_finished_latch_is_blocked_while_provider_has_error() {
    assert!(should_latch_finished(true, false, false));
    assert!(!should_latch_finished(true, false, true));
    assert!(!should_latch_finished(true, true, false));
    assert!(!should_latch_finished(false, false, false));
}

impl Analyzer {
    fn time_reset_for_remote(&mut self) {
        self.follow_live = false;
        self.live_wall_anchor = None;
        self.live_frame = None;
        self.unsaved = false;
    }
}
