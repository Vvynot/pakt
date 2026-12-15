//! Shared stale-while-revalidate (SWR) helpers: delayed updating notices and
//! adaptive refresh pacing across live diagnostics, review, and summary views.

use eframe::egui;
use std::time::{Duration, Instant};

/// Tracks when an asynchronous refresh began and reveals a subtle updating
/// indicator only after `delay` has elapsed, scheduling one wakeup repaint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DelayedNotice {
    since: Option<Instant>,
}

impl DelayedNotice {
    /// Start timing from `now` if not already armed.
    pub(crate) fn arm(&mut self, now: Instant) {
        self.since.get_or_insert(now);
    }

    /// Restart timing from `now`.
    pub(crate) fn restart(&mut self, now: Instant) {
        self.since = Some(now);
    }

    /// Clear any pending updating state.
    pub(crate) fn clear(&mut self) {
        self.since = None;
    }

    /// Return `true` once `delay` has elapsed since arming; otherwise schedule
    /// a single repaint at the remaining deadline and return `false`.
    pub(crate) fn visible(&self, ctx: &egui::Context, delay: Duration) -> bool {
        self.visible_at(Instant::now(), ctx, delay)
    }

    pub(crate) fn visible_at(&self, now: Instant, ctx: &egui::Context, delay: Duration) -> bool {
        let Some(since) = self.since else {
            return false;
        };
        let elapsed = now.saturating_duration_since(since);
        if elapsed >= delay {
            true
        } else {
            ctx.request_repaint_after(delay - elapsed);
            false
        }
    }

    /// Pure time-only check (for callers without an `egui::Context` handle).
    pub(crate) fn elapsed_past(&self, delay: Duration) -> bool {
        self.since.is_some_and(|since| since.elapsed() >= delay)
    }
}

/// Compute a duty-cycle-bounded refresh interval: stays at `base` when work is
/// fast, scales proportionally to `elapsed * multiplier` under heavier load,
/// and never exceeds `cap`.
pub(crate) fn adaptive_interval(
    base: Duration,
    elapsed: Duration,
    multiplier: u32,
    cap: Duration,
) -> Duration {
    base.max(elapsed.saturating_mul(multiplier)).min(cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_interval_respects_floor_duty_cycle_and_cap() {
        let base = Duration::from_millis(250);
        let cap = Duration::from_millis(2000);
        assert_eq!(
            adaptive_interval(base, Duration::from_millis(12), 4, cap),
            base
        );
        assert_eq!(
            adaptive_interval(base, Duration::from_millis(100), 4, cap),
            Duration::from_millis(400)
        );
        assert_eq!(
            adaptive_interval(base, Duration::from_millis(900), 4, cap),
            cap
        );
    }

    #[test]
    fn delayed_notice_holds_quiet_until_threshold_then_reveals() {
        let ctx = egui::Context::default();
        let delay = Duration::from_millis(450);
        let start = Instant::now();
        let mut notice = DelayedNotice::default();
        assert!(!notice.visible_at(start, &ctx, delay));
        notice.arm(start);
        assert!(!notice.visible_at(start + Duration::from_millis(200), &ctx, delay));
        assert!(notice.visible_at(start + Duration::from_millis(450), &ctx, delay));
        notice.clear();
        assert!(!notice.visible_at(start + Duration::from_secs(5), &ctx, delay));
    }
}
