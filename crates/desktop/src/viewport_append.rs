//! Reuse a completed page only if all newly committed observations are
//! provably outside its half-open time range. A label, a growing maximum,
//! or the wall clock cannot establish that property.
use super::*;

fn lift(scope: &mut Scope, old: u64, new: u64, first: i128) -> bool {
    if scope.through_id != old || scope.end_ns > first {
        return false;
    }
    scope.through_id = new;
    true
}

/// With the agent's ordering proof, the previous last timestamp is a
/// conservative *inclusive* lower bound of the added frames. A new frame
/// can tie that timestamp, so a selection including it must be recomputed.
pub(super) fn remote_floor(
    previous_count: u64,
    previous: TimeBounds,
    current: TimeBounds,
    ordered_after: Option<u64>,
) -> Option<i128> {
    (previous_count > 0
        && previous.first_ns == current.first_ns
        && previous.last_ns <= current.last_ns
        && ordered_after? <= previous_count)
        .then_some(i128::from(previous.last_ns))
}

impl ViewportProvider {
    pub(crate) fn unchanged_before(&self, after: u64, end_ns: i128) -> bool {
        after == self.through_id
            || self.remote_append.is_some_and(|(previous, earliest)| {
                previous == after && end_ns <= earliest
            })
            || self
                .active_window
                .as_ref()
                .and_then(|window| window.prefix.earliest_append_since(after))
                .is_some_and(|earliest| end_ns <= earliest)
    }

    /// Histograms, pages, and totals are independent. In particular, a live
    /// overview may change while the selected packet list is byte-identical.
    pub(super) fn lift_completed(&mut self, new: u64, first: i128) {
        debug_assert!(self.idle());
        let old = self.through_id;
        self.lanes.lift(old, new, first);
        let keep = |value: &mut Option<Scope>| {
            value.take_if(|scope| !lift(scope, old, new, first));
        };
        keep(&mut self.overview_scope);
        keep(&mut self.viewport_scope);
        keep(&mut self.count_scope);
        keep(&mut self.facets_scope);
        keep(&mut self.analytics_scope);
        keep(&mut self.rows_scope);
        keep(&mut self.visible_page_scope);
        if let Some(scope) = self.overview_ready_scope.as_mut() {
            lift(scope, old, new, first);
        }
        if let Some(scope) = self.viewport_ready_scope.as_mut() {
            lift(scope, old, new, first);
        }
        if self.rows_scope.is_none() {
            self.next_before = None;
            self.scroll.has_newer = false;
        }
        if self
            .context_scope
            .as_mut()
            .is_none_or(|(scope, _)| !lift(scope, old, new, first))
        {
            self.context_scope = None;
        }
        if let Some((scope, _)) = self.context_ready_scope.as_mut() {
            lift(scope, old, new, first);
        }
        if let Some((scope, _, _)) = self.counted_rows.as_mut() {
            lift(scope, old, new, first);
        }
        if let Some((scope, _)) = self.protocol_facets.as_mut() {
            lift(scope, old, new, first);
        }
        if let Some((scope, _)) = self.local_analytics.as_mut() {
            lift(scope, old, new, first);
        }
        // A 128-row neighbourhood is complete on the right only when the
        // query filled its normal forward quota (or the flow starts here).
        if let Some((through, id, rows)) = &mut self.local_flow {
            if *through == old
                && rows.len() == 128
                && rows
                    .iter()
                    .position(|r| r.packet_id == *id)
                    .is_some_and(|i| i <= 64)
                && rows
                    .last()
                    .is_some_and(|end| i128::from(end.time_ns) < first)
            {
                *through = new;
                self.flow_target = Some((new, *id));
            }
        }
        self.cancel_step_request();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn old_agents_reordered_packets_and_origin_changes_require_a_new_query() {
        let past = TimeBounds::new(10, 30).unwrap();
        let now = TimeBounds::new(10, 60).unwrap();
        assert_eq!(remote_floor(45, past, now, None), None);
        assert_eq!(remote_floor(45, past, now, Some(46)), None);
        assert_eq!(remote_floor(45, past, now, Some(45)), Some(30));
        assert_eq!(remote_floor(45, past, past, Some(0)), Some(30));
        assert_eq!(remote_floor(45, past, TimeBounds::new(9, 65).unwrap(), Some(0)), None);
        assert_eq!(remote_floor(45, now, past, Some(0)), None);
        assert_eq!(remote_floor(0, past, now, Some(0)), None);
    }

    #[test]
    fn strict_half_open_lift_rejects_late_packets_and_stale_pages() {
        let mut scope = Scope {
            local_section: Some(0),
            through_id: 50,
            start_ns: 1,
            end_ns: 901,
            filter: Filter::default(),
        };
        assert!(!lift(&mut scope, 50, 60, 900)); // another observation at the last selected time
        assert_eq!(scope.through_id, 50);
        assert!(lift(&mut scope, 50, 60, 901)); // first nanosecond outside
        assert!(!lift(&mut scope, 50, 70, 1000)); // coverage gap
        assert_eq!(scope.through_id, 60);
    }
}
