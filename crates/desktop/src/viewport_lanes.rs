//! Only on-screen lanes own a query and a bounded set of protocol bins.
//! Their predicates are independent of the packet list. The timeline grid,
//! observation time and replay prefix always come from the main viewport.
use super::super::TrackScope;
use super::*;
use protocol_analyzer_paged_history::workbench::QueryExpr;
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct LaneCache {
    pub(super) base: Option<Scope>,
    pub(super) window: Option<Scope>,
    catalog: catalog::Cache,
    next: u64,
    entries: HashMap<TrackScope, Entry>,
}

struct Entry {
    ticket: u64,
    query: Scope,
    rule_filter: Filter,
    step: i128,
    current: Option<TimelineProtocolBins>,
    previous: Option<TimelineProtocolBins>,
    error: Option<String>,
    visible: bool,
}

impl LaneCache {
    pub(super) fn accept(&mut self, ticket: u64, result: Result<TimelineProtocolBins, String>) {
        if let Some(entry) = self.entries.values_mut().find(|e| e.ticket == ticket) {
            entry.previous = None;
            match result {
                Ok(data) => entry.current = Some(data),
                Err(error) => entry.error = Some(error),
            }
        }
    }

    pub(super) fn lift(&mut self, old: u64, new: u64, first: i128) {
        for e in self.entries.values_mut() {
            if e.current.is_some() && e.query.through_id == old && e.query.end_ns <= first {
                e.query.through_id = new;
            }
        }
    }

    pub(super) fn update_origin(&mut self, origin_ns: i128) {
        for e in self.entries.values_mut() {
            if let Some(bins) = e.current.as_mut() {
                bins.origin_ns = origin_ns;
            }
            if let Some(bins) = e.previous.as_mut() {
                bins.origin_ns = origin_ns;
            }
        }
    }

    pub(super) fn clear_for_section(&mut self) {
        self.base = None;
        self.window = None;
        self.entries.clear();
        self.catalog.clear_for_section();
    }
}

fn protocol_slice(bins: &TimelineProtocolBins, query: &Filter) -> Option<TimelineProtocolBins> {
    let Some(QueryExpr::Protocol(name)) = query.local_expression.as_deref() else {
        return None;
    };
    // Only exact, positive, single-protocol rules can be projected from the
    // unfiltered chart. An endpoint or replay predicate must never be lost.
    if query.has_endpoint_fields() || query.protocol.is_some() {
        return None;
    }
    let column = |series: &Arc<[(String, Vec<usize>)]>| {
        Arc::from(
            series
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                .cloned()
                .collect::<Vec<_>>(),
        )
    };
    Some(TimelineProtocolBins {
        protocols: column(&bins.protocols),
        wire_bytes: bins.wire_bytes.as_ref().map(column),
        ..bins.clone()
    })
}

impl ViewportProvider {
    pub fn begin_tracks(&mut self) {
        for entry in self.lanes.entries.values_mut() {
            entry.visible = false;
        }
    }
    pub fn end_tracks(&mut self) {
        self.lanes.entries.retain(|_, e| e.visible);
        let entries = &self.lanes.entries;
        self.queue.retain(|task| {
            !matches!(task,Task::Histogram(Chart::Lane(ticket),..)
            if !entries.values().any(|e|e.ticket==*ticket))
        });
    }

    pub fn lane_bins(
        &mut self,
        key: &TrackScope,
        filter: &PacketFilterSet,
        ctx: &egui::Context,
    ) -> Result<Option<TimelineProtocolBins>, String> {
        let Some(mut query) = self.lanes.base.clone() else {
            return Ok(self.lanes.entries.get_mut(key).and_then(|e| {
                e.visible = true;
                (e.query.local_section == self.local_section)
                    .then(|| e.current.clone().or_else(|| e.previous.clone()))
                    .flatten()
            }));
        };
        if query.through_id != self.through_id || query.local_section != self.local_section {
            return Ok(self.lanes.entries.get_mut(key).and_then(|e| {
                e.visible = true;
                (e.query.local_section == self.local_section)
                    .then(|| e.current.clone().or_else(|| e.previous.clone()))
                    .flatten()
            }));
        }
        let rule_filter = crate::local_viewport::filter(filter, self.local_section)?;
        query.filter = rule_filter.clone();
        let query = clip_replay(query, self.replay_limit);
        let step = self.viewport_width_ns;
        if let Some(entry) = self.lanes.entries.get_mut(key) {
            entry.visible = true;
            if entry.query == query && entry.step == step {
                if let Some(error) = &entry.error {
                    return Err(error.clone());
                }
                if let Some(result) = &entry.current {
                    return Ok(Some(result.clone()));
                }
                let ticket = entry.ticket;
                let previous = entry.previous.clone();
                if self.histogram_pending(Chart::Lane(ticket)) {
                    return Ok(previous);
                }
            }
        }

        let mut reuse = false;
        let cached = if self.viewport_scope.as_ref() == Some(&query) {
            reuse = self.histogram_pending(Chart::Viewport);
            if !reuse && self.viewport_ready_scope.as_ref() == Some(&query) {
                self.viewport.clone()
            } else {
                None
            }
        } else if self.replay_limit.is_none()
            && matches!(
                query.filter.local_expression.as_deref(),
                Some(QueryExpr::Protocol(_))
            )
        {
            // Main bins are already unfiltered when there is no list rule.
            let unfiltered = self
                .viewport_scope
                .as_ref()
                .is_some_and(|s| s.filter == Filter::default());
            let chart = if unfiltered {
                Chart::Viewport
            } else {
                Chart::ViewportContext
            };
            let ready = if unfiltered {
                self.viewport_ready_scope.as_ref().is_some_and(|s| {
                    s.local_section == query.local_section
                        && s.through_id == query.through_id
                        && s.start_ns == query.start_ns
                        && s.end_ns == query.end_ns
                        && s.filter == Filter::default()
                }) && self.viewport_width_ns == step
            } else {
                self.context_ready_scope.as_ref().is_some_and(|(s, w)| {
                    s.local_section == query.local_section
                        && s.through_id == query.through_id
                        && s.start_ns == query.start_ns
                        && s.end_ns == query.end_ns
                        && s.filter == Filter::default()
                        && *w == step
                })
            };
            let source = if unfiltered {
                &self.viewport
            } else {
                &self.context_buckets
            };
            reuse = self.histogram_pending(chart);
            if reuse || !ready {
                None
            } else {
                source
                    .as_ref()
                    .and_then(|b| protocol_slice(b, &query.filter))
            }
        } else {
            None
        };

        let previous = self.lanes.entries.remove(key).and_then(|e| {
            // Keep the previous waveform across pan, zoom, replay scrub, live
            // append, and stop-capture so tracks never flash "准备中".
            if e.rule_filter == rule_filter && e.query.local_section == query.local_section {
                e.current
                    .or(e.previous)
                    .filter(|b| b.origin_ns == i128::from(self.bounds.first_ns))
            } else {
                None
            }
        });
        let ticket = self.lanes.next;
        self.lanes.next = self.lanes.next.wrapping_add(1);
        if cached.is_none() && !reuse {
            self.histogram(Chart::Lane(ticket), query.clone(), step)?;
            ctx.request_repaint();
        }
        let show = cached.clone().or_else(|| previous.clone());
        self.lanes.entries.insert(
            key.clone(),
            Entry {
                ticket,
                query,
                rule_filter,
                step,
                visible: true,
                previous: if cached.is_none() { previous } else { None },
                current: cached,
                error: None,
            },
        );
        Ok(show)
    }
}

#[cfg(all(target_os = "macos", feature = "qa-resident"))]
impl ViewportProvider {
    pub fn check_lane(&self, key: &TrackScope) -> Option<(usize, usize)> {
        let b = self.lanes.entries.get(key)?.current.as_ref()?;
        let total = b.protocols.iter().flat_map(|p| &p.1).sum();
        let bytes = b.wire_bytes.as_ref()?.iter().flat_map(|p| &p.1).sum();
        Some((total, bytes))
    }
}

#[path = "viewport_catalog.rs"]
mod catalog;
