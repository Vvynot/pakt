//! One bounded asynchronous catalog per viewport provider. Publication of a
//! new prefix does not invalidate a historical selection that it cannot touch.
use super::*;
use crate::local_viewport::{ReaderTicket, ReaderWorker};
use protocol_analyzer_paged_history::lanes::{Catalog, List};
use std::time::{Duration, Instant};

#[derive(Clone, PartialEq, Eq)]
struct Request {
    scope: Scope,
    spec: List,
}
impl Request {
    fn overlaps(&self, other: &Self) -> bool {
        self.spec == other.spec
            && self.scope.local_section == other.scope.local_section
            && self.scope.filter == other.scope.filter
            && self.scope.through_id <= other.scope.through_id
            && self.scope.start_ns < other.scope.end_ns
            && other.scope.start_ns < self.scope.end_ns
    }
}
type Reply = Result<Arc<Catalog>, String>;
struct Running {
    key: Request,
    ticket: ReaderTicket<Arc<Catalog>>,
}
#[derive(Default)]
pub(super) struct Cache {
    worker: ReaderWorker,
    last: Option<(Request, Reply)>,
    running: Option<Running>,
    next: Option<Instant>,
    retry_after: Option<Instant>,
}
impl Cache {
    pub(super) fn clear_for_section(&mut self) {
        self.last = None;
        self.running = None;
        self.next = None;
        self.retry_after = None;
    }

    pub(super) fn shutdown(&mut self) {
        self.running = None;
        self.next = None;
        self.retry_after = None;
        self.worker.shutdown();
    }
}
impl Drop for Cache {
    fn drop(&mut self) {
        self.shutdown();
    }
}
impl ViewportProvider {
    pub fn supports_tracks(&self) -> bool {
        self.local && self.worker.index.as_ref().is_none_or(|i| i.supports_lanes)
    }
    pub fn close_catalog(&mut self) {
        self.lanes.catalog.running = None;
        self.lanes.catalog.next = None;
        self.lanes.catalog.retry_after = None;
        self.lanes.entries.clear();
        self.end_tracks();
    }
    pub fn shutdown_catalog(&mut self) {
        self.lanes.catalog.shutdown();
    }
    pub fn track_catalog(
        &mut self,
        ctx: &egui::Context,
        all: bool,
        spec: List,
    ) -> Result<Option<Arc<Catalog>>, String> {
        if !self.supports_tracks() {
            return Ok(None);
        }
        let stale_preview = self
            .lanes
            .catalog
            .last
            .as_ref()
            .filter(|(prior, _)| {
                prior.spec == spec && prior.scope.local_section == self.local_section
            })
            .and_then(|(_, result)| result.as_ref().ok().cloned());
        let Some(mut q) = self.lanes.window.clone() else {
            return Ok(stale_preview);
        };
        if q.local_section != self.local_section || q.through_id != self.through_id {
            return Ok(stale_preview);
        }
        if all {
            (q.start_ns, q.end_ns) = self.bounds.absolute()
        }
        q.filter = Filter::default();
        let key = Request {
            scope: clip_replay(q, self.replay_limit),
            spec,
        };
        let now = Instant::now();
        let live = self.is_appending();
        let cache = &mut self.lanes.catalog;
        if let Some(job) = &cache.running {
            if job.key != key && !(live && job.key.overlaps(&key)) {
                cache.running = None;
                cache.next = None;
                cache.retry_after = None;
            } else if let Some(reply) = job.ticket.poll() {
                match reply {
                    Err(ref err)
                        if is_benign_cancel_error(err) || is_transient_busy_error(err) =>
                    {
                        cache.running = None;
                        cache.next = None;
                        cache.retry_after = Some(now + Duration::from_millis(80));
                        ctx.request_repaint_after(Duration::from_millis(80));
                        return Ok(stale_preview);
                    }
                    other => {
                        cache.last = Some((job.key.clone(), other));
                        cache.running = None;
                        cache.retry_after = None;
                    }
                }
            }
        }
        let mut preview = None;
        if let Some((prior, result)) = &self.lanes.catalog.last {
            if prior == &key
                || (prior.spec == key.spec
                    && prior.scope.local_section == key.scope.local_section
                    && prior.scope.filter == key.scope.filter
                    && prior.scope.start_ns == key.scope.start_ns
                    && prior.scope.end_ns == key.scope.end_ns
                    && self.unchanged_before(prior.scope.through_id, key.scope.end_ns))
            {
                return result.clone().map(Some);
            }
            if prior.spec == key.spec && prior.scope.local_section == key.scope.local_section {
                preview = result.as_ref().ok().cloned();
            }
        }
        let cache = &self.lanes.catalog;
        if cache.running.is_some() {
            return Ok(preview);
        }
        if let Some(deadline) = cache.retry_after.filter(|t| *t > now) {
            ctx.request_repaint_after(deadline - now);
            return Ok(preview);
        }
        if live {
            if let Some(deadline) = cache.next.filter(|t| *t > now && preview.is_some()) {
                ctx.request_repaint_after(deadline - now);
                return Ok(preview);
            }
        }
        let reader = self.local_paged_reader_spec(&key.scope)?;
        let through = key.scope.through_id;
        let ticket = self.lanes.catalog.worker.submit(
            "timeline-owners",
            ctx,
            reader,
            move |reader, stop| {
                let catalog = reader.tracks(spec, stop)?;
                if catalog.valid(spec, through) {
                    Ok(Arc::new(catalog))
                } else {
                    Err("来源与当前录制不一致".into())
                }
            },
        )?;
        self.lanes.catalog.running = Some(Running { key, ticket });
        self.lanes.catalog.next = live.then(|| now + Duration::from_millis(900));
        Ok(preview)
    }
}
