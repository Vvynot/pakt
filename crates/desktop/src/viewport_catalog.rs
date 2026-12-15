//! One bounded asynchronous catalog per viewport provider. Publication of a
//! new prefix does not invalidate a historical selection that it cannot touch.
use super::*;
use crate::local_viewport::{ReaderTicket, ReaderWorker};
use protocol_analyzer_paged_history::lanes::{Catalog, List};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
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
    transient_retries: u8,
    retry_key: Option<Request>,
}
impl Cache {
    pub(super) fn clear_for_section(&mut self) {
        self.last = None;
        self.running = None;
        self.next = None;
        self.retry_after = None;
        self.transient_retries = 0;
        self.retry_key = None;
    }

    pub(super) fn shutdown(&mut self) {
        self.running = None;
        self.next = None;
        self.retry_after = None;
        self.transient_retries = 0;
        self.retry_key = None;
        self.worker.shutdown();
    }

    /// Returns `true` when a transient error was scheduled for bounded retry
    /// (caller should keep showing stale preview without latching an error).
    fn accept_reply(
        &mut self,
        ctx: &egui::Context,
        now: Instant,
        live: bool,
        job_key: Request,
        reply: Reply,
    ) -> bool {
        self.running = None;
        match reply {
            Err(ref err) if is_benign_cancel_error(err) || is_transient_busy_error(err) => {
                let same_scope = self
                    .retry_key
                    .as_ref()
                    .is_some_and(|prior| *prior == job_key || (live && prior.overlaps(&job_key)));
                if !same_scope {
                    self.transient_retries = 0;
                }
                if self.transient_retries < MAX_TRANSIENT_RETRIES {
                    self.transient_retries = self.transient_retries.saturating_add(1);
                    self.retry_key = Some(job_key);
                    self.next = None;
                    let delay = Duration::from_millis(80 * u64::from(self.transient_retries));
                    self.retry_after = Some(now + delay);
                    ctx.request_repaint_after(delay);
                    return true;
                }
                self.last = Some((job_key, reply));
                self.retry_after = None;
                self.transient_retries = 0;
                self.retry_key = None;
                false
            }
            other => {
                self.last = Some((job_key, other));
                self.retry_after = None;
                self.transient_retries = 0;
                self.retry_key = None;
                false
            }
        }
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
        self.lanes.catalog.transient_retries = 0;
        self.lanes.catalog.retry_key = None;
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
        if cache
            .retry_key
            .as_ref()
            .is_some_and(|prior| *prior != key && !(live && prior.overlaps(&key)))
        {
            cache.transient_retries = 0;
            cache.retry_key = None;
            cache.retry_after = None;
        }
        if let Some(job) = &cache.running {
            if job.key != key && !(live && job.key.overlaps(&key)) {
                cache.running = None;
                cache.next = None;
                cache.retry_after = None;
                cache.transient_retries = 0;
                cache.retry_key = None;
            } else if let Some(reply) = job.ticket.poll() {
                let job_key = job.key.clone();
                if cache.accept_reply(ctx, now, live, job_key, reply) {
                    return Ok(stale_preview);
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
        self.lanes.catalog.retry_after = None;
        self.lanes.catalog.running = Some(Running { key, ticket });
        self.lanes.catalog.next = live.then(|| now + Duration::from_millis(900));
        Ok(preview)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request(through_id: u64, end_ns: i128) -> Request {
        Request {
            scope: Scope {
                local_section: Some(0),
                through_id,
                start_ns: 0,
                end_ns,
                filter: Filter::default(),
            },
            spec: List::default(),
        }
    }

    #[test]
    fn catalog_transient_retries_are_capped_and_reset_on_success_or_scope_change() {
        let ctx = egui::Context::default();
        let now = Instant::now();
        let key_a = sample_request(10, 1_000);
        let key_b = sample_request(10, 2_000);
        let mut cache = Cache::default();

        // Transient errors schedule bounded backoff retries without latching `last`.
        for attempt in 1..=MAX_TRANSIENT_RETRIES {
            let retrying = cache.accept_reply(
                &ctx,
                now,
                false,
                key_a.clone(),
                Err("SQLite 5: database is locked".into()),
            );
            assert!(retrying, "attempt {attempt} should schedule retry");
            assert_eq!(cache.transient_retries, attempt);
            assert!(cache.last.is_none());
            assert_eq!(
                cache.retry_after,
                Some(now + Duration::from_millis(80 * u64::from(attempt)))
            );
        }

        // Next failure on the same scope exhausts the cap and latches the error into `last`.
        let retrying = cache.accept_reply(
            &ctx,
            now,
            false,
            key_a.clone(),
            Err("SQLite 5: database is locked".into()),
        );
        assert!(!retrying, "exhausted retry cap must latch error");
        assert_eq!(cache.transient_retries, 0);
        assert!(cache.retry_after.is_none());
        assert!(cache.retry_key.is_none());
        assert!(matches!(
            &cache.last,
            Some((k, Err(msg))) if *k == key_a && msg == "SQLite 5: database is locked"
        ));

        // Scope change starts a fresh retry budget.
        assert!(cache.accept_reply(
            &ctx,
            now,
            false,
            key_a.clone(),
            Err("视窗查询已取消".into()),
        ));
        assert_eq!(cache.transient_retries, 1);
        assert!(cache.accept_reply(
            &ctx,
            now,
            false,
            key_b.clone(),
            Err("视窗查询已取消".into()),
        ));
        assert_eq!(cache.transient_retries, 1);
        assert_eq!(cache.retry_key.as_ref(), Some(&key_b));

        // Success resets transient retry state completely.
        let ok = cache.accept_reply(&ctx, now, false, key_b.clone(), Ok(Arc::new(Catalog::default())));
        assert!(!ok);
        assert_eq!(cache.transient_retries, 0);
        assert!(cache.retry_key.is_none());
        assert!(cache.retry_after.is_none());
        assert!(matches!(&cache.last, Some((k, Ok(_))) if *k == key_b));
    }
}
