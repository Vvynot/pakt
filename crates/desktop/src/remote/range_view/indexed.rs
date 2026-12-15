//! The same immutable prefix used by the desktop reader, served in place.
//! The server holds the raw recording. The UI can only request a bounded
//! aggregate, page or explicitly identified frame.
use super::*;
use protocol_analyzer_paged_history::{
    investigation::{Operation as Op, Request as Query, Response as Answer, Window},
    topology::{Summary, View, MAX_CHILDREN},
    workbench::QueryExpr,
};
use std::{sync::atomic::AtomicBool, time::Instant};
type Bridge = Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>;

#[derive(Clone, Copy, Default)]
pub(crate) struct IndexFeatures {
    pub review: bool,
    pub compare: bool,
    pub binding: bool,
    pub vlan: bool,
    pub lanes: bool,
    pub export: bool,
}
#[derive(Clone)]
pub(crate) struct RemoteIndex {
    source: SourceId,
    profile: Profile,
    generation: String,
    mock: Option<Bridge>,
    pub(crate) supports_review: bool,
    pub(crate) supports_compare: bool,
    pub(crate) supports_lanes: bool,
    pub(crate) supports_export: bool,
    check_binding: bool,
    vlan: bool,
    // The Agent runs one index projection at a time. Share one SSH bridge
    // across the timeline, reports and exports. A FIFO permit covers one RPC,
    // not a whole scan, so all three workers can advance between pages.
    // `bridge_epoch` lets the UI invalidate a cached bridge without blocking
    // on an in-flight RPC holding the FIFO permit.
    bridge_epoch: Arc<AtomicU64>,
    bridge: Arc<parking_lot::FairMutex<Option<(u64, Client)>>>,
    // UI observers never acquire the SSH permit. The last successful reply
    // lives only while its query is in flight, including early-return paths.
    preparing: Arc<parking_lot::Mutex<Option<Preparation>>>,
}

struct Preparation {
    indexed: u64,
    target: u64,
    since: Instant,
    query: std::sync::Weak<()>,
}

fn invalid() -> Failure {
    Failure::Failed("远端返回的内容不属于当前范围".into())
}
fn message(err: Failure) -> String {
    match err {
        Failure::Failed(s) => s,
        Failure::Unsupported => "远端暂不支持此项分析".into(),
    }
}

fn window(scope: &Scope) -> Result<Window, Failure> {
    if scope.local_section != Some(0)
        || scope.filter.has_endpoint_fields()
        || scope.filter.protocol.is_some() && scope.filter.local_expression.is_some()
    {
        return Err(invalid());
    }
    Ok(Window {
        section: 0,
        from: scope.start_ns,
        to: scope.end_ns,
        expression: scope
            .filter
            .local_expression
            .as_deref()
            .cloned()
            .or_else(|| scope.filter.protocol.clone().map(QueryExpr::Protocol)),
    })
}

fn as_query(r: &Request) -> Result<Query, Failure> {
    let point = |p: ReplayPoint| (p.time_ns, p.packet_id);
    let (scope, operation) = match r {
        Request::Buckets {
            scope,
            width_ns,
            after_id: None,
        }
        | Request::ProtocolBuckets {
            scope,
            width_ns,
            after_id: None,
        } => (
            scope,
            Op::Buckets {
                width_ns: *width_ns,
            },
        ),
        Request::Rows {
            scope,
            before_id,
            limit,
        } if *limit >= 64 => (scope, Op::Rows { before: *before_id }),
        Request::LocalAdjacent { scope, edge } => (scope, Op::Adjacent { edge: *edge }),
        Request::LocalCount { scope, through } => (
            scope,
            Op::Count {
                through: through.map(point),
            },
        ),
        Request::LocalProtocolFacets { scope } => (scope, Op::Facets),
        Request::LocalAnalytics { scope } => (scope, Op::Analytics),
        Request::LocalStep {
            scope,
            playhead_ns,
            cursor,
            forward,
        } => (
            scope,
            Op::Step {
                playhead: *playhead_ns,
                cursor: cursor.map(point),
                forward: *forward,
            },
        ),
        Request::ReplayRows { scope, through } => (
            scope,
            Op::Replay {
                through: through.map(point),
            },
        ),
        Request::Detail {
            through_id,
            packet_id,
        }
        | Request::LocalFlow {
            through_id,
            packet_id,
        } => {
            // The selected evidence may be outside the current time range.
            let packet_id = *packet_id;
            let operation = if matches!(r, Request::Detail { .. }) {
                Op::Frame { packet_id }
            } else {
                Op::Flow { packet_id }
            };
            return Ok(Query {
                through_id: *through_id,
                operation,
                window: Window {
                    section: 0,
                    from: 0,
                    to: 1,
                    expression: None,
                },
            });
        }
        _ => return Err(Failure::Unsupported),
    };
    Ok(Query {
        operation,
        window: window(scope)?,
        through_id: scope.through_id,
    })
}

// Older serde decoders may silently discard the VLAN stack in a flow key.
// A broader set is especially misleading for negative predicates and pinning.
fn needs_link_domain(query: &Query) -> bool {
    fn bound(filter: &QueryExpr) -> bool {
        match filter {
            QueryExpr::All(terms) | QueryExpr::Any(terms) => terms.iter().any(bound),
            QueryExpr::Not(term) | QueryExpr::IsNot(term) => bound(term),
            QueryExpr::Flow(flow) => flow.vlan.is_some(),
            _ => false,
        }
    }
    query.window.expression.as_ref().is_some_and(bound)
        || matches!(&query.operation, Op::Map(view) if view.focus.as_ref().is_some_and(bound))
}
impl RemoteIndex {
    pub(super) fn new(
        source: SourceId,
        profile: Profile,
        generation: String,
        mock: Option<Bridge>,
        features: IndexFeatures,
    ) -> Result<Self, String> {
        if source.generation.as_deref() != Some(&generation) {
            return Err("远端录制已更换，请重新选择".into());
        }
        Ok(Self {
            source,
            profile,
            generation,
            mock,
            bridge_epoch: Arc::new(AtomicU64::new(0)),
            bridge: Default::default(),
            preparing: Default::default(),
            supports_review: features.review,
            supports_lanes: features.lanes,
            supports_export: features.binding && features.export,
            supports_compare: features.compare,
            check_binding: features.binding,
            vlan: features.vlan,
        })
    }
    pub(crate) fn reset_bridge(&self) {
        self.bridge_epoch.fetch_add(1, Ordering::AcqRel);
        if let Some(mut slot) = self.bridge.try_lock() {
            *slot = None;
        }
    }

    pub(crate) fn preparation(&self) -> Option<(u64, u64)> {
        self.progress_after(Duration::from_millis(450))
    }

    fn progress_after(&self, delay: Duration) -> Option<(u64, u64)> {
        let state = self.preparing.try_lock()?;
        let p = state.as_ref()?;
        p.query.upgrade()?;
        (p.since.elapsed() >= delay && p.indexed < p.target).then_some((p.indexed, p.target))
    }

    fn query(&self, q: &Query, cancelled: impl Fn() -> bool) -> Result<Answer, Failure> {
        q.validate().map_err(|e| Failure::Failed(e.to_string()))?;
        if !self.vlan && needs_link_domain(q) {
            return Err(Failure::Failed(
                "请更新远端采集程序后再按 VLAN 筛选连接".into(),
            ));
        }
        let expected = self
            .check_binding
            .then(|| q.binding(&self.source.session, &self.generation))
            .transpose()
            .map_err(|_| invalid())?;
        let request = serde_json::to_value(q).map_err(|_| invalid())?;
        let args = json!({"session_id":self.source.session,"request":request});
        let mut previous = 0;
        let start = Instant::now();
        let mut ticket = None;
        loop {
            let mut reply = {
                let mut connection = loop {
                    if cancelled() {
                        return Err(Failure::Failed("视窗查询已取消".into()));
                    }
                    if let Some(slot) = self.bridge.try_lock_for(Duration::from_millis(50)) {
                        break slot;
                    }
                };
                let epoch = self.bridge_epoch.load(Ordering::Acquire);
                let mut client = connection
                    .take()
                    .filter(|(cached_epoch, _)| *cached_epoch == epoch)
                    .map(|(_, client)| client);
                let result = call_rpc(
                    &self.source,
                    self.profile,
                    Some(&self.generation),
                    args.clone(),
                    "workbench",
                    || cancelled() || self.bridge_epoch.load(Ordering::Acquire) != epoch,
                    self.mock.as_ref(),
                    &mut client,
                );
                if matches!(&result, Err(Failure::Failed(_)))
                    || self.bridge_epoch.load(Ordering::Acquire) != epoch
                {
                    drop(client);
                    *connection = None;
                } else {
                    *connection = client.map(|c| (epoch, c));
                }
                result?
            };
            if expected
                .as_deref()
                .is_some_and(|value| reply["binding"].as_str() != Some(value))
            {
                return Err(invalid());
            }
            let indexed = reply["indexed"].as_u64().ok_or_else(invalid)?;
            if reply["through_id"].as_u64() != Some(q.through_id) || indexed > q.through_id {
                return Err(invalid());
            }
            match reply["phase"].as_str() {
                Some("ready") if indexed == q.through_id => {
                    return serde_json::from_value(reply["result"].take()).map_err(|_| invalid())
                }
                Some("indexing")
                    if indexed > previous && start.elapsed() < Duration::from_secs(240) =>
                {
                    previous = indexed;
                    let owner = ticket.get_or_insert_with(|| Arc::new(()));
                    let mut state = self.preparing.lock();
                    let current = state.as_ref().filter(|p| p.query.strong_count() > 0);
                    if current.is_none_or(|p| (q.through_id, indexed) >= (p.target, p.indexed)) {
                        *state = Some(Preparation {
                            indexed,
                            target: q.through_id,
                            since: current.map_or(start, |p| p.since.min(start)),
                            query: Arc::downgrade(owner),
                        });
                    }
                }
                _ => return Err(Failure::Failed("远端索引未就绪，可稍后重试".into())),
            }
        }
    }
    fn report(&self, scope: &Scope, operation: Op, cancel: &AtomicBool) -> Result<Answer, String> {
        let q = Query {
            operation,
            window: window(scope).map_err(message)?,
            through_id: scope.through_id,
        };
        self.query(&q, || cancel.load(Ordering::Acquire))
            .map_err(message)
    }

    pub(crate) fn review(
        &self,
        scope: &Scope,
        view: protocol_analyzer_paged_history::review::View,
        cancel: &AtomicBool,
    ) -> Result<protocol_analyzer_paged_history::review::Page, String> {
        if !self.supports_review {
            return Err("这台主机仅支持端点摘要".into());
        }
        let Answer::Review(report) = self.report(scope, Op::Review(view), cancel)? else {
            return Err(message(invalid()));
        };
        if !report.valid(&view, 0, scope.through_id) {
            return Err(message(invalid()));
        }
        Ok(*report)
    }
    pub(crate) fn export_count(&self, scope: &Scope) -> Result<u64, String> {
        if !self.supports_export {
            return Err(message(Failure::Unsupported));
        }
        let q = Query {
            operation: Op::Count { through: None },
            window: window(scope).map_err(message)?,
            through_id: scope.through_id,
        };
        match self.query(&q, || false).map_err(message)? {
            Answer::Count(n) if n <= scope.through_id => Ok(n),
            _ => Err(message(invalid())),
        }
    }
    /// Yield the shared bridge after each page of the pinned selection.
    pub(crate) fn export(
        &self,
        scope: &Scope,
        expected: u64,
        output: &mut impl std::io::Write,
    ) -> Result<u64, String> {
        if !self.supports_export {
            return Err(message(Failure::Unsupported));
        }
        let mut q = Query {
            operation: Op::Export { after: 0 },
            window: window(scope).map_err(message)?,
            through_id: scope.through_id,
        };
        let mut stream = protocol_analyzer_paged_history::selection::Stream::new(output)
            .map_err(|e| e.to_string())?;
        loop {
            let Answer::Export(page) = self.query(&q, || false).map_err(message)? else {
                return Err(message(invalid()));
            };
            match stream
                .append(page, &q.window, q.through_id, expected)
                .map_err(|e| e.to_string())?
            {
                Some(after) => q.operation = Op::Export { after },
                None => break,
            }
        }
        stream.finish().map_err(|e| e.to_string())
    }

    pub(crate) fn lanes(
        &self,
        scope: &Scope,
        spec: protocol_analyzer_paged_history::lanes::List,
        cancel: &AtomicBool,
    ) -> Result<protocol_analyzer_paged_history::lanes::Catalog, String> {
        if !self.supports_lanes {
            return Err(message(Failure::Unsupported));
        }
        let Answer::Lanes(report) = self.report(scope, Op::Lanes(spec), cancel)? else {
            return Err(message(invalid()));
        };
        if !report.valid(spec, scope.through_id) {
            return Err(message(invalid()));
        }
        Ok(report)
    }
    pub(crate) fn compare(
        &self,
        scope: &Scope,
        spec: &protocol_analyzer_paged_history::comparison::Comparison,
        cancel: &AtomicBool,
    ) -> Result<protocol_analyzer_paged_history::comparison::Report, String> {
        let Answer::Compare(report) =
            self.report(scope, Op::Compare(Box::new(spec.clone())), cancel)?
        else {
            return Err(message(invalid()));
        };
        if !report.validate(scope.through_id) {
            return Err(message(invalid()));
        }
        Ok(*report)
    }
    pub(crate) fn topology(
        &self,
        scope: &Scope,
        view: &View,
        cancel: &AtomicBool,
    ) -> Result<Summary, String> {
        let Answer::Map(map) = self.report(scope, Op::Map(Box::new(view.clone())), cancel)? else {
            return Err(message(invalid()));
        };
        if map.frames > scope.through_id
            || map.hits > map.frames
            || map.unknown_direction > map.frames
            || map.sides.iter().enumerate().any(|(i, p)| {
                p.visible.len() > view.cards[i]
                    || p.more.len() > MAX_CHILDREN
                    || p.visible.iter().chain(&p.more).any(|n| {
                        n.buckets.len() > view.edges_ns.len() - 1
                            || n.count.frames > map.frames
                            || n.count.example > scope.through_id
                            || n.label.len() > 2048
                    })
            })
            || map.links.iter().any(|edge| {
                edge.active_bins.len() > (view.edges_ns.len() - 1).div_ceil(64)
                    || edge.left >= map.sides[0].visible.len()
                    || edge.right >= map.sides[1].visible.len()
                    || edge.count.example > scope.through_id
                    || edge.count.frames > map.frames
            })
        {
            return Err(message(invalid()));
        }
        Ok(*map)
    }

    pub(crate) fn analytics(&self, scope: &Scope) -> Result<PagedAnalytics, String> {
        let Answer::Analytics(a) = self.report(scope, Op::Analytics, &AtomicBool::new(false))?
        else {
            return Err(message(invalid()));
        };
        Ok(PagedAnalytics {
            processes: a.processes,
            endpoints: a.endpoints,
            ports: a.ports,
            diagnostics: a.diagnostics,
        })
    }
    pub(super) fn execute(&self, r: &Request, cancel: impl Fn() -> bool) -> Result<Data, Failure> {
        let q = as_query(r)?;
        let reply = self.query(&q, cancel)?;
        translate(&q, reply, matches!(r, Request::ProtocolBuckets { .. }))
    }
}

fn translate(q: &Query, answer: Answer, protocols: bool) -> Result<Data, Failure> {
    let snapshot = q.through_id;
    let within =
        |ts: i128, id: u64| (q.window.from..q.window.to).contains(&ts) && id > 0 && id <= snapshot;
    let row = |r| {
        let r = crate::local_viewport::row(r).map_err(Failure::Failed)?;
        if r.local_section != Some(0)
            || r.packet_id > snapshot
            || r.captured_len > r.original_len
            || r.summary.len() > 8192
            || r.protocol.len() > 256
        {
            return Err(invalid());
        }
        Ok(r)
    };
    let scoped = |r| {
        let r = row(r)?;
        if !within(r.time_ns.into(), r.packet_id) {
            return Err(invalid());
        }
        Ok(r)
    };
    match (&q.operation, answer) {
        (Op::Buckets { width_ns }, Answer::Buckets(bins)) => {
            let mut sum = 0u64;
            let mut prev = None;
            let mut buckets = Vec::new();
            if bins.len() > MAX_BUCKETS {
                return Err(invalid());
            }
            for bin in bins {
                if !(q.window.from..q.window.to).contains(&bin.start_ns)
                    || (bin.start_ns - q.window.from) % width_ns != 0
                    || prev.is_some_and(|t| bin.start_ns <= t)
                {
                    return Err(invalid());
                }
                let count = bin
                    .counts
                    .values()
                    .try_fold(0u64, |a, v| a.checked_add(*v))
                    .ok_or_else(invalid)?;
                sum = sum.checked_add(count).ok_or_else(invalid)?;
                if sum > snapshot {
                    return Err(invalid());
                }
                prev = Some(bin.start_ns);
                buckets.push(ProtocolBucket {
                    start_ns: bin.start_ns,
                    count,
                    protocols: bin.counts,
                    wire_bytes: Some(bin.wire_bytes),
                });
            }
            if protocols {
                Ok(Data::ProtocolBuckets(ProtocolBucketPage {
                    buckets,
                    snapshot,
                    next_after_id: None,
                }))
            } else {
                Ok(Data::Buckets(Buckets {
                    snapshot,
                    next_after_id: None,
                    buckets: buckets
                        .into_iter()
                        .map(|b| Bucket {
                            start_ns: b.start_ns,
                            count: b.count,
                        })
                        .collect(),
                }))
            }
        }
        (Op::Rows { .. } | Op::Replay { .. }, Answer::Rows(p))
            if p.rows.len() <= MAX_ROWS && p.next_before.is_none_or(|n| n > 0 && n <= snapshot) =>
        {
            Ok(Data::Rows(Rows {
                rows: p.rows.into_iter().map(scoped).collect::<Result<_, _>>()?,
                next_before_id: p.next_before,
                snapshot,
            }))
        }
        (Op::Adjacent { .. }, Answer::Adjacent(p)) if p.rows.len() <= MAX_ROWS => {
            Ok(Data::LocalAdjacent {
                rows: p.rows.into_iter().map(scoped).collect::<Result<_, _>>()?,
                more: p.more,
                snapshot,
            })
        }
        (Op::Count { .. }, Answer::Count(count)) if count <= snapshot => {
            Ok(Data::LocalCount { count, snapshot })
        }
        (Op::Facets, Answer::Facets(facets))
            if facets.len() <= 256 && facets.iter().all(|(_, n, _)| *n <= snapshot) =>
        {
            Ok(Data::LocalProtocolFacets { facets, snapshot })
        }
        (Op::Analytics, Answer::Analytics(a)) => Ok(Data::LocalAnalytics {
            analytics: PagedAnalytics {
                processes: a.processes,
                endpoints: a.endpoints,
                ports: a.ports,
                diagnostics: a.diagnostics,
            },
            snapshot,
        }),
        (Op::Flow { packet_id }, Answer::Flow(p)) if p.len() <= 257 => Ok(Data::LocalFlow {
            packet_id: *packet_id,
            rows: p.into_iter().map(row).collect::<Result<_, _>>()?,
            snapshot,
        }),
        (Op::Step { .. }, Answer::Step(p)) if p.is_none_or(|(t, id)| within(t, id)) => {
            Ok(Data::LocalStep {
                frame: p.map(|(time_ns, packet_id)| ReplayPoint { time_ns, packet_id }),
                snapshot,
            })
        }
        (Op::Frame { packet_id }, Answer::Frame(d)) => {
            let row = row(d.row)?;
            if row.packet_id != *packet_id
                || d.raw.len() != row.captured_len as usize
                || d.ticks != Some(row.time_ns)
                || d.ticks_per_second != Some(1_000_000_000)
                || d.offset.unwrap_or(0) != 0
            {
                return Err(invalid());
            }
            Ok(Data::Detail(Detail {
                row,
                raw: d.raw,
                local_attribution: d.process,
                local_direction: d.direction,
                local_clock: Some(LocalClock {
                    section: 0,
                    interface: 0,
                    ticks: d.ticks,
                    ticks_per_second: d.ticks_per_second,
                    offset_seconds: d.offset,
                }),
                #[cfg(test)]
                fields: Vec::new(),
                #[cfg(test)]
                truncated_fields: false,
            }))
        }
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(start: i128) -> Query {
        Query {
            through_id: 17,
            window: Window {
                section: 0,
                from: start,
                to: 200,
                expression: None,
            },
            operation: Op::Count { through: None },
        }
    }

    #[test]
    fn remote_preparation_is_visible_during_io_and_clears_on_failure_or_completion() {
        use std::sync::{atomic::AtomicUsize, OnceLock};
        let generation = "00112233445566778899aabbccddeeff";
        let source = SourceId {
            host: "fixture".into(),
            profile: "正式",
            profile_id: String::new(),
            generation: Some(generation.into()),
            started_ns: None,
            session: "test".into(),
            interface: "lo".into(),
        };
        let observer = Arc::new(OnceLock::<RemoteIndex>::new());
        let view = Arc::downgrade(&observer);
        let n = AtomicUsize::new(0);
        let mock: Bridge = Arc::new(move |_| {
            let i = n.fetch_add(1, Ordering::Relaxed);
            if i % 2 == 0 {
                return Ok(json!({"phase":"indexing","generation":generation,
                    "indexed":8,"through_id":17}));
            }
            let live = view.upgrade().unwrap();
            let gui = live.get().unwrap();
            assert!(gui.bridge.try_lock().is_none());
            assert_eq!(gui.progress_after(Duration::ZERO), Some((8, 17)));
            assert_eq!(gui.progress_after(Duration::from_secs(3600)), None);
            if i == 1 {
                return Err("disconnected".into());
            }
            Ok(json!({"phase":"ready","generation":generation,
                "indexed":17,"through_id":17,"result":Answer::Count(9)}))
        });
        let reader = RemoteIndex::new(
            source,
            Profile::Official,
            generation.into(),
            Some(mock),
            Default::default(),
        )
        .unwrap();
        assert!(observer.set(reader.clone()).is_ok());
        assert!(reader.query(&query(8), || false).is_err());
        assert_eq!(reader.progress_after(Duration::ZERO), None);
        assert!(matches!(
            reader.query(&query(8), || false),
            Ok(Answer::Count(9))
        ));
        assert_eq!(reader.progress_after(Duration::ZERO), None);
    }

    #[test]
    fn report_page_and_export_do_not_race_for_the_agents_single_projection() {
        use std::sync::{atomic::AtomicUsize, Barrier};
        let generation = "00112233445566778899aabbccddeeff";
        let source = SourceId {
            host: "fixture".into(),
            profile: "正式",
            profile_id: String::new(),
            generation: Some(generation.into()),
            started_ns: None,
            session: "test".into(),
            interface: "lo".into(),
        };
        let active = AtomicBool::new(false);
        let count = Arc::new(AtomicUsize::new(0));
        let hit = count.clone();
        let mock: Bridge = Arc::new(move |_| {
            if active.swap(true, Ordering::SeqCst) {
                return Err("busy".into());
            }
            hit.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(4));
            active.store(false, Ordering::SeqCst);
            Ok(json!({"phase":"ready","generation":generation,
                "indexed":17,"through_id":17,"result":Answer::Count(9)}))
        });
        let reader = RemoteIndex::new(
            source,
            Profile::Official,
            generation.into(),
            Some(mock),
            Default::default(),
        )
        .unwrap();
        let barrier = Barrier::new(3);
        std::thread::scope(|threads| {
            let b = &barrier;
            for _ in 0..3 {
                let index = reader.clone();
                threads.spawn(move || {
                    b.wait();
                    for _ in 0..5 {
                        assert!(matches!(
                            index.query(&query(8), || false),
                            Ok(Answer::Count(9))
                        ))
                    }
                });
            }
        });
        let _held = reader.bridge.lock();
        assert!(matches!(
            reader.query(&query(9), || true),
            Err(Failure::Failed(_))
        ));
        assert_eq!(count.load(Ordering::Relaxed), 15);
    }

    #[test]
    fn agent_bound_result_must_name_precise_filter_window_operation_and_session() {
        let generation = "00112233445566778899aabbccddeeff";
        let source = SourceId {
            host: "fixture".into(),
            profile: "正式",
            profile_id: String::new(),
            generation: Some(generation.into()),
            started_ns: None,
            session: "observed".into(),
            interface: "lo".into(),
        };
        let original = query(8);
        let response = original.binding("observed", generation).unwrap();
        for (binding, strict, expected) in [
            (Some(response), true, true),
            (
                Some(query(9).binding("observed", generation).unwrap()),
                true,
                false,
            ),
            (
                Some(original.binding("other", generation).unwrap()),
                true,
                false,
            ),
            (
                Some(
                    Query {
                        operation: Op::Facets,
                        ..original.clone()
                    }
                    .binding("observed", generation)
                    .unwrap(),
                ),
                true,
                false,
            ),
            (
                Some(
                    Query {
                        window: Window {
                            expression: Some(QueryExpr::Protocol("UDP".into())),
                            ..original.window.clone()
                        },
                        ..original.clone()
                    }
                    .binding("observed", generation)
                    .unwrap(),
                ),
                true,
                false,
            ),
            (None, true, false),
            (None, false, true),
        ] {
            let mock: Bridge = Arc::new(move |_| {
                Ok(json!({"phase":"ready","generation":generation,
                "binding":binding,"indexed":17,"through_id":17,"result":Answer::Count(9)}))
            });
            let reader = RemoteIndex::new(
                source.clone(),
                Profile::Official,
                generation.into(),
                Some(mock),
                IndexFeatures {
                    binding: strict,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(
                matches!(reader.query(&original, || false), Ok(Answer::Count(9))),
                expected
            );
        }
    }
    #[test]
    fn older_host_cannot_silently_broaden_even_an_untagged_negated_rule() {
        let mut request = query(8);
        let expr = |vlan| {
            QueryExpr::Not(Box::new(QueryExpr::Any(vec![
                QueryExpr::Protocol("ARP".into()),
                QueryExpr::Flow(protocol_analyzer_core::TransportFlowKey {
                    vlan,
                    section: 0,
                    interface: 0,
                    protocol: protocol_analyzer_core::TransportProtocol::Tcp,
                    a: "192.0.2.1:443".parse().unwrap(),
                    b: "192.0.2.2:50000".parse().unwrap(),
                }),
            ])))
        };
        request.window.expression = Some(expr(None));
        assert!(!needs_link_domain(&request));
        request.window.expression = Some(expr(Some(Default::default())));
        assert!(needs_link_domain(&request));
        let generation = "00112233445566778899aabbccddeeff";
        let source = SourceId {
            host: "fixture".into(),
            profile: "正式",
            profile_id: String::new(),
            generation: Some(generation.into()),
            started_ns: None,
            session: "observed".into(),
            interface: "lo".into(),
        };
        let reader = RemoteIndex::new(
            source,
            Profile::Official,
            generation.into(),
            Some(Arc::new(|_| panic!("no query to legacy host"))),
            IndexFeatures::default(),
        )
        .unwrap();
        assert!(
            matches!(reader.query(&request,||false),Err(Failure::Failed(text)) if text.contains("VLAN"))
        );
    }

    #[test]
    fn reset_bridge_drops_cached_client_cleanly() {
        let generation = "00112233445566778899aabbccddeeff";
        let source = SourceId {
            host: "remote-host".into(),
            profile: "正式",
            profile_id: String::new(),
            generation: Some(generation.into()),
            started_ns: None,
            session: "test".into(),
            interface: "lo".into(),
        };
        let reader = RemoteIndex::new(
            source,
            Profile::Official,
            generation.into(),
            None,
            IndexFeatures::default(),
        )
        .unwrap();
        assert!(reader.bridge.lock().is_none());
        let client = Client::new("remote-host".into(), Profile::Official).unwrap();
        let epoch = reader.bridge_epoch.load(Ordering::Acquire);
        *reader.bridge.lock() = Some((epoch, client));
        assert!(reader.bridge.lock().is_some());
        reader.reset_bridge();
        assert!(reader.bridge.lock().is_none());
        reader.reset_bridge();
        assert!(reader.bridge.lock().is_none());
    }

    #[test]
    fn reset_bridge_is_non_blocking_while_locked_and_discards_stale_epoch_client() {
        use std::sync::OnceLock;

        let generation = "00112233445566778899aabbccddeeff";
        let source = SourceId {
            host: "remote-host".into(),
            profile: "正式",
            profile_id: String::new(),
            generation: Some(generation.into()),
            started_ns: None,
            session: "test".into(),
            interface: "lo".into(),
        };
        let observer = Arc::new(OnceLock::<RemoteIndex>::new());
        let view = Arc::downgrade(&observer);
        let reset_mid_rpc = Arc::new(AtomicBool::new(false));
        let trigger_mid_rpc = Arc::clone(&reset_mid_rpc);
        let mock: Bridge = Arc::new(move |_| {
            if trigger_mid_rpc.swap(false, Ordering::AcqRel) {
                let live = view.upgrade().unwrap();
                live.get().unwrap().reset_bridge();
            }
            Ok(json!({
                "phase": "ready",
                "generation": generation,
                "indexed": 17,
                "through_id": 17,
                "result": Answer::Count(9),
            }))
        });
        let reader = RemoteIndex::new(
            source,
            Profile::Official,
            generation.into(),
            Some(mock),
            IndexFeatures::default(),
        )
        .unwrap();
        assert!(observer.set(reader.clone()).is_ok());

        // 1. While another thread holds `bridge`, `reset_bridge()` must return immediately
        //    without waiting for the lock to be released, and bump `bridge_epoch`.
        let client = Client::new("remote-host".into(), Profile::Official).unwrap();
        let initial_epoch = reader.bridge_epoch.load(Ordering::Acquire);
        *reader.bridge.lock() = Some((initial_epoch, client));

        let (locked_tx, locked_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let holder = reader.clone();
        let handle = std::thread::spawn(move || {
            let _guard = holder.bridge.lock();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();

        reader.reset_bridge();
        assert_eq!(
            reader.bridge_epoch.load(Ordering::Acquire),
            initial_epoch + 1
        );
        // Only now release the background lock — if `reset_bridge()` had blocked,
        // this test would have deadlocked before reaching `release_tx.send(())`.
        release_tx.send(()).unwrap();
        handle.join().unwrap();

        // The stale client from `initial_epoch` is still sitting in the slot until the next
        // worker acquires it, and must be discarded on epoch mismatch.
        assert!(reader
            .bridge
            .lock()
            .as_ref()
            .is_some_and(|(e, _)| *e == initial_epoch));
        assert!(matches!(
            reader.query(&query(8), || false),
            Ok(Answer::Count(9))
        ));
        assert!(
            reader.bridge.lock().is_none(),
            "stale-epoch client must be discarded before reuse"
        );

        // 2. If `reset_bridge()` arrives mid-RPC while the worker holds `bridge`,
        //    the worker must NOT re-cache the pre-reset client after `call_rpc` returns.
        let epoch_before = reader.bridge_epoch.load(Ordering::Acquire);
        let client2 = Client::new("remote-host".into(), Profile::Official).unwrap();
        *reader.bridge.lock() = Some((epoch_before, client2));
        reset_mid_rpc.store(true, Ordering::Release);
        assert!(matches!(
            reader.query(&query(8), || false),
            Ok(Answer::Count(9))
        ));
        assert_eq!(
            reader.bridge_epoch.load(Ordering::Acquire),
            epoch_before + 1
        );
        assert!(
            reader.bridge.lock().is_none(),
            "mid-RPC reset_bridge must drop the old client instead of caching it"
        );
    }
}
