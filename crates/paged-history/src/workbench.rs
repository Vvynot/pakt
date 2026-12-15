use crate::{
    active::CommittedPrefix,
    cache::{self, CacheOutcome, CachePolicy},
    history::{Cursor, Filter, History, Order, QueryFilter, Scope, Snapshot},
    import,
    sqlite::Result,
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub use crate::history::{
    BandwidthBin, Detail, EndpointSummaryRow, Fact, Inventory, ListRow, PagedDiagnostics,
    PortSummaryRow, ProcessSummaryRow, QueryExpr, Side,
};

#[derive(Clone, Debug, PartialEq, Eq,serde::Serialize,serde::Deserialize)]
pub struct ProtocolBin {
    pub start_ns: i128,
    pub counts: BTreeMap<String, u64>,
    /// Original lengths reported by the capture, not the snaplen-clipped buffer.
    pub wire_bytes: BTreeMap<String, u64>,
}

#[derive(Debug,serde::Serialize,serde::Deserialize)]
pub struct PacketPage {
    pub rows: Vec<ListRow>,
    pub next_before: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq,serde::Serialize,serde::Deserialize)]
pub enum PacketEdge {
    Older(u64),
    Newer(u64),
}

#[derive(Debug,serde::Serialize,serde::Deserialize)]
pub struct AdjacentPage {
    pub rows: Vec<ListRow>,
    pub more: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq,serde::Serialize,serde::Deserialize)]
pub struct SectionBounds {
    pub section: u32,
    pub first_ns: u64,
    pub last_ns: u64,
    pub frames: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Catalog {
    pub is_pcapng: bool,
    pub sections: Vec<SectionBounds>,
    pub frames: u64,
    pub has_process_or_direction: bool,
}

#[derive(Debug)]
pub struct PagingUnavailable(pub &'static str);

impl std::fmt::Display for PagingUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for PagingUnavailable {}

#[derive(Clone, Copy)]
pub struct Query<'a> {
    pub section: u32,
    pub from: i128,
    pub to: i128,
    pub filter: Predicate<'a>,
}

#[derive(Clone, Copy)]
pub enum Predicate<'a> {
    Protocol(Option<&'a str>),
    Expression(&'a QueryExpr),
}

impl<'a> Query<'a> {
    pub(crate) fn scope(&self) -> Scope {
        Scope::Timed {
            section: self.section,
            from: self.from,
            to: self.to,
        }
    }

    pub(crate) fn filter(&self) -> QueryFilter<'a> {
        match self.filter {
            Predicate::Protocol(protocol) => QueryFilter::Basic(Filter {
                protocol,
                endpoint: None,
            }),
            Predicate::Expression(expression) => QueryFilter::Expression(expression),
        }
    }
}

struct ScratchGuard(PathBuf);

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        let _ = cache::remove_store(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub struct OpenCachedResult {
    pub history: LocalHistory,
    pub outcome: CacheOutcome,
    pub store_dir: PathBuf,
}

/// Viewport history handle owned by the desktop's worker thread.
/// In-process generation of an external, append-only segment store. Created
/// by the owner, never parsed from an SSH reply or a path supplied by a peer.
#[derive(Clone, Default)]
pub struct ExternalRecording(std::sync::Arc<()>);

#[derive(Clone)]
pub(crate) enum RecordingIdentity {
    Sealed(crate::recording::Identity),
    Active(CommittedPrefix),
    External(ExternalRecording),
}
impl PartialEq for RecordingIdentity {
    fn eq(&self,other:&Self)->bool{
        match (self,other) {
            (Self::Sealed(a),Self::Sealed(b))=>a==b,
            (Self::Active(a),Self::Active(b))=>a.is_same_recording(b),
            (Self::External(a),Self::External(b))=>std::sync::Arc::ptr_eq(&a.0,&b.0),
            _=>false,
        }
    }
}

pub struct LocalHistory {
    external: Option<ExternalRecording>,
    history: History,
    active: Option<CommittedPrefix>,
    _scratch: Option<ScratchGuard>,
}

pub fn import_capture(input: &Path, directory: &Path) -> Result<()> {
    import::capture_offsets(input, directory)?;
    Ok(())
}

impl LocalHistory {
    /// Read only a proved range in a stopped external recording. Callers
    /// must cover the complete time/ordinal envelope of every operation.
    #[cfg(unix)]
    pub fn external_window(directory:&Path, end:u64, read:impl Fn(u64)->Result<Vec<u8>>+Send+'static)->Result<Self>{
        let mut history=History::open(directory)?;
        history.bind_window(end,Box::new(read))?;
        Ok(Self {history,external:Some(ExternalRecording::default()),active:None,_scratch:None})
    }
    /// Open a metadata-only recording. The supplied callback receives a
    /// zero-based ordinal and must read from the corresponding pinned store.
    pub fn external(directory:&Path,frames:u64,read:impl Fn(u64)->Result<Vec<u8>>+Send+'static)->Result<Self>{
        Self::external_snapshot(directory,ExternalRecording::default(),frames,read)
    }
    pub fn external_snapshot(directory:&Path,id:ExternalRecording,frames:u64,read:impl Fn(u64)->Result<Vec<u8>>+Send+'static)->Result<Self>{
        let mut history=History::open(directory)?;
        history.bind_external(frames,Box::new(read))?;
        Ok(Self {history,external:Some(id),active:None,_scratch:None})
    }
    pub(crate) fn identity(&self,sealed:Option<crate::recording::Identity>)->Result<RecordingIdentity>{
        if let Some(external)=&self.external{return Ok(RecordingIdentity::External(external.clone()))}
        if let Some(active)=&self.active{return Ok(RecordingIdentity::Active(active.clone()))}
        sealed.map(RecordingIdentity::Sealed)
            .ok_or_else(||"recording identity unavailable".into())
    }
    pub fn open(directory: &Path) -> Result<Self> {
        let history = History::open(directory)?;
        if !history.is_canonical() {
            return Err("the workbench requires a sealed canonical recording".into());
        }
        Ok(Self {
            history,
            external: None,
            active: None,
            _scratch: None,
        })
    }

    /// Open `input` via the persistent bounded cache under `cache_root` when
    /// available, automatically falling back to a private scratch directory
    /// cleaned up on `Drop` if `cache_root` is `None` or unavailable.
    pub fn open_or_import_cached(
        input: &Path,
        cache_root: Option<&Path>,
        policy: CachePolicy,
    ) -> Result<OpenCachedResult> {
        Self::open_with_progress(input, cache_root, policy, &import::ImportControl::default())
    }

    pub fn open_with_progress(
        input: &Path,
        cache_root: Option<&Path>,
        policy: CachePolicy,
        progress: &import::ImportControl,
    ) -> Result<OpenCachedResult> {
        progress.check()?;
        if let Some(root) = cache_root {
            if let Ok(opened) = cache::open_with_progress(input, root, policy, progress) {
                progress.check()?;
                return Ok(OpenCachedResult {
                    history: Self {
                        history: opened.history,
                        external: None,
                        active: None,
                        _scratch: None,
                    },
                    outcome: opened.outcome,
                    store_dir: opened.store_dir,
                });
            }
        }

        // Scratch fallback when persistent cache is disabled or unavailable.
        // A cancellation must never restart the same import in scratch.
        progress.check()?;
        static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);
        let scratch_dir = std::env::temp_dir().join(format!(
            "pa-paged-history-scratch-{}-{}",
            std::process::id(),
            SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        if let Err(err) = import::capture_offsets_with_progress(input, &scratch_dir, progress) {
            let _ = fs::remove_dir_all(&scratch_dir);
            return Err(err);
        }
        let history = match History::open(&scratch_dir) {
            Ok(h) => h,
            Err(err) => {
                let _ = fs::remove_dir_all(&scratch_dir);
                return Err(err);
            }
        };
        Ok(OpenCachedResult {
            history: Self {
                history,
                external: None,
                active: None,
                _scratch: Some(ScratchGuard(scratch_dir.clone())),
            },
            outcome: CacheOutcome::ScratchFallback,
            store_dir: scratch_dir,
        })
    }

    pub fn open_active(prefix: CommittedPrefix) -> Result<Self> {
        let history = History::open(&prefix.files.index)?;
        history.active_snapshot(&prefix.files.raw, prefix.frames, prefix.bytes, |_| Ok(()))?;
        Ok(Self {
            history,
            external: None,
            active: Some(prefix),
            _scratch: None,
        })
    }

    pub fn pin_active(&mut self, prefix: CommittedPrefix) -> Result<()> {
        if !self
            .active
            .as_ref()
            .is_some_and(|old| old.is_same_recording(&prefix))
        {
            return Err("cannot bind a prefix from another active capture".into());
        }
        self.active = Some(prefix);
        Ok(())
    }

    pub fn interruptible<T>(
        &self,
        cancelled: &std::sync::atomic::AtomicBool,
        run: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.history.interruptible(cancelled, run)
    }

    pub(crate) fn snapshot<T>(&self, op: impl FnOnce(&Snapshot<'_>) -> Result<T>) -> Result<T> {
        if let Some(prefix) = &self.active {
            self.history
                .active_snapshot(&prefix.files.raw, prefix.frames, prefix.bytes, op)
        } else {
            self.history.snapshot(op)
        }
    }

    pub fn inventory(&self) -> Result<Inventory> {
        self.snapshot(|snapshot| snapshot.inventory())
    }

    pub fn catalog(&self) -> Result<Catalog> {
        if let Some(prefix) = &self.active {
            let has_process_or_direction =
                self.snapshot(|snapshot| snapshot.has_process_or_direction())?;
            return Ok(Catalog {
                is_pcapng: true,
                sections: prefix.sections().to_vec(),
                frames: prefix.frames(),
                has_process_or_direction,
            });
        }
        self.snapshot(|snapshot| {
            let inventory = snapshot.inventory()?;
            let has_process_or_direction = snapshot.has_process_or_direction()?;
            let sections = if inventory.format == "pcap" {
                let (first, last) = snapshot
                    .time_bounds(0)?
                    .ok_or(PagingUnavailable("录制没有可显示的时间范围"))?;
                vec![(0, inventory.frames, Some(first), Some(last))]
            } else {
                snapshot.sections()?
            };
            if sections.is_empty() {
                return Err(PagingUnavailable("录制没有可显示的报文").into());
            }
            let sections = sections
                .into_iter()
                .map(|(section, frames, first, last)| -> Result<SectionBounds> {
                    let (Some(first), Some(last)) = (first, last) else {
                        return Err(PagingUnavailable("录制含没有时间戳的报文").into());
                    };
                    let (Ok(first_ns), Ok(last_ns)) = (u64::try_from(first), u64::try_from(last))
                    else {
                        return Err(PagingUnavailable("录制时标超出分页工作台可表达范围").into());
                    };
                    Ok(SectionBounds {
                        section,
                        frames,
                        first_ns,
                        last_ns,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(Catalog {
                is_pcapng: inventory.format == "pcapng",
                frames: inventory.frames,
                sections,
                has_process_or_direction,
            })
        })
    }

    pub fn copy_original(&self, output: &mut impl std::io::Write) -> Result<()> {
        if let Some(prefix) = &self.active {
            prefix.copy_original(output)
        } else {
            self.history.copy_original(output)
        }
    }

    pub fn protocol_buckets(
        &self,
        query: Query<'_>,
        width: i128,
        cancelled: impl Fn() -> bool,
    ) -> Result<Vec<ProtocolBin>> {
        self.snapshot(|snapshot| match query.filter {
            Predicate::Protocol(protocol) => snapshot.fixed_protocol_buckets(
                query.section,
                query.from,
                query.to,
                width,
                protocol,
                cancelled,
            ),
            Predicate::Expression(expression) => snapshot.fixed_protocol_buckets_expression(
                query.section,
                query.from,
                query.to,
                width,
                expression,
                cancelled,
            ),
        })
    }

    pub fn count(&self, query: Query<'_>, through: Option<(i128, u64)>) -> Result<u64> {
        let through = through
            .map(|(time, id)| -> Result<_> { Ok((time, id_from_public(id)?)) })
            .transpose()?;
        self.snapshot(|snapshot| {
            snapshot.count_range(query.section, query.from, query.to, query.filter(), through)
        })
    }

    /// Count frames matching `query` (accelerated via `time_grid` when eligible).
    pub fn count_matching(&self, query: Query<'_>) -> Result<u64> {
        self.count(query, None)
    }

    /// Return `(protocol, frame_count, total_bytes)` facets sorted by
    /// `frame_count DESC, protocol ASC` (accelerated via `time_grid` when eligible).
    pub fn protocol_facets(&self, query: Query<'_>) -> Result<Vec<(String, u64, u64)>> {
        self.snapshot(|snapshot| {
            snapshot.protocol_facets(query.section, query.from, query.to, query.filter())
        })
    }

    /// Return per-process frame and byte counts grouped by effective-or-primary
    /// process identity, sorted by `frames DESC, bytes DESC`, capped at `limit`.
    pub fn process_summary(
        &self,
        query: Query<'_>,
        limit: usize,
    ) -> Result<Vec<ProcessSummaryRow>> {
        self.snapshot(|snapshot| {
            snapshot.process_summary(query.section, query.from, query.to, query.filter(), limit)
        })
    }

    /// Return top endpoint talkers (IPv4/IPv6/MAC) matching `query`, sorted by
    /// `bytes DESC, frames DESC`, capped at `limit`.
    pub fn top_endpoints(&self, query: Query<'_>, limit: usize) -> Result<Vec<EndpointSummaryRow>> {
        self.snapshot(|snapshot| {
            snapshot.top_endpoints(query.section, query.from, query.to, query.filter(), limit)
        })
    }

    /// Return top transport ports matching `query`, deduplicated per frame when
    /// `src_port == dst_port`, sorted by `frames DESC, bytes DESC, port ASC`, capped at `limit`.
    pub fn top_ports(&self, query: Query<'_>, limit: usize) -> Result<Vec<PortSummaryRow>> {
        self.snapshot(|snapshot| {
            snapshot.top_ports(query.section, query.from, query.to, query.filter(), limit)
        })
    }

    /// Return fixed-width bandwidth bins (`frames`, `bytes`) matching `query`,
    /// accelerated via `time_grid` when eligible.
    pub fn bandwidth_buckets(
        &self,
        query: Query<'_>,
        width_ns: i128,
        cancelled: impl Fn() -> bool,
    ) -> Result<Vec<BandwidthBin>> {
        self.snapshot(|snapshot| {
            snapshot.bandwidth_buckets(
                query.section,
                query.from,
                query.to,
                width_ns,
                query.filter(),
                cancelled,
            )
        })
    }

    /// Return exact truncated/malformed counts plus a bounded checksum verification
    /// sample over up to `sample_limit` matching frames.
    pub fn diagnostics_summary(
        &self,
        query: Query<'_>,
        sample_limit: usize,
    ) -> Result<PagedDiagnostics> {
        self.snapshot(|snapshot| {
            snapshot.diagnostics_summary(
                query.section,
                query.from,
                query.to,
                query.filter(),
                sample_limit,
            )
        })
    }

    /// Return up to `limit` bidirectional same-flow frames (matching section,
    /// interface, VLAN stack, protocol, IP endpoints, and ports) in time/ID
    /// order, centred on the supplied frame with spare slots used at either end.
    pub fn flow_neighbors(&self, one_based_id: u64, limit: usize) -> Result<Vec<ListRow>> {
        let target_id = id_from_public(one_based_id)?;
        self.snapshot(|snapshot| snapshot.flow_neighbors(target_id, limit))
    }

    /// Stream all frames matching `query` into a lossless PCAPNG stream using
    /// bounded memory, returning the exact exported frame count.
    pub fn export_matching_pcapng(
        &self,
        query: Query<'_>,
        output: &mut impl std::io::Write,
    ) -> Result<u64> {
        self.snapshot(|snapshot| {
            snapshot.export_matching_pcapng(
                query.section,
                query.from,
                query.to,
                query.filter(),
                output,
            )
        })
    }

    pub fn packets(&self, query: Query<'_>, before: Option<u64>) -> Result<PacketPage> {
        let cursor = before
            .map(|id| -> Result<Cursor> {
                Ok(Cursor {
                    id: id_from_public(id)?,
                    time: None,
                })
            })
            .transpose()?;
        self.snapshot(|snapshot| {
            let page =
                snapshot.page_with_filter(query.scope(), query.filter(), Order::Newest, cursor)?;
            Ok(PacketPage {
                rows: page.rows,
                next_before: page.next.map(|cursor| cursor.id as u64 + 1),
            })
        })
    }

    pub fn adjacent_packets(&self, query: Query<'_>, edge: PacketEdge) -> Result<AdjacentPage> {
        let (id, order) = match edge {
            PacketEdge::Older(id) => (id, Order::Newest),
            PacketEdge::Newer(id) => (id, Order::Arrival),
        };
        let cursor = Cursor {
            id: id_from_public(id)?,
            time: None,
        };
        self.snapshot(|snapshot| {
            let mut page =
                snapshot.page_with_filter(query.scope(), query.filter(), order, Some(cursor))?;
            if matches!(edge, PacketEdge::Newer(_)) {
                page.rows.reverse();
            }
            Ok(AdjacentPage {
                rows: page.rows,
                more: page.next.is_some(),
            })
        })
    }

    pub fn step(
        &self,
        query: Query<'_>,
        playhead: i128,
        cursor: Option<(i128, u64)>,
        forward: bool,
    ) -> Result<Option<(i128, u64)>> {
        let cursor = cursor
            .map(|(time, id)| -> Result<_> {
                Ok(Cursor {
                    id: id_from_public(id)?,
                    time: Some(time),
                })
            })
            .transpose()?;
        self.snapshot(|snapshot| {
            let next = snapshot.step_with_filter(
                query.scope(),
                query.filter(),
                playhead,
                cursor,
                forward,
            )?;
            next.map(|next| {
                Ok((
                    next.time.ok_or("stepped frame has no time")?,
                    u64::try_from(next.id)? + 1,
                ))
            })
            .transpose()
        })
    }

    pub fn replay_packets(
        &self,
        query: Query<'_>,
        through: Option<(i128, u64)>,
    ) -> Result<Vec<ListRow>> {
        // The one-based through ID is the exclusive zero-based successor.
        let cursor = through
            .map(|(time, id)| -> Result<_> {
                Ok(Cursor {
                    id: i64::try_from(id)?,
                    time: Some(time),
                })
            })
            .transpose()?;
        self.snapshot(|snapshot| {
            let mut page = snapshot.page_with_filter(
                query.scope(),
                query.filter(),
                Order::LatestTime,
                cursor,
            )?;
            page.rows.reverse();
            Ok(page.rows)
        })
    }

    pub fn detail(&self, one_based_id: u64) -> Result<Detail> {
        self.snapshot(|snapshot| snapshot.detail(id_from_public(one_based_id)?))?
            .ok_or_else(|| "frame falls outside the visible recording".into())
    }
}

fn id_from_public(id: u64) -> Result<i64> {
    Ok(i64::try_from(
        id.checked_sub(1).ok_or("invalid frame number")?,
    )?)
}
