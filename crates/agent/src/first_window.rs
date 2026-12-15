//! Answer a narrow first question without importing hours of unrelated frames.
//!
//! A stopped recording has an immutable generation, a receipt and stamps for
//! *all* of its segments. Scan every fixed-size index page once, retaining
//! exact timestamp envelopes, not individual frame metadata. A page cannot
//! be skipped merely because its neighbours were earlier or later.
//!
//! There is at most one disposable window. It is dropped before prefix
//! indexing starts and is never published as a complete history.
use super::*;
#[path = "first_overview.rs"]
mod overview;
use protocol_analyzer_paged_history::investigation::{Operation, FLOW_ROWS};
use protocol_analyzer_paged_history::workbench::PacketEdge;
use std::ops::Range;

const PAGE: u64 = 256;
const MAX_PAGES: usize = 65536;
const MAX_FRAMES: u64 = 32768;
const MAX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_SCRATCH: u64 = 32 * 1024 * 1024;

struct Envelope {
    min: u64,
    max: u64,
    bytes: u64,
}

#[derive(Default)]
pub(super) struct Cold {
    pages: Vec<Envelope>,
    overview: overview::Overview,
    active: Option<Slice>,
}

struct Slice {
    ordinals: Range<u64>,
    folder: Scratch,
}

impl Cold {
    pub(super) fn release_slice(&mut self) {
        self.active = None;
    }

    fn directory(&mut self, reader: &Reader, frames: u64) -> Result<(), RpcError> {
        if !self.pages.is_empty() {
            return Ok(());
        }
        let mut pages = Vec::with_capacity(frames.div_ceil(PAGE) as usize);
        let mut page = IndexPage::new();
        for first in (0..frames).step_by(PAGE as usize) {
            reader.index_page(first, PAGE as usize, &mut page)?;
            let (min, max) = page
                .bounds()
                .ok_or_else(|| query_error("short time index"))?;
            let bytes = page.iter().map(|r| u64::from(r.captured_len)).sum();
            pages.push(Envelope { min, max, bytes });
        }
        self.pages = pages;
        Ok(())
    }

    fn candidates(&self, request: &Request) -> Option<Range<u64>> {
        let through = request.through_id;
        let mut from = request.window.from;
        let mut to = request.window.to;
        use Operation::*;
        // The packet table is ordered by arrival ID. If the predicate is
        // empty and the entire time range is covered, one page holds the
        // requested 64 rows plus the look-ahead row. Older and newer cursors
        // use public, one-based IDs. Even at EOF, use a real matching source
        // and let the row query apply the cursor to it.
        if request.window.expression.is_none()
            && matches!(request.operation, Rows { .. } | Adjacent { .. })
            && self
                .pages
                .iter()
                .all(|p| i128::from(p.min) >= from && i128::from(p.max) < to)
        {
            let end = match request.operation {
                Rows { before: None } => through,
                Rows { before: Some(id) }
                | Adjacent {
                    edge: PacketEdge::Older(id),
                } => id.checked_sub(1)?.max(1).min(through),
                Adjacent {
                    edge: PacketEdge::Newer(id),
                } => return Some(id.min(through - 1)..through.min(id.checked_add(PAGE)?)),
                _ => unreachable!(),
            };
            return Some(end.saturating_sub(PAGE)..end);
        }
        match &request.operation {
            Review(_) => return None,
            Flow { packet_id } => {
                // Try the anchor page and four pages on either side. Prove
                // completeness in event time *after* doing the ordinary query.
                let page = (packet_id.checked_sub(1)? / PAGE) as usize;
                let lo = page.saturating_sub(4);
                let end = (page + 5).min(through.div_ceil(PAGE) as usize);
                if self.pages[lo..end].iter().map(|p| p.bytes).sum::<u64>() > MAX_BYTES {
                    return None;
                }
                return Some(lo as u64 * PAGE..(end as u64 * PAGE).min(through));
            }
            Frame { packet_id } => return Some(packet_id.checked_sub(1)?..*packet_id),
            Map(view) => {
                // Trends may extend beyond the accounting window.
                from = from.min(view.interval.0).min(*view.edges_ns.first()?);
                to = to.max(view.interval.1).max(*view.edges_ns.last()?);
            }
            Compare(view) => {
                for (left, right) in view.periods {
                    from = from.min(left);
                    to = to.max(right);
                }
            }
            Rows { .. }
            | Adjacent { .. }
            | Count { .. }
            | Facets
            | Buckets { .. }
            | Analytics
            | Step { .. }
            | Replay { .. }
            | Lanes(_)
            | Export { .. } => {}
        }
        let mut lo = None;
        let mut hi = 0;
        for (i, p) in self
            .pages
            .iter()
            .enumerate()
            .take(through.div_ceil(PAGE) as usize)
        {
            if i128::from(p.max) >= from && i128::from(p.min) < to {
                lo.get_or_insert(i);
                hi = i;
            }
        }
        let Some(lo) = lo else {
            // The complete directory proves the answer is empty. Pass one
            // actual non-matching frame through the same SQL query engine.
            return Some(through.checked_sub(1)?..through);
        };
        let range = lo as u64 * PAGE..through.min((hi as u64 + 1) * PAGE);
        if range.end - range.start > MAX_FRAMES
            || self.pages[lo..=hi].iter().map(|p| p.bytes).sum::<u64>() > MAX_BYTES
        {
            return None;
        }
        Some(range)
    }

    /// The history reader fills half its page on each side of the anchor,
    /// using the other side for any vacant slots. Test every skipped page,
    /// including late arrivals. A full page near EOF is insufficient if even
    /// one omitted record could change its balance. Ties use capture order.
    fn flow_complete(
        &self,
        through: u64,
        range: Range<u64>,
        id: u64,
        rows: &[protocol_analyzer_paged_history::workbench::ListRow],
    ) -> bool {
        if rows.len() != FLOW_ROWS {
            return false;
        }
        let Some(at) = rows
            .iter()
            .position(|r| u64::try_from(r.id).ok() == id.checked_sub(1))
        else {
            return false;
        };
        let first = &rows[0];
        let last = &rows[rows.len() - 1];
        let (Some(min), Some(max)) = (first.timestamp_ns, last.timestamp_ns) else {
            return false;
        };
        let allow_earlier = at >= FLOW_ROWS / 2;
        let allow_later = at <= FLOW_ROWS / 2;
        self.pages
            .iter()
            .take(through.div_ceil(PAGE) as usize)
            .enumerate()
            .all(|(i, p)| {
                let lo = i as u64 * PAGE;
                let hi = (lo + PAGE).min(through);
                (lo >= range.start && hi <= range.end)
                    || (allow_earlier && (i128::from(p.max), (hi - 1) as i64) < (min, first.id))
                    || (allow_later && (i128::from(p.min), lo as i64) > (max, last.id))
            })
    }

    pub(super) fn try_window(
        &mut self,
        root: &Path,
        path: &Path,
        session: &Session,
        request: &Request,
        limit: u64,
    ) -> Result<Option<Value>, RpcError> {
        let n = session.packets;
        let through = request.through_id;
        if n < MAX_FRAMES * 2
            || n.div_ceil(PAGE) > MAX_PAGES as u64
            || limit < MAX_SCRATCH * 2
            || through <= MAX_FRAMES
            || matches!(request.operation, Operation::Review(_))
        {
            return Ok(None);
        }
        let mut reader = Reader::open_with_linktype(path, n, session.linktype)?;
        self.directory(&reader, n)?;
        let Some(range) = self.candidates(request) else {
            return self
                .overview
                .answer(&mut reader, request, session, &self.pages);
        };
        if !self
            .active
            .as_ref()
            .is_some_and(|s| s.ordinals.start <= range.start && s.ordinals.end >= range.end)
        {
            self.active = None;
            let (folder, mut writer) = Scratch::create(root, MAX_SCRATCH, Some(range.start))?;
            let mut cursor = range.start;
            ingest(
                &mut reader,
                &mut writer,
                &mut Segments::default(),
                session.linktype,
                &mut cursor,
                range.end,
                None,
            )?;
            drop(writer);
            self.active = Some(Slice {
                ordinals: range,
                folder,
            });
        }
        let slice = self.active.as_ref().unwrap();
        let start = slice.ordinals.start;
        let end = slice.ordinals.end.min(through);
        let reader = RefCell::new(reader);
        let history = LocalHistory::external_window(&slice.folder.path, end, move |id| {
            if !(start..end).contains(&id) {
                return Err("frame outside the materialized range".into());
            }
            let raw = reader.borrow_mut().packet(id)?;
            if raw.id != id {
                return Err("recording item changed".into());
            }
            Ok(raw.data)
        })
        .map_err(query_error)?;
        let result = request
            .execute(&history, &AtomicBool::new(false))
            .map_err(query_error)?;
        if let (Operation::Flow { packet_id }, Response::Flow(rows)) = (&request.operation, &result)
        {
            if !self.flow_complete(through, start..end, *packet_id, rows) {
                return Ok(None);
            }
        }
        // The entire prefix was covered by the time directory. Report the
        // actual decoded range independently from the wire coverage cursor.
        Ok(Some(
            json!({"phase":"ready","through_id":through,"indexed":through,
            "decoded_ordinals":[start,end],"result":result}),
        ))
    }
}
