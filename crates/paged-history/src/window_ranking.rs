//! Partial-window ranking for packet/byte order. Aggregate both axes and
//! protocol totals in one scan. Keep just bounded counts, never frame IDs or
//! payloads beyond the single example. Other orders and high-cardinality
//! windows use the general SQL path, without truncating the graph.
use super::{Count, Projection, Rank, Result, Summary};
use crate::sqlite::{Db, Query as Statement};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap},
    sync::atomic::{AtomicBool, Ordering},
};

/// At most two maps of 4,096 small entries. The 256-bin series are built
/// later, only for the visible cards. This is a cost limit, not a result cap.
pub(super) const MAX_PER_SIDE: usize = 4096;

pub(super) struct Entry {
    pub id: i64,
    pub count: Count,
    pub pairs: Option<u64>,
}

pub(super) enum Rows<'a> {
    Buffered(std::vec::IntoIter<Entry>),
    Database(Statement<'a>),
}

impl Rows<'_> {
    pub fn next(&mut self) -> Result<Option<Entry>> {
        let sql = match self {
            Self::Buffered(rows) => return Ok(rows.next()),
            Self::Database(sql) => sql,
        };
        let Some(row) = sql.next()? else {
            return Ok(None);
        };
        Ok(Some(Entry {
            id: row.int(0)?,
            count: Count {
                frames: row.int(1)? as u64,
                bytes: row.int(2)? as u64,
                hits: row.int(3)? as u64,
                hit_bytes: row.int(4)? as u64,
                truncated: row.int(5)? as u64,
                example: row.int(6)? as u64 + 1,
            },
            pairs: row.int_or_none(7).map(|v| v as u64),
        }))
    }
}

/// Return None *before* publishing anything if this window belongs on the
/// external SQL path. All reads, including fallback, share one snapshot.
pub(super) fn collect(
    db: &Db,
    base: &Projection,
    rank: Rank,
    limit: usize,
    cancel: &AtomicBool,
    out: &mut Summary,
) -> Result<Option<[Vec<Entry>; 2]>> {
    if !matches!(rank, Rank::Packets | Rank::Bytes) || limit == 0 {
        return Ok(None);
    }
    let mut rows = db.prepare(&format!(
        "SELECT a,b,fid,n,cut,dir,proto,matched FROM ({})",
        base.sql
    ))?;
    rows.bind(&base.bindings())?;
    let mut axes: [HashMap<i64, Count>; 2] = Default::default();
    let mut protocols = BTreeMap::new();
    let mut totals = Summary::default();
    let mut last = String::new();
    while let Some(row) = rows.next()? {
        if cancel.load(Ordering::Relaxed) {
            return Err("query cancelled".into());
        }
        let (Some(a), Some(b)) = (row.int_or_none(0), row.int_or_none(1)) else {
            totals.unpaired += 1;
            continue;
        };
        let id = row.int(2)? as u64 + 1;
        let bytes = row.int(3)? as u64;
        let cut = row.int(4)? != 0;
        let hit = row.int(7)? != 0;
        let name = row.text_or_none(6)?.ok_or("missing protocol")?;
        if last != name || protocols.is_empty() {
            // The protocol dictionary in the database uses SQLite NOCASE.
            protocols
                .entry(name.to_ascii_uppercase())
                .or_insert_with(|| name.clone());
            last = name;
        }
        totals.frames += 1;
        totals.unknown_direction += u64::from(row.int(5)? < 2);
        for (axis, key) in axes.iter_mut().zip([a, b]) {
            let c = axis.entry(key).or_default();
            // MIN(matched id), or MIN(id) without hits. Scan order may be
            // capture time, arrival order, or an address posting index.
            let same_class = (c.hits != 0) == hit;
            c.add(id, bytes, hit, cut);
            if same_class {
                c.example = c.example.min(id);
            }
            // A near-unique prefix predicts a fan-out-heavy window. Go
            // straight to the spillable scan instead of filling both maps.
            if axis.len() > limit || (totals.frames == 256 && axis.len() > 224) {
                return Ok(None);
            }
        }
    }
    totals.protocols = protocols.into_values().collect();
    *out = totals;
    Ok(Some(axes.map(|map| {
        let mut nodes: Vec<_> = map
            .into_iter()
            .map(|(id, count)| Entry {
                id,
                count,
                pairs: None,
            })
            .collect();
        nodes.sort_unstable_by_key(|entry| {
            let count = &entry.count;
            let key = if rank == Rank::Bytes {
                (count.bytes, count.frames)
            } else {
                (count.frames, count.bytes)
            };
            (Reverse(key), entry.id)
        });
        nodes
    })))
}
