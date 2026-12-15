//! Direct inserts serve live readers and small dictionaries. For high-cardinality
//! offline recordings, use an append-only TEMP table and a single ordered merge.
//! The persistent format and the addresses attached to each frame are unchanged.
use super::{Db, PostingEntry, Result, Value};
use crate::import::{ImportControl, ImportPhase};

// A few thousand distinct leaves can be rewritten in each batch and again in
// every WAL commit. Below that scale the direct path avoids an external sort.
const DIRECT_ADDRESSES: i64 = 4096;

pub(super) fn prepare_import(db: &Db) -> Result<()> {
    db.exec(
        "CREATE TEMP TABLE pending_endpoints(section INTEGER, addr_id INTEGER,
             ns INTEGER, id INTEGER, sides INTEGER);
         PRAGMA temp.cache_size=-2048;
         PRAGMA temp.cache_spill=256;",
    )
}

pub(super) fn append(
    db: &Db,
    entries: &mut [PostingEntry],
    live: bool,
    next_address: i64,
) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut insert = if live || next_address <= DIRECT_ADDRESSES {
        entries.sort_unstable();
        db.prepare("INSERT INTO endpoint_postings VALUES(?,?,?,?,?)")?
    } else {
        // The temp write participates in the frame batch transaction.
        db.prepare("INSERT INTO temp.pending_endpoints VALUES(?,?,?,?,?)")?
    };
    for e in entries {
        insert.execute(&[
            Value::Int(e.section.into()),
            Value::Int(e.addr_id),
            Value::Int(e.ns),
            Value::Int(e.frame_id),
            Value::Int(i64::from(e.sides)),
        ])?;
    }
    Ok(())
}

pub(super) fn flush(db: &Db, progress: &ImportControl) -> Result<()> {
    // Clearing the spool in the same transaction makes a failed seal retryable.
    // Live, active and disposable window writers never enter this path.
    progress.run(db, ImportPhase::Addresses, || {
        db.transaction(true, || {
            db.exec(
                "INSERT INTO endpoint_postings(section,addr_id,ns,id,sides)
                 SELECT section,addr_id,ns,id,sides FROM temp.pending_endpoints
                 ORDER BY section,addr_id,ns,id;
                 DELETE FROM temp.pending_endpoints;",
            )
        })
    })
}
