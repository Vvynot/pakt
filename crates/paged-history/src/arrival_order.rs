//! A clock is only a substitute for arrival order when the recording proves it.
//! One row per section, updated atomically with the packets. Unordered sources,
//! old indexes and unrepresentable times keep the arrival-key probe and fallback.
use super::{Db, Result, Value, UNTIMED_NS};
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct Batch(HashMap<u32, Range>);

struct Range {
    first: i64,
    last: i64,
    ordered: bool,
}

impl Batch {
    pub(super) fn observe(&mut self, section: u32, ns: i64, exact: bool) {
        if ns == UNTIMED_NS {
            return;
        }
        let bounds = self.0.entry(section).or_insert(Range {
            first: ns,
            last: ns,
            ordered: true,
        });
        bounds.ordered &= exact && ns >= bounds.last;
        bounds.last = ns;
    }

    pub(super) fn commit(self, db: &Db) -> Result<()> {
        if self.0.is_empty() {
            return Ok(());
        }
        let mut insert = db.prepare(
            "INSERT INTO arrival_order(section,last_ns,ordered) VALUES(?,?,?)
             ON CONFLICT(section) DO UPDATE SET
             ordered=ordered AND excluded.ordered AND last_ns<=?,last_ns=excluded.last_ns",
        )?;
        for (section, range) in self.0 {
            insert.execute(&[
                Value::Int(section.into()),
                Value::Int(range.last),
                Value::Int(i64::from(range.ordered)),
                Value::Int(range.first),
            ])?;
        }
        Ok(())
    }
}

/// Schema 5 indexes created by older releases remain readable without an upgrade.
pub(super) fn ordered(db: &Db, section: u32) -> Result<bool> {
    if db
        .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='arrival_order'")?
        .next()?
        .is_none()
    {
        return Ok(false);
    }
    let mut q = db.prepare("SELECT 1 FROM arrival_order WHERE section=? AND ordered=1")?;
    q.bind(&[Value::Int(section.into())])?;
    Ok(q.next()?.is_some())
}

/// Page cursors may come from another interface or an untimed row. Keep the
/// original strict ID condition and only add a clock bound when it is implied.
pub(super) fn cursor_time(db: &Db, section: u32, id: i64) -> Result<Option<i64>> {
    let mut q = db.prepare("SELECT ns FROM frames WHERE id=? AND section=? AND ns<>?")?;
    q.bind(&[
        Value::Int(id),
        Value::Int(section.into()),
        Value::Int(UNTIMED_NS),
    ])?;
    Ok(q.next()?.and_then(|row| row.int_or_none(0)))
}
