use super::{tracker::Frame, Scan, Window};
use crate::{
    history::{
        compile_query_expr, decode_time, push_time_predicate, Criteria, Filter, OwnedValue,
        Snapshot, TimeConstraint, MAX_FRAME,
    },
    platform,
    recording::CANONICAL_SEGMENT,
    sqlite::{Result, Value},
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

// Include enough context to veto duplicate DNS/ARP/echo candidates.
// Context may suppress false positives, never become part of a result.
fn context_start(t: i128) -> i128 {
    t.saturating_sub(30_000_000_000)
}

/// Skip the long prefixes/suffixes outside a narrow selection. Captures
/// need not be time-ordered, so the predicate is still applied inside.
pub(super) fn bounds(s: &Snapshot<'_>, w: &Window, through: u64) -> Result<(u64, u64)> {
    if through < 8192 {
        return Ok((0, through));
    }
    if let Some((a, b)) = s.time_bounds(w.section)? {
        if w.from <= a && b < w.to {
            return Ok((0, through));
        }
    }
    let c = Criteria::basic(
        s.db,
        Filter::default(),
        w.section,
        through as i64 - 1,
        TimeConstraint::Timed {
            from: context_start(w.from),
            to: w.to,
        },
    )?;
    let mut q = c.prepare(s.db, "min(frames.id),max(frames.id)", "")?;
    q.bind(&c.bind_values())?;
    let row = q.next()?.ok_or("no review bounds")?;
    Ok(match (row.int_or_none(0), row.int_or_none(1)) {
        (Some(a), Some(b)) => (u64::try_from(a)?, u64::try_from(b)? + 1),
        _ => (through, through),
    })
}

#[derive(Default)]
struct ReadAhead {
    start: u64,
    data: Vec<u8>,
}
impl ReadAhead {
    fn read<'a>(
        &'a mut self,
        s: &Snapshot<'_>,
        id: i64,
        cap: usize,
        segment: Option<i64>,
        offset: Option<u64>,
    ) -> Result<&'a [u8]> {
        let Some(off) = offset.filter(|_| segment == Some(CANONICAL_SEGMENT)) else {
            self.data = s.read_frame_bytes(id, cap, segment, offset)?.0;
            self.start = u64::MAX;
            return Ok(&self.data);
        };
        let end = off
            .checked_add(cap as u64)
            .ok_or("invalid capture length")?;
        if off < self.start || end - self.start > self.data.len() as u64 {
            self.start = off;
            let ahead = cap.max(192 * 1024) as u64;
            if let Some(rec) = s.recording {
                let length = rec.identity().len();
                if end > length {
                    return Err("frame extends beyond sealed recording".into());
                }
                self.data = rec.read_at(off, usize::try_from(ahead.min(length - off))?)?;
            } else if let Some((file, len)) = s.active_recording {
                if end > len {
                    return Err("frame extends beyond active recording".into());
                }
                self.data.resize(usize::try_from(ahead.min(len - off))?, 0);
                platform::read_exact_at(file, &mut self.data, off)?;
            } else {
                return Err("frame is missing a source segment".into());
            }
        }
        let at = usize::try_from(off - self.start)?;
        Ok(&self.data[at..at + cap])
    }
}
impl Scan {
    pub(super) fn read(&mut self, s: &Snapshot<'_>, cancel: &AtomicBool) -> Result<()> {
        let start = Instant::now();
        let mut values = vec![];
        let mut clause = String::from("1");
        push_time_predicate(
            "frames.ns",
            "frames.id",
            TimeConstraint::Timed {
                from: self.key.from,
                to: self.key.to,
            },
            &mut clause,
            &mut values,
        );
        if let Some(expr) = self.key.expression.as_ref() {
            clause.push_str(" AND (");
            clause.push_str(&compile_query_expr(expr, &mut values, 0, None)?);
            clause.push(')');
        }
        let mut scan = String::from("frames.section=?");
        values.push(OwnedValue::Int(i64::from(self.key.section)));
        push_time_predicate(
            "frames.ns",
            "frames.id",
            TimeConstraint::Timed {
                from: context_start(self.key.from),
                to: self.key.to,
            },
            &mut scan,
            &mut values,
        );
        // Force bounded ID seeks, not a fresh sort of the whole time range
        // on each invocation. Domain predicates use the normal filter compiler.
        let mut stmt=s.db.prepare(&format!("SELECT id,interface,ns,linktype,caplen,original_len,segment,raw_offset,
            protocol LIKE 'Malformed%',CASE WHEN ns IN ({},{}) THEN (SELECT ns_overflow FROM frame_extra WHERE id=frames.id) END, CASE WHEN {clause} THEN 1 ELSE 0 END
            FROM frames NOT INDEXED WHERE {scan} AND frames.id>=? AND frames.id<? ORDER BY frames.id",
            super::super::TIMED_MIN_NS,super::super::TIMED_MAX_NS))?;
        let mut data = ReadAhead::default();
        let first = self.pending.coverage.checked;
        'chunk: while self.pending.coverage.checked < self.last {
            let at = self.pending.coverage.checked;
            let end = (at + 8192).min(self.last);
            let mut args = values.iter().map(OwnedValue::as_value).collect::<Vec<_>>();
            args.extend([Value::Int(at as i64), Value::Int(end as i64)]);
            stmt.bind(&args)?;
            while let Some(row) = stmt.next()? {
                if cancel.load(Ordering::Relaxed) {
                    return Err("review cancelled".into());
                }
                let id = row.int(0)?;
                let interface = u32::try_from(row.int(1)?)?;
                let ns = decode_time(row.int(2)?, row.blob_or_none(9)?.as_deref())?
                    .ok_or("untimed evidence")?;
                let link = u32::try_from(row.int(3)?)?;
                let cap = usize::try_from(row.int(4)?)?;
                if cap > MAX_FRAME {
                    return Err("invalid stored capture length".into());
                }
                let length = u32::try_from(row.int(5)?)?;
                let segment = row.int_or_none(6);
                let offset = row.int_or_none(7).map(u64::try_from).transpose()?;
                let raw = data.read(s, id, cap, segment, offset)?;
                self.tracker.visit(
                    Frame {
                        id: if row.int(10)? != 0 { id as u64 + 1 } else { 0 },
                        section: self.key.section,
                        interface,
                        ns,
                        link,
                        length,
                        data: raw,
                        malformed: row.int(8)? != 0,
                    },
                    &mut self.pending,
                );
                self.pending.coverage.checked = id as u64 + 1;
                if self.pending.ready() {
                    self.store.flush(&mut self.pending)?
                }
                if start.elapsed() > Duration::from_millis(95) {
                    break 'chunk;
                }
            }
            self.pending.coverage.checked = end;
            if start.elapsed() > Duration::from_millis(95) || end - first >= 32768 {
                break;
            }
        }
        if self.pending.coverage.checked == self.last {
            self.pending.coverage.checked = self.through
        }
        self.store.flush(&mut self.pending)
    }
}
