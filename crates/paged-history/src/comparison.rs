//! Two accounting intervals, evaluated under the same immutable prefix.
//! A sample frame is a pointer back to evidence, never a causal inference.
use super::{push_exact_time_id_cmp, Criteria, EndpointAddr, Snapshot, TimeConstraint, TimeIdCmp};
use crate::{
    sqlite::{Result, Value},
    workbench::{LocalHistory, Query},
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};

pub const PAGE: usize = 48;
pub type Span = (i128, i128);
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dimension {
    #[default]
    Subject,
    Peer,
    Protocol,
}
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Metric {
    #[default]
    Bytes,
    Packets,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    /// [investigated, baseline]. Both periods are half-open.
    pub periods: [Span; 2],
    pub dimension: Dimension,
    pub metric: Metric,
    pub page: usize,
    pub through: Option<(i128, u64)>,
}
impl Comparison {
    pub fn validate(&self) -> Result<()> {
        if self
            .periods
            .iter()
            .any(|&(a, b)| b <= a || a.abs_diff(b) > i64::MAX as u128)
            || self.page > 10_000_000
            || self
                .through
                .is_some_and(|(_, id)| id == 0 || id > i64::MAX as u64)
        {
            return Err("invalid comparison interval, page or frame cursor".into());
        }
        Ok(())
    }
    pub fn rates(&self, samples: [Volume; 2]) -> [f64; 2] {
        std::array::from_fn(|i| {
            let v = samples[i];
            let count = match self.metric {
                Metric::Bytes => v.bytes,
                Metric::Packets => v.packets,
            };
            count as f64 * 1e9 / self.periods[i].0.abs_diff(self.periods[i].1).max(1) as f64
        })
    }
    pub fn change(&self, samples: [Volume; 2]) -> f64 {
        let [now, before] = self.rates(samples);
        now - before
    }
}
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Volume {
    pub packets: u64,
    pub bytes: u64,
    pub example: Option<u64>,
}
impl Volume {
    pub fn add(&mut self, size: u32, id: u64) {
        self.packets += 1;
        self.bytes += u64::from(size);
        self.example = Some(self.example.map_or(id, |n| n.min(id)));
    }
    pub fn merge(&mut self, other: Self) {
        self.packets += other.packets;
        self.bytes += other.bytes;
        self.example = self.example.into_iter().chain(other.example).min();
    }
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Subject {
    Application(String),
    Endpoint(String),
    Protocol(String),
    Unattributed,
}
impl Subject {
    pub fn label(&self) -> &str {
        match self {
            Self::Application(s) | Self::Endpoint(s) | Self::Protocol(s) => s,
            Self::Unattributed => "没有完整地址的报文",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub subject: Subject,
    pub samples: [Volume; 2],
}
#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub entries: Vec<Entry>,
    pub totals: [Volume; 2],
    pub subjects: usize,
    pub unknown_direction: bool,
}
impl Report {
    pub fn validate(&self, limit: u64) -> bool {
        let valid = |v: &Volume| {
            v.packets <= limit
                && match v.example {
                    None => v.packets == 0 && v.bytes == 0,
                    Some(n) => v.packets > 0 && n > 0 && n <= limit,
                }
        };
        self.entries.len() <= self.subjects.min(PAGE)
            && self.totals.iter().all(valid)
            && self.entries.iter().all(|e| {
                e.subject.label().len() <= 2048
                    && e.samples.iter().enumerate().all(|(i, v)| {
                        valid(v)
                            && v.packets <= self.totals[i].packets
                            && v.bytes <= self.totals[i].bytes
                    })
            })
    }
}
impl LocalHistory {
    pub fn compare(
        &self,
        query: Query<'_>,
        spec: &Comparison,
        cancelled: &AtomicBool,
    ) -> Result<Report> {
        spec.validate()?;
        self.snapshot(|s| {
            s.db.interruptible(cancelled, || s.compare(query, spec, cancelled))
        })
    }
}
impl Snapshot<'_> {
    fn compare(&self, query: Query<'_>, spec: &Comparison, cancel: &AtomicBool) -> Result<Report> {
        let key = match spec.dimension {
            Dimension::Subject => "COALESCE(frames.node_a,0)",
            Dimension::Peer => "COALESCE(frames.node_b,0)",
            Dimension::Protocol => "frames.protocol",
        };
        let mut pieces = Vec::new();
        let mut arguments = Vec::new();
        for (which, &(lo, hi)) in spec.periods.iter().enumerate() {
            let (from, to) = (lo.max(query.from), hi.min(query.to));
            if to <= from {
                continue;
            }
            let mut c = Criteria::query(
                self.db,
                query.filter(),
                query.section,
                self.ceiling,
                TimeConstraint::Timed { from, to },
            )?;
            if c.empty_short_circuit {
                continue;
            }
            if let Some((ns, id)) = spec.through {
                push_exact_time_id_cmp(
                    &mut c.clause,
                    &mut c.values,
                    Some(ns),
                    i64::try_from(id - 1)?,
                    TimeIdCmp::Le,
                );
            }
            pieces.push(format!("SELECT {key} subject, {which} period, count(*) packets,
             sum(frames.original_len) bytes, min(frames.id)+1 example, max(frames.orientation<2) unconfirmed
             FROM {} WHERE {} GROUP BY {key}",c.table,c.clause));
            arguments.extend(c.values);
        }
        let mut report = Report::default();
        if pieces.is_empty() {
            return Ok(report);
        }
        // Fold disjoint *or overlapping* intervals separately. Identical periods
        // cancel exactly. LIMIT is applied only after totals, including 'Other'.
        let (a, b) = match spec.metric {
            Metric::Bytes => ("b0", "b1"),
            Metric::Packets => ("p0", "p1"),
        };
        let sql = format!(
            "WITH pairs AS ({}), grouped AS (
            SELECT subject, sum(iif(period=0,packets,0)) p0, sum(iif(period=0,bytes,0)) b0,
              max(iif(period=0,example,NULL)) e0, sum(iif(period=1,packets,0)) p1,
              sum(iif(period=1,bytes,0)) b1,max(iif(period=1,example,NULL)) e1,
              max(unconfirmed) u FROM pairs GROUP BY subject)
            SELECT subject,p0,b0,e0,p1,b1,e1,count(*) OVER (),sum(p0) OVER (),sum(b0) OVER (),
                   min(e0) OVER (),sum(p1) OVER (),sum(b1) OVER (),min(e1) OVER (),max(u) OVER ()
            FROM grouped ORDER BY abs({a}*1.0/?-{b}*1.0/?) DESC,b0 DESC,p0 DESC,subject
            LIMIT ? OFFSET ?",
            pieces.join(" UNION ALL ")
        );
        let mut stmt = self.db.prepare(&sql)?;
        let mut params = arguments.iter().map(|v| v.as_value()).collect::<Vec<_>>();
        for &(l, r) in &spec.periods {
            params.push(Value::Int(i64::try_from(r - l)?));
        }
        params.push(Value::Int(PAGE as i64));
        params.push(Value::Int((spec.page * PAGE) as i64));
        stmt.bind(&params)?;
        let mut labels=self.db.prepare("SELECT address,NULL FROM addresses WHERE addr_id=?1 AND ?1>0 UNION ALL SELECT NULL,name FROM subjects WHERE id=-?1 AND ?1<0")?;
        let mut pairs=self.db.prepare("SELECT a.address,b.address FROM peer_pairs p JOIN addresses a ON a.addr_id=p.a JOIN addresses b ON b.addr_id=p.b WHERE p.id=?")?;
        let ip = |blob: Vec<u8>| -> Result<String> {
            Ok(EndpointAddr::from_bytes(&blob)
                .ok_or("invalid endpoint")?
                .format_display())
        };
        while let Some(row) = stmt.next()? {
            if cancel.load(Ordering::Relaxed) {
                return Err("comparison canceled".into());
            }
            let volume = |i| -> Result<Volume> {
                Ok(Volume {
                    packets: row.int(i)? as u64,
                    bytes: row.int(i + 1)? as u64,
                    example: row.int_or_none(i + 2).map(|v| v as u64),
                })
            };
            if report.entries.is_empty() {
                report.subjects = row.int(7)? as usize;
                report.totals = [volume(8)?, volume(11)?];
                report.unknown_direction = row.int(14)? != 0;
            }
            let subject = if spec.dimension == Dimension::Protocol {
                Subject::Protocol(row.text_or_none(0)?.ok_or("missing protocol")?)
            } else {
                let id = row.int(0)?;
                if id == 0 {
                    Subject::Unattributed
                } else if spec.dimension == Dimension::Peer && id < 0 {
                    pairs.bind(&[Value::Int(-id)])?;
                    let p = pairs.next()?.ok_or("missing peer pair")?;
                    Subject::Endpoint(format!("{} ↔ {}", ip(p.blob(0)?)?, ip(p.blob(1)?)?))
                } else {
                    labels.bind(&[Value::Int(id)])?;
                    let label = labels.next()?.ok_or("missing subject")?;
                    if id < 0 {
                        Subject::Application(label.text_or_none(1)?.ok_or("missing process name")?)
                    } else {
                        Subject::Endpoint(ip(label.blob(0)?)?)
                    }
                }
            };
            report.entries.push(Entry {
                subject,
                samples: [volume(1)?, volume(4)?],
            });
        }
        // SQLite window totals disappear when OFFSET runs past the last
        // row. Preserve them so the caller can recover to the first page.
        if spec.page > 0 && report.entries.is_empty() {
            let mut head = self.compare(
                query,
                &Comparison {
                    page: 0,
                    ..spec.clone()
                },
                cancel,
            )?;
            head.entries.clear();
            return Ok(head);
        }
        Ok(report)
    }
}
