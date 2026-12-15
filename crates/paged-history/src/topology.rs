//! Relationship queries run against one committed prefix. Rank the two axes
//! first, then read the visible subjects' series. Neither pass decodes raw
//! packets, and only the requested page and viewport cross the worker boundary.
#[path = "window_ranking.rs"]
mod window_ranking;
use super::{
    compile_query_expr, decode_time, push_exact_time_id_cmp, Criteria, EndpointAddr, OwnedValue,
    QueryExpr, Snapshot, TimeConstraint, TimeIdCmp, TIMED_MAX_NS, TIMED_MIN_NS,
};
use crate::{
    sqlite::{Result, Value},
    workbench::{LocalHistory, Predicate, Query},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    sync::atomic::{AtomicBool, Ordering},
};

pub const MAX_CARDS: usize = 40;
pub const MAX_BINS: usize = 256;
pub const MAX_CHILDREN: usize = 192;
pub const PROTOCOL_BANDS: usize = 7;
pub type Series = [u64; PROTOCOL_BANDS];

pub fn band(protocol: &str) -> usize {
    match protocol {
        "TCP" => 0,
        "UDP" => 1,
        "ARP" => 2,
        "ICMP" | "ICMPv6" => 3,
        "DNS" => 4,
        "HTTP" | "HTTPS" | "TLS" => 5,
        _ => 6,
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Rank {
    #[default]
    Bytes,
    Packets,
    Pairs,
    Name,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Mode {
    #[default]
    Application,
    Ip,
    Port,
}

impl Mode {
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Application)
    }
}

fn axis_sql(mode: Mode) -> (&'static str, &'static str) {
    match mode {
        Mode::Application => ("frames.node_a", "frames.node_b"),
        Mode::Ip => (
            "(CASE WHEN (frames.orientation & 1) = 0 THEN frames.src_ip ELSE frames.dst_ip END)",
            "(CASE WHEN (frames.orientation & 1) = 0 THEN frames.dst_ip ELSE frames.src_ip END)",
        ),
        Mode::Port => (
            "(CASE WHEN (frames.orientation & 1) = 0 THEN frames.src_port ELSE frames.dst_port END)",
            "(CASE WHEN (frames.orientation & 1) = 0 THEN frames.dst_port ELSE frames.src_port END)",
        ),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct View {
    /// Exact half-open accounting interval. Trends may show a wider context.
    pub interval: (i128, i128),
    /// Absolute time boundaries, computed by the same grid as the chart ruler.
    pub edges_ns: Vec<i128>,
    /// An inclusive, one-based cursor for replay, independent of the commit prefix.
    pub through: Option<(i128, u64)>,
    pub focus: Option<QueryExpr>,
    pub rank: Rank,
    #[serde(default, skip_serializing_if = "Mode::is_default")]
    pub mode: Mode,
    pub cards: [usize; 2],
    pub search: String,
    pub page: usize,
}

impl View {
    pub fn validate(&self) -> Result<()> {
        if self.interval.1 <= self.interval.0
            || self.edges_ns.len() < 2
            || self.edges_ns.len() > MAX_BINS + 1
            || self.edges_ns.windows(2).any(|p| p[1] <= p[0])
            || self.cards.iter().any(|&n| n == 0 || n > MAX_CARDS)
            || self.search.len() > 256
        {
            return Err("invalid topology window".into());
        }
        if self
            .through
            .is_some_and(|(_, id)| id == 0 || id > i64::MAX as u64)
        {
            return Err("invalid packet cursor".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Count {
    pub frames: u64,
    pub bytes: u64,
    pub hits: u64,
    pub hit_bytes: u64,
    pub truncated: u64,
    /// One-based, preferentially a matching frame.
    pub example: u64,
}

impl Count {
    pub fn add(&mut self, id: u64, bytes: u64, hit: bool, truncated: bool) {
        if self.frames == 0 {
            self.example = id;
        } else if hit {
            if self.hits == 0 || id < self.example {
                self.example = id;
            }
        } else if self.hits == 0 && id < self.example {
            self.example = id;
        }
        self.frames += 1;
        self.bytes = self.bytes.saturating_add(bytes);
        self.hits += u64::from(hit);
        if hit {
            self.hit_bytes = self.hit_bytes.saturating_add(bytes);
        }
        self.truncated += u64::from(truncated);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bin {
    pub packets: Series,
    pub bytes: Series,
    pub hits: Series,
    pub hit_bytes: Series,
}
impl Bin {
    pub fn add(&mut self, protocol: &str, bytes: u64, hit: bool) {
        let i = band(protocol);
        self.packets[i] += 1;
        self.bytes[i] = self.bytes[i].saturating_add(bytes);
        if hit {
            self.hits[i] += 1;
            self.hit_bytes[i] = self.hit_bytes[i].saturating_add(bytes);
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub label: String,
    pub application: bool,
    pub count: Count,
    pub buckets: Vec<Bin>,
    /// Distinct observed socket pairs, present only for that ordering.
    pub pairs: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub left: usize,
    pub right: usize,
    pub count: Count,
    pub protocols: BTreeMap<String, u64>,
    pub forward: u64,
    pub forward_bytes: u64,
    /// Bit i means at least one matching frame on this particular edge
    /// in [edges_ns[i], edges_ns[i + 1]). Missing on older agents.
    #[serde(default)]
    pub active_bins: Vec<u64>,
    pub unknown_direction: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidePage {
    pub visible: Vec<Node>,
    pub more: Vec<Node>,
    pub total: usize,
    pub matching_more: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub sides: [SidePage; 2],
    pub links: Vec<Edge>,
    pub frames: u64,
    pub hits: u64,
    pub unknown_direction: u64,
    pub protocols: Vec<String>,
    /// Recorded, in scope, but with no complete pair of IP endpoints.
    pub unpaired: u64,
}

impl LocalHistory {
    pub fn topology(
        &self,
        query: Query<'_>,
        view: &View,
        cancelled: &AtomicBool,
    ) -> Result<Summary> {
        view.validate()?;
        self.snapshot(|s| {
            s.db.interruptible(cancelled, || {
                s.relationships(query, view, cancelled, window_ranking::MAX_PER_SIDE)
            })
        })
    }
}

fn criteria(
    s: &Snapshot<'_>,
    query: Query<'_>,
    range: (i128, i128),
    view: &View,
) -> Result<Criteria> {
    let from = range.0.max(query.from);
    let to = range.1.min(query.to);
    if from >= to {
        return Ok(Criteria::empty());
    }
    let mut c = Criteria::query(
        s.db,
        query.filter(),
        query.section,
        s.ceiling,
        TimeConstraint::Timed { from, to },
    )?;
    if let Some((t, id)) = view.through {
        push_exact_time_id_cmp(
            &mut c.clause,
            &mut c.values,
            Some(t),
            i64::try_from(id - 1)?,
            TimeIdCmp::Le,
        );
    }
    Ok(c)
}

struct Projection {
    sql: String,
    values: Vec<OwnedValue>,
}
impl Projection {
    fn new(c: Criteria, view: &View, columns: &str) -> Result<Self> {
        let mut values = Vec::new();
        let hit = if let Some(ref expr) = view.focus {
            compile_query_expr(expr, &mut values, 0, None)?
        } else {
            "1".into()
        };
        let sql = format!(
            "SELECT {columns}, ({hit}) AS matched FROM {} WHERE {}",
            c.table, c.clause
        );
        values.extend(c.values);
        Ok(Self { sql, values })
    }
    fn bindings(&self) -> Vec<Value<'_>> {
        self.values.iter().map(OwnedValue::as_value).collect()
    }
}

impl Snapshot<'_> {
    pub(crate) fn relationships(
        &self,
        query: Query<'_>,
        view: &View,
        cancelled: &AtomicBool,
        ranking_limit: usize,
    ) -> Result<Summary> {
        let mut out = Summary::default();
        let selected = criteria(self, query, view.interval, view)?;
        if selected.empty_short_circuit {
            return Ok(out);
        }
        // Count only relationships with complete endpoints in this graph. The
        // packet list still covers all in-scope frames, including non-IP data.
        let start = query.from.max(view.interval.0);
        let end = query.to.min(view.interval.1);
        let full = view.mode == Mode::Application
            && matches!(query.filter, Predicate::Protocol(None))
            && view.focus.is_none()
            && view.through.is_none()
            // map_totals covers the entire database and has no time cells to trim.
            && self.ceiling == self.db_ceiling
            && super::grid_time_range(start, end)
            && self
                .time_bounds(query.section)?
                .is_some_and(|(a, b)| start <= a && b < end);
        let (axis_a, axis_b) = axis_sql(view.mode);
        let cols = format!(
            "{axis_a} AS a, {axis_b} AS b, frames.id AS fid, frames.original_len AS n, \
            (frames.caplen<frames.original_len) AS cut, frames.interface AS iface, frames.protocol AS proto, \
            frames.src_port AS sp, frames.dst_port AS dp, frames.orientation AS dir, frames.src_ip AS src, frames.dst_ip AS dst"
        );
        let base = Projection::new(selected, view, &cols)?;
        let mut ranks = if full {
            None
        } else {
            window_ranking::collect(
                self.db,
                &base,
                view.rank,
                ranking_limit,
                cancelled,
                &mut out,
            )?
        };
        if full {
            let mut totals = self.db.prepare(
                "SELECT protocol,packets,unknown,unpaired FROM map_totals WHERE section=?",
            )?;
            totals.bind(&[Value::Int(query.section.into())])?;
            while let Some(row) = totals.next()? {
                let count = row.int(1)? as u64;
                out.frames += count;
                out.unknown_direction += row.int(2)? as u64;
                out.unpaired += row.int(3)? as u64;
                if count > 0 {
                    out.protocols
                        .push(row.text_or_none(0)?.ok_or("missing protocol")?);
                }
            }
        } else if ranks.is_none() {
            let mut totals = self.db.prepare(&format!(
                "SELECT proto,COUNT(*),SUM(a IS NULL OR b IS NULL), \
                 SUM(dir<2 AND a IS NOT NULL AND b IS NOT NULL) FROM ({}) GROUP BY proto",
                base.sql
            ))?;
            totals.bind(&base.bindings())?;
            while let Some(row) = totals.next()? {
                let count = row.int(1)? as u64;
                let missing = row.int(2)? as u64;
                out.frames += count - missing;
                out.unpaired += missing;
                out.unknown_direction += row.int(3)? as u64;
                if count > missing {
                    out.protocols
                        .push(row.text_or_none(0)?.ok_or("missing protocol")?);
                }
            }
            drop(totals);
        }
        if out.frames == 0 {
            return Ok(out);
        }
        let mut visible = [HashMap::<i64, usize>::new(), HashMap::new()];
        let search = view.search.trim().to_lowercase();
        let skip = view.page.saturating_mul(MAX_CHILDREN);
        // The first, unsearched page of a complete snapshot already knows
        // its hit count. Read only the requested cards and overflow page.
        // A separate count uses the (section, axis, subject) primary key.
        let first_page =
            full && view.rank != Rank::Pairs && skip == 0 && search.is_empty() && ranking_limit > 0;
        let mut label = if view.mode == Mode::Port {
            None
        } else {
            Some(self.db.prepare("SELECT address,NULL FROM addresses WHERE addr_id=?1 AND ?1>0 UNION ALL SELECT NULL,name FROM subjects WHERE id=-?1 AND ?1<0")?)
        };
        let mut pair = if view.mode == Mode::Application {
            Some(self.db.prepare("SELECT a.address,b.address FROM peer_pairs p JOIN addresses a ON a.addr_id=p.a JOIN addresses b ON b.addr_id=p.b WHERE p.id=?")?)
        } else {
            None
        };
        for (side, column) in ["a", "b"].into_iter().enumerate() {
            let mut q = if let Some(axes) = &mut ranks {
                window_ranking::Rows::Buffered(std::mem::take(&mut axes[side]).into_iter())
            } else {
                let pairs = if view.rank == Rank::Pairs {
                    "count(DISTINCT CASE WHEN sp IS NOT NULL AND dp IS NOT NULL THEN \
                     printf('%d:%s:%d:%d:%d:%d',iface,proto,CASE WHEN dir%2 THEN dst ELSE src END,\
                     CASE WHEN dir%2 THEN dp ELSE sp END,CASE WHEN dir%2 THEN src ELSE dst END,CASE WHEN dir%2 THEN sp ELSE dp END) END)"
                } else {
                    "NULL"
                };
                let order=match view.rank {
                    Rank::Bytes=>"volume DESC, packets DESC",
                    Rank::Packets=>"packets DESC, volume DESC",
                    Rank::Pairs=>"pairs DESC, volume DESC",
                    Rank::Name if view.mode==Mode::Port=>"subject ASC",
                    Rank::Name if side==1=>"CASE WHEN subject<0 THEN (SELECT hex(x.address)||hex(y.address) FROM peer_pairs pp JOIN addresses x ON x.addr_id=pp.a JOIN addresses y ON y.addr_id=pp.b WHERE pp.id=-subject) ELSE (SELECT hex(address) FROM addresses WHERE addr_id=subject) END ASC",
                    Rank::Name=>"CASE WHEN subject<0 THEN (SELECT name FROM subjects WHERE id=-subject) ELSE (SELECT address FROM addresses WHERE addr_id=subject) END COLLATE NOCASE ASC",
                };
                let sql=format!("SELECT {column} AS subject, COUNT(*) AS packets, SUM(n) AS volume, SUM(matched) AS hits, \
                       SUM(CASE WHEN matched THEN n ELSE 0 END) AS hit_bytes, SUM(cut), \
                       COALESCE(MIN(CASE WHEN matched THEN fid END),MIN(fid)), {pairs} AS pairs FROM ({}) \
                       WHERE a IS NOT NULL AND b IS NOT NULL GROUP BY {column} ORDER BY {order},subject",base.sql);
                let fast = full && view.rank != Rank::Pairs;
                let mut indexed=format!("SELECT subject,packets,volume,packets,volume,truncated,fid,NULL FROM map_nodes WHERE section=? AND axis=? ORDER BY {order},subject");
                if first_page {
                    indexed.push_str(&format!(" LIMIT {}", view.cards[side] + MAX_CHILDREN));
                }
                let mut q = self.db.prepare(if fast { &indexed } else { &sql })?;
                if fast {
                    q.bind(&[Value::Int(query.section.into()), Value::Int(side as i64)])?;
                } else {
                    q.bind(&base.bindings())?;
                }
                window_ranking::Rows::Database(q)
            };
            let page = &mut out.sides[side];
            while let Some(row) = q.next()? {
                if cancelled.load(Ordering::Relaxed) {
                    return Err("query cancelled".into());
                }
                let window_ranking::Entry { id, count, pairs } = row;
                if side == 0 {
                    out.hits += count.hits;
                }
                page.total += 1;
                let card = page.visible.len() < view.cards[side];
                if !card && search.is_empty() {
                    page.matching_more += 1;
                    if page.matching_more <= skip || page.more.len() >= MAX_CHILDREN {
                        continue;
                    }
                }
                let name = if view.mode == Mode::Port {
                    u16::try_from(id)
                        .map_err(|_| "invalid port number")?
                        .to_string()
                } else if id < 0 && side == 1 {
                    let pair = pair.as_mut().ok_or("missing address pair query")?;
                    pair.bind(&[Value::Int(-id)])?;
                    let value = pair.next()?.ok_or("missing address pair")?;
                    let endpoint = |n| -> Result<String> {
                        Ok(EndpointAddr::from_bytes(&value.blob(n)?)
                            .ok_or("invalid IP")?
                            .format_display())
                    };
                    format!("{} ↔ {}", endpoint(0)?, endpoint(1)?)
                } else {
                    let label = label.as_mut().ok_or("missing label query")?;
                    label.bind(&[Value::Int(id)])?;
                    if let Some(key) = label.next()? {
                        if id < 0 {
                            key.text_or_none(1)?.ok_or("missing application")?
                        } else {
                            EndpointAddr::from_bytes(&key.blob(0)?)
                                .ok_or("missing IP")?
                                .format_display()
                        }
                    } else {
                        return Err("invalid topology dictionary reference".into());
                    }
                };
                if !card && !search.is_empty() {
                    if !name.to_lowercase().contains(&search) {
                        continue;
                    }
                    page.matching_more += 1;
                    if page.matching_more <= skip || page.more.len() >= MAX_CHILDREN {
                        continue;
                    }
                }
                let node = Node {
                    label: name,
                    application: view.mode == Mode::Application && id < 0 && side == 0,
                    count,
                    pairs,
                    buckets: if card {
                        vec![Bin::default(); view.edges_ns.len() - 1]
                    } else {
                        Vec::new()
                    },
                };
                if card {
                    visible[side].insert(id, page.visible.len());
                    page.visible.push(node);
                } else {
                    page.more.push(node);
                }
            }
            if first_page {
                out.hits = out.frames;
                if page.more.len() == MAX_CHILDREN {
                    let mut n = self
                        .db
                        .prepare("SELECT COUNT(*) FROM map_nodes WHERE section=? AND axis=?")?;
                    n.bind(&[Value::Int(query.section.into()), Value::Int(side as i64)])?;
                    page.total = usize::try_from(n.next()?.ok_or("missing node count")?.int(0)?)?;
                    page.matching_more = page.total.saturating_sub(page.visible.len());
                }
            }
        }
        let first = view.edges_ns[0];
        let last = *view.edges_ns.last().unwrap();
        let covered = (first.min(view.interval.0), last.max(view.interval.1));
        let mut c = criteria(self, query, covered, view)?;
        if c.empty_short_circuit || visible.iter().any(|m| m.is_empty()) {
            return Ok(out);
        }
        let ids = |side: usize| {
            visible[side]
                .keys()
                .map(i64::to_string)
                .collect::<Vec<String>>()
                .join(",")
        };
        // Only integer dictionary IDs selected above enter the query. All
        // user predicates and timestamps are bound separately.
        if full {
            let visible_rows = out
                .sides
                .iter()
                .flat_map(|s| s.visible.iter())
                .map(|n| n.count.frames)
                .sum::<u64>();
            if visible_rows < out.frames / 8 {
                // A small visible tail should not cause a second full scan. IP
                // postings already exist for filters. Only negative IDs need
                // the compact application and endpoint-pair indexes.
                let section = query.section;
                let mut parts = Vec::with_capacity(3);
                let addresses = visible
                    .iter()
                    .flat_map(|m| m.keys())
                    .filter(|&&id| id > 0)
                    .map(i64::to_string)
                    .collect::<Vec<_>>();
                if !addresses.is_empty() {
                    parts.push(format!("SELECT id FROM endpoint_postings WHERE section={section} AND addr_id IN ({})",addresses.join(",")));
                }
                for (side, col) in ["node_a", "node_b"].into_iter().enumerate() {
                    let negative = visible[side]
                        .keys()
                        .filter(|&&id| id < 0)
                        .map(i64::to_string)
                        .collect::<Vec<_>>();
                    if !negative.is_empty() {
                        parts.push(format!("SELECT id FROM frames WHERE section={section} AND {col}<0 AND {col} IN ({})",negative.join(",")));
                    }
                }
                c.table = "frames".into();
                c.clause
                    .push_str(&format!(" AND frames.id IN ({})", parts.join(" UNION ")));
            } else {
                c.table = "frames NOT INDEXED".into();
            }
        }
        c.clause.push_str(&format!(
            " AND {axis_a} IS NOT NULL AND {axis_b} IS NOT NULL \
            AND ({axis_a} IN ({}) OR {axis_b} IN ({}))",
            ids(0),
            ids(1)
        ));
        let row_cols = format!(
            "{axis_a},{axis_b},frames.id,frames.ns,frames.protocol,frames.original_len,frames.caplen,frames.orientation"
        );
        let rows = Projection::new(c, view, &row_cols)?;
        let mut q = self.db.prepare(&rows.sql)?;
        q.bind(&rows.bindings())?;
        let mut overflow_stmt: Option<crate::sqlite::Query<'_>> = None;
        let mut edges = BTreeMap::<(usize, usize), Edge>::new();
        let mut rows_seen: usize = 0;
        while let Some(row) = q.next()? {
            if rows_seen & 0xff == 0 && cancelled.load(Ordering::Relaxed) {
                return Err("视窗查询已取消".into());
            }
            rows_seen = rows_seen.wrapping_add(1);
            let indexes = [
                visible[0].get(&row.int(0)?).copied(),
                visible[1].get(&row.int(1)?).copied(),
            ];
            let frame_id = row.int(2)?;
            let ns_i64 = row.int(3)?;
            let ns = if ns_i64 == TIMED_MIN_NS || ns_i64 == TIMED_MAX_NS {
                let stmt = match overflow_stmt.as_mut() {
                    Some(stmt) => stmt,
                    None => overflow_stmt.insert(
                        self.db
                            .prepare("SELECT ns_overflow FROM frame_extra WHERE id=?")?,
                    ),
                };
                stmt.bind(&[Value::Int(frame_id)])?;
                let overflow = stmt
                    .next()?
                    .map(|extra| extra.blob_or_none(0))
                    .transpose()?
                    .flatten();
                decode_time(ns_i64, overflow.as_deref())?
                    .ok_or("timed topology frame missing timestamp")?
            } else {
                i128::from(ns_i64)
            };
            let proto = row.text_or_none(4)?.ok_or("missing protocol")?;
            let bytes = row.int(5)? as u64;
            let hit = row.int(8)? != 0;
            if ns >= first && ns < last {
                let bin = view.edges_ns.partition_point(|&edge| edge <= ns) - 1;
                for (side, index) in indexes.into_iter().enumerate() {
                    if let Some(index) = index {
                        out.sides[side].visible[index].buckets[bin].add(&proto, bytes, hit);
                    }
                }
            }
            if ns < view.interval.0 || ns >= view.interval.1 {
                continue;
            }
            let [Some(left), Some(right)] = indexes else {
                continue;
            };
            let edge = edges.entry((left, right)).or_insert_with(|| Edge {
                left,
                right,
                active_bins: vec![0; (view.edges_ns.len() - 1).div_ceil(64)],
                ..Default::default()
            });
            if hit && ns >= first && ns < last {
                let bin = view.edges_ns.partition_point(|&boundary| boundary <= ns) - 1;
                edge.active_bins[bin / 64] |= 1_u64 << (bin % 64);
            }
            edge.count.add(
                frame_id as u64 + 1,
                bytes,
                hit,
                (row.int(6)? as u64) < bytes,
            );
            *edge.protocols.entry(proto).or_default() += 1;
            let orientation = row.int(7)?;
            if orientation & 1 == 0 {
                edge.forward += 1;
                edge.forward_bytes += bytes;
            }
            edge.unknown_direction += u64::from(orientation < 2);
        }
        out.links = edges.into_values().collect();
        out.links
            .sort_by_key(|e| std::cmp::Reverse((e.count.hit_bytes, e.count.bytes)));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::Count;

    #[test]
    fn count_add_picks_deterministic_min_example_regardless_of_scan_order() {
        let non_hits = [(30, 100, false, false), (10, 200, false, true), (20, 50, false, false)];
        let mut expected_non_hit = Count::default();
        for &(id, bytes, hit, truncated) in &non_hits {
            expected_non_hit.add(id, bytes, hit, truncated);
        }
        assert_eq!(expected_non_hit.example, 10);

        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let mut count = Count::default();
            for idx in order {
                let (id, bytes, hit, truncated) = non_hits[idx];
                count.add(id, bytes, hit, truncated);
            }
            assert_eq!(count, expected_non_hit);
        }

        // Mixed hits and non-hits: always picks minimum hit ID, ignoring smaller non-hit IDs.
        let mixed = [
            (2, 64, false, false),
            (25, 128, true, false),
            (1, 32, false, true),
            (12, 256, true, false),
        ];
        let orders = [
            [0, 1, 2, 3],
            [3, 2, 1, 0],
            [1, 3, 0, 2],
            [2, 0, 3, 1],
            [3, 1, 2, 0],
        ];
        let mut reference = None;
        for order in orders {
            let mut count = Count::default();
            for idx in order {
                let (id, bytes, hit, truncated) = mixed[idx];
                count.add(id, bytes, hit, truncated);
            }
            assert_eq!(count.example, 12);
            if let Some(ref expected) = reference {
                assert_eq!(&count, expected);
            } else {
                reference = Some(count);
            }
        }
    }
}
