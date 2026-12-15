//! Shared, typed range operations over a committed recording. None of the
//! projection operations needs raw packet bodies on the display machine.
//! Only explicit frame and selection export requests return original bytes.
use crate::{
    sqlite::Result,
    topology::{Summary, View},
    workbench::*,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicBool;

pub type CursorPoint = (i128, u64);
/// Number of rows in a centred, chronologically ordered connection page.
pub const FLOW_ROWS: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub section: u32,
    pub from: i128,
    pub to: i128,
    pub expression: Option<QueryExpr>,
}
impl Window {
    pub fn query(&self) -> Result<Query<'_>> {
        if self.from >= self.to || self.to.checked_sub(self.from).is_none() {
            return Err("invalid time interval".into());
        }
        if let Some(expr) = &self.expression {
            expr.check_size()?
        }
        Ok(Query {
            section: self.section,
            from: self.from,
            to: self.to,
            filter: self
                .expression
                .as_ref()
                .map_or(Predicate::Protocol(None), Predicate::Expression),
        })
    }
}

impl QueryExpr {
    fn check_size(&self) -> Result<()> {
        fn check(expr: &QueryExpr, depth: usize, budget: &mut usize) -> Result<()> {
            use QueryExpr::*;
            if depth > 16 || *budget == 0 {
                return Err("filter exceeded its complexity limit".into());
            }
            *budget -= 1;
            match expr {
                All(items) | Any(items) => {
                    for child in items {
                        check(child, depth + 1, budget)?;
                    }
                }
                Not(node) | IsNot(node) => check(node, depth + 1, budget)?,
                Text(s) | Protocol(s) | ProcessName(s) | DisplayProcess(Some(s))
                    if s.len() > 1024 =>
                {
                    return Err("filter string is too long".into())
                }
                Group(group) if !group.valid() => return Err("invalid projected group".into()),
                Through { packet_id: 0, .. } => return Err("invalid replay position".into()),
                _ => {}
            }
            Ok(())
        }
        check(self, 0, &mut 192)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Buckets {
        width_ns: i128,
    },
    Rows {
        before: Option<u64>,
    },
    Adjacent {
        edge: PacketEdge,
    },
    Count {
        through: Option<CursorPoint>,
    },
    Facets,
    Analytics,
    Flow {
        packet_id: u64,
    },
    Step {
        playhead: i128,
        cursor: Option<CursorPoint>,
        forward: bool,
    },
    Replay {
        through: Option<CursorPoint>,
    },
    Frame {
        packet_id: u64,
    },
    Map(Box<View>),
    Lanes(crate::lanes::List),
    Export {
        after: u64,
    },
    Compare(Box<crate::comparison::Comparison>),
    Review(crate::review::View),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub through_id: u64,
    pub window: Window,
    pub operation: Operation,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Analytics {
    pub processes: Vec<ProcessSummaryRow>,
    pub endpoints: Vec<EndpointSummaryRow>,
    #[serde(default)]
    pub ports: Vec<PortSummaryRow>,
    pub diagnostics: PagedDiagnostics,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Frame {
    pub row: ListRow,
    pub raw: Vec<u8>,
    pub process: Option<protocol_analyzer_core::pktap::ProcessAttribution>,
    pub direction: Option<protocol_analyzer_core::PacketDirection>,
    pub ticks: Option<u64>,
    pub ticks_per_second: Option<u64>,
    pub offset: Option<i64>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Buckets(Vec<ProtocolBin>),
    Rows(PacketPage),
    Adjacent(AdjacentPage),
    Count(u64),
    Facets(Vec<(String, u64, u64)>),
    Analytics(Analytics),
    Flow(Vec<ListRow>),
    Step(Option<CursorPoint>),
    Frame(Box<Frame>),
    Map(Box<Summary>),
    Lanes(crate::lanes::Catalog),
    Export(crate::selection::Page),
    Compare(Box<crate::comparison::Report>),
    Review(Box<crate::review::Page>),
}

impl Request {
    /// Detect stale or crossed replies on long-lived SSH bridges. Both ends
    /// re-encode the typed request, so JSON object key order on the wire does
    /// not matter. This is a correlation key, not authentication.
    pub fn binding(&self, session: &str, generation: &str) -> Result<String> {
        let mut digest = crate::fingerprint::Sha256::default();
        serde_json::to_writer(&mut digest, &("pa-workbench-v1", session, generation, self))?;
        Ok(digest.finish_hex())
    }

    pub fn validate(&self) -> Result<()> {
        if self.through_id == 0 || self.through_id > i64::MAX as u64 {
            return Err("invalid recording prefix".into());
        }
        self.window.query()?;
        let validate_id = |n: u64| -> Result<()> {
            if n == 0 || n > self.through_id {
                Err("frame is outside the committed prefix".into())
            } else {
                Ok(())
            }
        };
        use Operation::*;
        match &self.operation {
            Buckets { width_ns } => {
                let span = self.window.to - self.window.from;
                if *width_ns <= 0
                    || 1 + (span - 1) / width_ns > 256
                    || self.window.to.checked_add(*width_ns).is_none()
                {
                    return Err("invalid or excessive number of bins".into());
                }
            }
            Export { after } if *after >= self.through_id => {
                return Err("export cursor exceeds the confirmed prefix".into())
            }
            Review(view) => view.validate()?,
            Lanes(spec) if spec.page > crate::lanes::MAX_PAGE => {
                return Err("invalid track page".into())
            }
            Compare(spec) => {
                spec.validate()?;
                if let Some((_, id)) = spec.through {
                    validate_id(id)?
                }
                if spec
                    .periods
                    .iter()
                    .any(|&(a, b)| a < self.window.from || b > self.window.to)
                {
                    return Err("comparison outside the requested snapshot".into());
                }
            }
            Map(view) => {
                view.validate()?;
                if let Some(expr) = &view.focus {
                    expr.check_size()?
                }
                if let Some((_, id)) = view.through {
                    validate_id(id)?
                }
                if view.page > 10_000_000
                    || view
                        .edges_ns
                        .iter()
                        .any(|&ns| ns.abs_diff(0) > (u64::MAX as u128) * 2)
                {
                    return Err("topology position exceeds the supported range".into());
                }
            }
            Frame { packet_id: id }
            | Flow { packet_id: id }
            | Rows { before: Some(id) }
            | Adjacent {
                edge: PacketEdge::Older(id) | PacketEdge::Newer(id),
            }
            | Count {
                through: Some((_, id)),
            }
            | Replay {
                through: Some((_, id)),
            }
            | Step {
                cursor: Some((_, id)),
                ..
            } => validate_id(*id)?,
            _ => {}
        }
        Ok(())
    }
    /// The caller pins the reader to through_id. The handler never widens it.
    pub fn execute(&self, history: &LocalHistory, cancelled: &AtomicBool) -> Result<Response> {
        self.execute_with_cache(history, cancelled, &mut crate::review::Cache::default())
    }
    pub fn execute_with_cache(
        &self,
        history: &LocalHistory,
        cancelled: &AtomicBool,
        cache: &mut crate::review::Cache,
    ) -> Result<Response> {
        self.validate()?;
        let stop = || cancelled.load(std::sync::atomic::Ordering::Relaxed);
        if stop() {
            return Err("investigation canceled".into());
        }
        let query = self.window.query()?;
        use Operation::*;
        history.interruptible(cancelled, || {
            Ok(match &self.operation {
                Export { after } => Response::Export(history.export_page(query, *after)?),
                Buckets { width_ns } => {
                    Response::Buckets(history.protocol_buckets(query, *width_ns, stop)?)
                }
                Rows { before } => Response::Rows(history.packets(query, *before)?),
                Adjacent { edge } => Response::Adjacent(history.adjacent_packets(query, *edge)?),
                Count { through } => Response::Count(history.count(query, *through)?),
                Facets => Response::Facets(history.protocol_facets(query)?),
                Analytics => Response::Analytics(self::Analytics {
                    processes: history.process_summary(query, 64)?,
                    endpoints: history.top_endpoints(query, 64)?,
                    ports: history.top_ports(query, 32)?,
                    diagnostics: history.diagnostics_summary(query, 256)?,
                }),
                Flow { packet_id } => Response::Flow(history.flow_neighbors(*packet_id, FLOW_ROWS)?),
                Step {
                    playhead,
                    cursor,
                    forward,
                } => Response::Step(history.step(query, *playhead, *cursor, *forward)?),
                Replay { through } => Response::Rows(PacketPage {
                    rows: history.replay_packets(query, *through)?,
                    next_before: None,
                }),
                Frame { packet_id } => {
                    let detail = history.detail(*packet_id)?;
                    let p = detail.packet;
                    Response::Frame(Box::new(self::Frame {
                        row: ListRow::from_packet(&p),
                        raw: p.data,
                        process: detail.attribution,
                        direction: detail.direction,
                        ticks: p.timestamp_ticks,
                        ticks_per_second: p.ticks_per_second,
                        offset: p.timestamp_offset_seconds,
                    }))
                }
                Review(view) => Response::Review(Box::new(cache.advance(
                    history,
                    query,
                    self.through_id,
                    *view,
                    cancelled,
                )?)),
                Compare(spec) => {
                    Response::Compare(Box::new(history.compare(query, spec, cancelled)?))
                }
                Lanes(spec) => Response::Lanes(history.lanes(query, *spec, cancelled)?),
                Map(view) => Response::Map(Box::new(history.topology(query, view, cancelled)?)),
            })
        })
    }
}
