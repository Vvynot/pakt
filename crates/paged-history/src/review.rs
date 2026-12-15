//! On-demand investigation of committed frames in capture order.
//! The frontend and the SSH client receive one page with its coverage. The
//! per-evidence index is disposable, never authoritative for original bytes.
use crate::sqlite::Result;
use protocol_analyzer_core::TransportFlowKey;
use serde::{Deserialize, Serialize};

pub const PAGE: usize = 48;
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tab {
    #[default]
    Flows,
    Exchanges,
    Notices,
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct View {
    pub tab: Tab,
    pub page: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Coverage {
    /// Arrival IDs 1..=checked have been tested against the exact predicate.
    pub checked: u64,
    pub matched: u64,
    pub transport: u64,
    pub bytes: u64,
    pub truncated: u64,
    pub malformed: u64,
    pub skipped: u64,
    pub checksum_checked: u64,
    pub checksum_mismatch: u64,
    pub limited_state: u64,
    pub withheld: u64,
    pub dns_pairs: u64,
    pub dns_total_ns: u64,
    pub tcp_handshakes: u64,
    pub possible_repeats: u64,
    pub resets: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flow {
    pub key: TransportFlowKey,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    pub first: u64,
    pub last: u64,
    pub handshake: Option<[u64; 3]>,
    pub handshake_ns: Option<u64>,
    pub resets: u64,
    pub repeats: u64,
    pub zero_window: u64,
    pub name: String,
    #[serde(default)]
    pub multiple_names: bool,
    #[serde(default)]
    pub handshakes: u64,
}
impl Flow {
    pub fn frames(&self) -> u64 {
        self.packets[0].saturating_add(self.packets[1])
    }
    pub fn volume(&self) -> u64 {
        self.bytes[0].saturating_add(self.bytes[1])
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Dns,
    Http,
    Tls,
    Icmp,
    Arp,
    Handshake,
    Retransmit,
    Reset,
    Window,
    ChangedMac,
    Checksum,
    Truncated,
    Malformed,
    Other,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub kind: Kind,
    pub summary: String,
    pub note: String,
    pub frames: Vec<u64>,
    pub elapsed_ns: Option<u64>,
}
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    pub view: View,
    pub coverage: Coverage,
    pub totals: [u64; 3],
    pub flows: Vec<Flow>,
    pub events: Vec<Event>,
}
impl View {
    pub fn validate(&self) -> Result<()> {
        if self.page > 10_000_000 {
            return Err("review page exceeds the supported range".into());
        }
        Ok(())
    }
}
impl Page {
    pub fn total(&self) -> u64 {
        self.totals[self.view.tab as usize]
    }
    pub fn valid(&self, request: &View, section: u32, through: u64) -> bool {
        let c = &self.coverage;
        let id = |n: u64| n > 0 && n <= c.checked;
        let expected = self
            .total()
            .saturating_sub(u64::from(request.page) * PAGE as u64)
            .min(PAGE as u64) as usize;
        let text = |s: &str, limit| s.len() <= limit && !s.chars().any(char::is_control);
        self.view == *request
            && c.checked <= through
            && c.matched <= c.checked
            && c.transport <= c.matched
            && c.truncated <= c.matched
            && c.malformed <= c.matched
            && c.skipped <= c.matched
            && c.checksum_checked <= c.matched
            && c.checksum_mismatch <= c.checksum_checked
            && c.dns_pairs <= c.transport.saturating_mul(32)
            && c.tcp_handshakes <= c.transport / 3
            && c.resets <= c.transport
            && c.possible_repeats <= c.transport
            && self.totals[0] <= c.transport
            && self.totals[1] <= c.matched.saturating_mul(34)
            && self.totals[2] <= c.matched.saturating_mul(6)
            && self.flows.len() + self.events.len() == expected
            && if request.tab == Tab::Flows {
                let mut keys = std::collections::BTreeSet::new();
                self.events.is_empty()
                    && self.flows.windows(2).all(|p| {
                        p[0].volume() > p[1].volume()
                            || (p[0].volume() == p[1].volume() && p[0].first < p[1].first)
                    })
                    && self.flows.iter().all(|f| {
                        let tcp = f.key.protocol == protocol_analyzer_core::TransportProtocol::Tcp;
                        f.key.section == section
                            && keys.insert(f.key)
                            && f.key.a <= f.key.b
                            && f.key.a.is_ipv4() == f.key.b.is_ipv4()
                            && id(f.first)
                            && id(f.last)
                            && f.first <= f.last
                            && f.frames() > 0
                            && f.frames() <= c.transport
                            && f.frames() <= f.last - f.first + 1
                            && f.volume() <= c.bytes
                            && (f.frames() == 1) == (f.first == f.last)
                            && f.repeats <= f.frames()
                            && f.resets <= f.frames()
                            && f.zero_window <= f.frames()
                            && (tcp
                                || f.repeats == 0
                                    && f.resets == 0
                                    && f.zero_window == 0
                                    && f.handshake.is_none())
                            && (f.handshake.is_some() || f.handshake_ns.is_none())
                            && text(&f.name, 240)
                            && f.handshakes <= f.frames() / 3
                            && f.handshakes <= c.tcp_handshakes
                            && (!f.multiple_names || f.name.is_empty())
                            && (f.handshakes < 2 || f.handshake.is_none())
                            && (f.handshakes != 1 || f.handshake.is_some())
                            && f.handshake.is_none_or(|h| {
                                f.frames() >= 3
                                    && f.first <= h[0]
                                    && h[0] < h[1]
                                    && h[1] < h[2]
                                    && h[2] <= f.last
                            })
                    })
            } else {
                self.flows.is_empty()
                    && self.events.iter().all(|e| {
                        let (tab, lo, hi) = match e.kind {
                            Kind::Handshake => (Tab::Exchanges, 3, 3),
                            Kind::Retransmit | Kind::ChangedMac => (Tab::Notices, 2, 2),
                            Kind::Reset
                            | Kind::Window
                            | Kind::Checksum
                            | Kind::Truncated
                            | Kind::Malformed => (Tab::Notices, 1, 1),
                            Kind::Icmp if request.tab == Tab::Notices => (Tab::Notices, 1, 1),
                            Kind::Icmp | Kind::Arp | Kind::Dns | Kind::Http => {
                                (Tab::Exchanges, 1, 2)
                            }
                            Kind::Tls | Kind::Other => (Tab::Exchanges, 1, 1),
                        };
                        tab == request.tab
                            && text(&e.summary, 512)
                            && text(&e.note, 1024)
                            && (lo..=hi).contains(&e.frames.len())
                            && e.frames.iter().copied().all(id)
                            && e.frames.windows(2).all(|w| w[0] < w[1])
                            && (e.elapsed_ns.is_none()
                                || tab == Tab::Exchanges && e.frames.len() >= 2)
                    })
            }
    }
}

#[path = "review/key.rs"]
mod key;
#[path = "review/reader.rs"]
mod reader;
#[path = "review/recent.rs"]
mod recent;
#[path = "review/store.rs"]
mod store;
#[path = "review/stream.rs"]
mod stream;
#[path = "review/tracker.rs"]
mod tracker;

use crate::{
    investigation::Window,
    workbench::{LocalHistory, Predicate, Query},
};
use std::sync::atomic::{AtomicBool, Ordering};

/// Own one per open recording, never per session name or global endpoint.
/// A different recording generation must get a fresh Cache, even for an
/// identical time interval. No untrusted token references the scratch store.
#[derive(Default)]
pub struct Cache(Option<Scan>);
struct Scan {
    recording: crate::workbench::RecordingIdentity,
    key: Window,
    through: u64,
    last: u64,
    tail_included: bool,
    tracker: tracker::Tracker,
    pending: store::Pending,
    store: store::Store,
}
impl Cache {
    pub fn advance(
        &mut self,
        history: &LocalHistory,
        query: Query<'_>,
        through: u64,
        view: View,
        cancel: &AtomicBool,
    ) -> Result<Page> {
        view.validate()?;
        let expression = match query.filter {
            Predicate::Protocol(proto) => {
                proto.map(|name| crate::history::QueryExpr::Protocol(name.into()))
            }
            Predicate::Expression(expr) => Some(expr.clone()),
        };
        let key = Window {
            section: query.section,
            from: query.from,
            to: query.to,
            expression,
        };
        key.query()?;
        let mut current = self.0.take().filter(|s| {
            s.through <= through
                && (s.key == key
                    || (s.tail_included
                        && s.key.section == key.section
                        && s.key.from == key.from
                        && s.key.expression == key.expression
                        && s.key.to < key.to))
        });
        let page = history.snapshot(|source| {
            source.db.interruptible(cancel, || {
                if cancel.load(Ordering::Relaxed) {
                    return Err("review cancelled".into());
                }
                if through == 0 || source.ceiling < 0 || through > source.ceiling as u64 + 1 {
                    return Err("unpublished review prefix".into());
                }
                let recording = history.identity(source.recording.map(|r| r.identity()))?;
                if current.as_ref().is_some_and(|s| s.recording != recording) {
                    current = None;
                }
                if let Some(run) = current.as_mut() {
                    if run.through != through || run.key.to != key.to {
                        // Append only: no earlier observation gains or loses
                        // membership. A shifted left boundary always rebuilds.
                        run.through = through;
                        run.last = through;
                        run.key.to = key.to;
                        run.tail_included = source
                            .time_bounds(key.section)?
                            .is_some_and(|(_, t)| t < key.to);
                    }
                } else {
                    let mut pending = store::Pending::default();
                    let (first, last) = reader::bounds(source, &key, through)?;
                    pending.coverage.checked = first;
                    let tail_included = source
                        .time_bounds(key.section)?
                        .is_some_and(|(_, t)| t < key.to);
                    current = Some(Scan {
                        recording,
                        key,
                        through,
                        last,
                        tail_included,
                        tracker: Default::default(),
                        pending,
                        store: store::Store::new()?,
                    });
                }
                let run = current.as_mut().unwrap();
                if run.pending.coverage.checked < through {
                    run.read(source, cancel)?
                }
                run.store.page(view, &run.pending)
            })
        })?;
        if !page.valid(&view, query.section, through) {
            return Err("review evidence exceeds its snapshot".into());
        }
        self.0 = current;
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipelined_tcp_dns_allows_up_to_32_pairs_per_transport_frame() {
        let flows_view = View {
            tab: Tab::Flows,
            page: 0,
        };
        let mut page = Page {
            view: flows_view,
            coverage: Coverage {
                checked: 2,
                matched: 2,
                transport: 2,
                dns_pairs: 3,
                ..Default::default()
            },
            totals: [0, 3, 0],
            flows: Vec::new(),
            events: Vec::new(),
        };
        assert!(
            page.valid(&flows_view, 0, 2),
            "pipelined TCP/53 with 3 DNS pairs across 2 transport frames must be valid"
        );

        let exchanges_view = View {
            tab: Tab::Exchanges,
            page: 0,
        };
        let exchanges_page = Page {
            view: exchanges_view,
            coverage: page.coverage.clone(),
            totals: [0, 3, 0],
            flows: Vec::new(),
            events: (0..3)
                .map(|idx| Event {
                    kind: Kind::Dns,
                    summary: format!("DNS query {idx}"),
                    note: "TCP pipelined".into(),
                    frames: vec![1, 2],
                    elapsed_ns: Some(1_000),
                })
                .collect(),
        };
        assert!(exchanges_page.valid(&exchanges_view, 0, 2));

        // Upper bound: exactly 32 pairs per transport frame passes; 32 * transport + 1 fails.
        page.coverage.dns_pairs = 2 * 32;
        assert!(page.valid(&flows_view, 0, 2));
        page.coverage.dns_pairs = 2 * 32 + 1;
        assert!(!page.valid(&flows_view, 0, 2));
    }
}
