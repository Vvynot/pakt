//! Cross-platform bounded live telemetry for status-bar dashboards.
//!
//! Inspects raw frame headers in O(1) bounded memory with minimal hot-path
//! allocation (zero heap allocations for steady-state seen apps/peers/links).
#![allow(dead_code)]

#[cfg(any(windows, target_os = "macos", test))]
pub(crate) mod display;

use protocol_analyzer_core::{pktap, Observation, ObservedFrame, PacketDirection};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::HashMap,
    io::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};

const DLT_NULL: u32 = 0;
const DLT_EN10MB: u32 = 1;
const DLT_RAW_OPENBSD: u32 = 12;
const DLT_RAW: u32 = 101;
const DLT_LOOP: u32 = 108;
const DLT_LINUX_SLL: u32 = 113;
const DLT_PKTAP_USER: u32 = 149;
const DLT_IPV4: u32 = 228;
const DLT_IPV6: u32 = 229;
const DLT_PKTAP: u32 = pktap::DLT_PKTAP;
const DLT_LINUX_SLL2: u32 = 276;

const ETH_IPV4: u16 = 0x0800;
const ETH_ARP: u16 = 0x0806;
const ETH_IPV6: u16 = 0x86dd;
const VLAN_TYPES: [u16; 3] = [0x8100, 0x88a8, 0x9100];
const MAX_VLAN_TAGS: usize = 8;
const MAX_IPV6_EXT_HEADERS: usize = 8;

const MAX_APPS: usize = 64;
const MAX_PEERS: usize = 128;
const MAX_LINKS: usize = 192;
const MAX_FLOWS: usize = 256;
const MAX_HOST_CACHE: usize = 256;
const MAX_RECENT_ALERTS: usize = 12;
const TOP_TOPOLOGY_NODES: usize = 5;
const SNAPSHOT_TOP_APPS: usize = TOP_TOPOLOGY_NODES;
const SNAPSHOT_TOP_PEERS: usize = TOP_TOPOLOGY_NODES;
const SNAPSHOT_ALERTS: usize = 5;
const DECAY_INTERVAL_NS: u64 = 30_000_000_000;
const ALERT_COALESCE_WINDOW_NS: u64 = 10_000_000_000;
const TCP_RST_ESCALATION_COUNT: u32 = 5;
const MAX_TLS_RECORD_LEN: u16 = 18_432;
const MAX_DNS_JUMPS: usize = 8;
const MAX_DNS_LABELS: usize = 64;
const MAX_DNS_QUESTIONS: usize = 16;
const MAX_DNS_ANSWERS: usize = 16;

const REVERSE_DNS_PREFIXES: &[&str] = &[
    "com", "io", "org", "net", "cn", "app", "eu", "pro", "dev", "local", "info", "me", "co",
];
const GENERIC_BUNDLE_SUFFIXES: &[&str] = &[
    "macsys", "macos", "mac", "helper", "agent", "daemon", "service", "ipn", "app", "desktop",
    "client", "xpc",
];

pub(crate) const MAX_STATUS_WATCHES: usize = 6;
pub(crate) const WATCH_SPARK_SLOTS: usize = 30;
pub(crate) const MAX_TIMELINE_SLOTS: usize = 60;
pub(crate) const MAX_TOPO_NODES: usize = 3;
pub(crate) const MAX_ALERT_ROWS: usize = 2;
const MAX_WATCH_OR_BRANCHES: usize = 64;

/// Pick the first unused watch-rule palette index in `0..MAX_STATUS_WATCHES`,
/// falling back to round-robin if all palette slots are occupied.
pub(crate) fn next_watch_color_idx<I: IntoIterator<Item = u8>>(used: I) -> u8 {
    let mut occupied = [false; MAX_STATUS_WATCHES];
    let mut count = 0usize;
    for idx in used {
        count += 1;
        if let Some(slot) = occupied.get_mut(idx as usize) {
            *slot = true;
        }
    }
    occupied
        .iter()
        .position(|&used| !used)
        .unwrap_or(count % MAX_STATUS_WATCHES) as u8
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WatchPred {
    Protocol(String),
    ProcessName(String),
    ProcessId(i32),
    Host(String),
    Port(u16),
    PortRange { start: u16, end: u16 },
    DirectionInbound(bool),
    LengthRange { min: Option<u32>, max: Option<u32> },
    HasError,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WatchTerm {
    pub negated: bool,
    pub pred: WatchPred,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WatchMatcher {
    pub groups: Vec<Vec<Vec<WatchTerm>>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WatchRule {
    pub id: String,
    pub name: String,
    pub color_idx: u8,
    pub rule_json: serde_json::Value,
    pub matcher: WatchMatcher,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct WatchLiveSample {
    pub id: String,
    pub name: String,
    pub color_idx: u8,
    pub rule_json: serde_json::Value,
    pub down_bps: u64,
    pub up_bps: u64,
    pub other_bps: u64,
    pub pps: u64,
    pub total_bytes: u64,
    pub total_frames: u64,
    pub errors: u64,
    pub sparkline: Vec<u64>,
}

/// Both desktop panels pin the raw process identity or numeric endpoint, even
/// when the visible label uses a friendly name. Preserve a peer's port if present.
pub(crate) fn app_watch(name: &str, color: u8) -> Option<WatchRule> {
    use crate::source::packet_filter::{
        FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet,
    };
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let filter = PacketFilterSet::new(
        FilterMode::All,
        vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::ProcessName(name.to_owned()),
        }],
    ).ok()?;
    compile_watch_rule(name.to_owned(), color, &filter)
}

pub(crate) fn peer_watch(label: &str, display: &str, color: u8) -> Option<WatchRule> {
    use crate::source::{
        packet_filter::{FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet},
        Address, AddressDirection, AddressMatcher,
    };
    let (ip, port) = parse_peer_endpoint(label)?;
    let mut conditions = vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Address {
            direction: AddressDirection::Either,
            matcher: AddressMatcher::Exact(Address::Ip(ip)),
        },
    }];
    if let Some(port) = port {
        conditions.push(FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Port {
                direction: AddressDirection::Either,
                range: port..=port,
            },
        });
    }
    let filter = PacketFilterSet::new(FilterMode::All, conditions).ok()?;
    let name = if display.trim().is_empty() { label.trim() } else { display.trim() };
    compile_watch_rule(name.to_owned(), color, &filter)
}

fn parse_peer_endpoint(raw: &str) -> Option<(std::net::IpAddr, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return Some((sock.ip(), Some(sock.port())));
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(ip) = inner.parse::<std::net::IpAddr>() {
            return Some((ip, None));
        }
    }
    trimmed.parse::<std::net::IpAddr>().ok().map(|ip| (ip, None))
}

enum CompiledCondition {
    Single(WatchPred),
    AllOf(Vec<WatchPred>),
}

pub(crate) fn compile_watch_rule(
    name: String,
    color_idx: u8,
    filter: &crate::source::packet_filter::PacketFilterSet,
) -> Option<WatchRule> {
    use crate::source::{
        packet_filter::{
            codec, DecodedField, FilterPredicate, FilterRelation, TopologyExclusion,
        },
        Address, AddressMatcher,
    };
    use protocol_analyzer_paged_history::membership::Group;

    if filter.is_empty() {
        return None;
    }

    let mut out_groups: Vec<Vec<Vec<WatchTerm>>> = Vec::new();
    for group in filter.groups() {
        let mut out_rows: Vec<Vec<WatchTerm>> = Vec::new();
        for row in group {
            let mut expanded_rows: Vec<Vec<WatchTerm>> = vec![Vec::new()];
            for condition in row {
                let negated = condition.relation == FilterRelation::IsNot;
                let compiled = match &condition.predicate {
                    FilterPredicate::Protocol(proto) => {
                        let upper = proto.trim().to_ascii_uppercase();
                        (!upper.is_empty()).then_some(CompiledCondition::Single(
                            WatchPred::Protocol(upper),
                        ))
                    }
                    FilterPredicate::ProcessName(proc_name) => {
                        let trimmed = proc_name.trim();
                        (!trimmed.is_empty()).then_some(CompiledCondition::Single(
                            WatchPred::ProcessName(trimmed.to_owned()),
                        ))
                    }
                    FilterPredicate::ProcessId(pid) => {
                        Some(CompiledCondition::Single(WatchPred::ProcessId(*pid)))
                    }
                    FilterPredicate::Application(Some(app)) => {
                        if let Some(app_name) = app
                            .name
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            Some(CompiledCondition::Single(WatchPred::ProcessName(
                                app_name.to_owned(),
                            )))
                        } else {
                            app.pid
                                .map(|pid| CompiledCondition::Single(WatchPred::ProcessId(pid)))
                        }
                    }
                    FilterPredicate::Address { matcher, .. } => match matcher {
                        AddressMatcher::Exact(Address::Ip(ip)) => {
                            Some(CompiledCondition::Single(WatchPred::Host(ip.to_string())))
                        }
                        AddressMatcher::Cidr { network, prefix } => Some(
                            CompiledCondition::Single(WatchPred::Host(format!(
                                "{network}/{prefix}"
                            ))),
                        ),
                        AddressMatcher::Exact(Address::Mac(_)) => None,
                    },
                    FilterPredicate::Port { range, .. } => {
                        let start = *range.start();
                        let end = *range.end();
                        if start == end {
                            Some(CompiledCondition::Single(WatchPred::Port(start)))
                        } else if start < end {
                            Some(CompiledCondition::Single(WatchPred::PortRange {
                                start,
                                end,
                            }))
                        } else {
                            None
                        }
                    }
                    FilterPredicate::Direction(dir) => Some(CompiledCondition::Single(
                        WatchPred::DirectionInbound(*dir == PacketDirection::Inbound),
                    )),
                    FilterPredicate::CapturedLength(range) => Some(CompiledCondition::Single(
                        WatchPred::LengthRange {
                            min: Some(*range.start()),
                            max: Some(*range.end()),
                        },
                    )),
                    FilterPredicate::TransportFlow(key) => {
                        let mut preds = Vec::with_capacity(5);
                        preds.push(WatchPred::Protocol(
                            key.protocol.label().to_ascii_uppercase(),
                        ));
                        preds.push(WatchPred::Host(key.a.ip().to_string()));
                        preds.push(WatchPred::Port(key.a.port()));
                        if key.b.ip() != key.a.ip() {
                            preds.push(WatchPred::Host(key.b.ip().to_string()));
                        }
                        if key.b.port() != key.a.port() {
                            preds.push(WatchPred::Port(key.b.port()));
                        }
                        Some(CompiledCondition::AllOf(preds))
                    }
                    FilterPredicate::Projected(group) => match group {
                        Group::Application(app_name) => {
                            let trimmed = app_name.trim();
                            (!trimmed.is_empty()).then_some(CompiledCondition::Single(
                                WatchPred::ProcessName(trimmed.to_owned()),
                            ))
                        }
                        Group::First(addr) | Group::Second(addr) => Some(
                            CompiledCondition::Single(WatchPred::Host(addr.to_string())),
                        ),
                        Group::Pair(a, b) => {
                            let mut preds = vec![WatchPred::Host(a.to_string())];
                            if b != a {
                                preds.push(WatchPred::Host(b.to_string()));
                            }
                            Some(CompiledCondition::AllOf(preds))
                        }
                        Group::Protocol(proto) => {
                            let upper = proto.trim().to_ascii_uppercase();
                            (!upper.is_empty()).then_some(CompiledCondition::Single(
                                WatchPred::Protocol(upper),
                            ))
                        }
                        Group::MissingFirst | Group::MissingSecond => None,
                    },
                    FilterPredicate::TextContains(text) => {
                        if let Some(excl) = TopologyExclusion::read(text) {
                            match excl {
                                TopologyExclusion::Process(Some(proc_name)) => {
                                    let trimmed = proc_name.trim();
                                    (!trimmed.is_empty()).then_some(CompiledCondition::Single(
                                        WatchPred::ProcessName(trimmed.to_owned()),
                                    ))
                                }
                                TopologyExclusion::Process(None) => None,
                                TopologyExclusion::Host(ip) => Some(CompiledCondition::Single(
                                    WatchPred::Host(ip.to_string()),
                                )),
                                TopologyExclusion::Pair(a, b) => {
                                    let mut preds = vec![WatchPred::Host(a.to_string())];
                                    if b != a {
                                        preds.push(WatchPred::Host(b.to_string()));
                                    }
                                    Some(CompiledCondition::AllOf(preds))
                                }
                            }
                        } else if let Some((kind, _field, value)) = DecodedField::read(text) {
                            match kind {
                                DecodedField::TlsSni
                                | DecodedField::HttpHost
                                | DecodedField::DnsQuery => {
                                    let trimmed = value.trim();
                                    (!trimmed.is_empty()).then_some(CompiledCondition::Single(
                                        WatchPred::Host(trimmed.to_owned()),
                                    ))
                                }
                                _ => None,
                            }
                        } else {
                            None
                        }
                    }
                    FilterPredicate::Application(None)
                    | FilterPredicate::Interface { .. }
                    | FilterPredicate::LinkType(_)
                    | FilterPredicate::Truncated(_)
                    | FilterPredicate::Icmpv4(_)
                    | FilterPredicate::Unknown(_) => None,
                };

                let Some(compiled) = compiled else {
                    return None;
                };

                let push_unique = |target: &mut Vec<WatchTerm>, term: WatchTerm| {
                    if !target.contains(&term) {
                        target.push(term);
                    }
                };

                match compiled {
                    CompiledCondition::Single(pred) => {
                        let term = WatchTerm { negated, pred };
                        for r in &mut expanded_rows {
                            push_unique(r, term.clone());
                        }
                    }
                    CompiledCondition::AllOf(preds) => {
                        if !negated {
                            for r in &mut expanded_rows {
                                for pred in &preds {
                                    push_unique(
                                        r,
                                        WatchTerm {
                                            negated: false,
                                            pred: pred.clone(),
                                        },
                                    );
                                }
                            }
                        } else if expanded_rows.len().saturating_mul(preds.len())
                            <= MAX_WATCH_OR_BRANCHES
                        {
                            let mut next_rows =
                                Vec::with_capacity(expanded_rows.len() * preds.len());
                            for base in &expanded_rows {
                                for pred in &preds {
                                    let mut branched = base.clone();
                                    push_unique(
                                        &mut branched,
                                        WatchTerm {
                                            negated: true,
                                            pred: pred.clone(),
                                        },
                                    );
                                    next_rows.push(branched);
                                }
                            }
                            expanded_rows = next_rows;
                        } else {
                            return None;
                        }
                    }
                }
            }
            for r in expanded_rows {
                if !r.is_empty() {
                    out_rows.push(r);
                }
            }
        }
        if !out_rows.is_empty() {
            out_groups.push(out_rows);
        }
    }

    if out_groups.is_empty() {
        return None;
    }

    let rule_json = codec::encode(filter);
    let id = serde_json::to_string(&rule_json).ok()?;
    Some(WatchRule {
        id,
        name,
        color_idx,
        rule_json,
        matcher: WatchMatcher { groups: out_groups },
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TimelineBin {
    pub down_bps: u64,
    pub up_bps: u64,
    pub other_bps: u64,
    pub pps: u64,
    pub errors: u32,
    pub warnings: u32,
    pub marked: bool,
}

impl TimelineBin {
    pub(crate) fn total_bps(&self) -> u64 {
        self.down_bps
            .saturating_add(self.up_bps)
            .saturating_add(self.other_bps)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct MiniAppNode {
    pub name: String,
    pub bytes: u64,
    pub down_bytes: u64,
    pub up_bytes: u64,
    pub errors: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct MiniPeerNode {
    pub label: String,
    pub display_label: String,
    pub protocol: String,
    pub bytes: u64,
    pub down_bytes: u64,
    pub up_bytes: u64,
    pub errors: u32,
    pub top_app: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MiniLink {
    pub app_idx: usize,
    pub peer_idx: usize,
    pub bytes: u64,
    pub has_error: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProtocolMix {
    pub tcp: u64,
    pub tls: u64,
    pub quic: u64,
    pub dns: u64,
    pub udp: u64,
    pub icmp: u64,
    pub other: u64,
}

impl ProtocolMix {
    pub(crate) fn total(&self) -> u64 {
        self.tcp
            .saturating_add(self.tls)
            .saturating_add(self.quic)
            .saturating_add(self.dns)
            .saturating_add(self.udp)
            .saturating_add(self.icmp)
            .saturating_add(self.other)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ErrorCounts {
    pub tcp_rst: u64,
    pub tcp_zero_win: u64,
    pub icmp_err: u64,
    pub dns_err: u64,
    pub tls_alert: u64,
}

impl ErrorCounts {
    pub(crate) fn total(&self) -> u64 {
        self.tcp_rst
            .saturating_add(self.tcp_zero_win)
            .saturating_add(self.icmp_err)
            .saturating_add(self.dns_err)
            .saturating_add(self.tls_alert)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AlertKind {
    TcpRst,
    TcpZeroWindow,
    IcmpError,
    DnsError,
    TlsAlert,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecentAlert {
    pub kind: AlertKind,
    pub severity: u8, // 1 = warning, 2 = error
    pub summary: String,
    pub endpoint: String,
    pub app: Option<String>,
    pub time_ns: u64,
    pub count: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TelemetrySnapshot {
    pub active_apps: usize,
    pub active_peers: usize,
    pub active_flows: usize,
    pub top_apps: Vec<MiniAppNode>,
    pub top_peers: Vec<MiniPeerNode>,
    pub links: Vec<MiniLink>,
    pub protocol_mix: ProtocolMix,
    pub errors: ErrorCounts,
    pub severe_errors: ErrorCounts,
    pub recent_alerts: Vec<RecentAlert>,
    pub total_error_frames: u64,
    pub total_warn_frames: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct PeerKey {
    ip: IpAddr,
    port: Option<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: u8,
    a_ip: IpAddr,
    a_port: u16,
    b_ip: IpAddr,
    b_port: u16,
}

impl FlowKey {
    fn canonical(
        proto: u8,
        src_ip: IpAddr,
        src_port: Option<u16>,
        dst_ip: IpAddr,
        dst_port: Option<u16>,
    ) -> Self {
        let sp = src_port.unwrap_or(0);
        let dp = dst_port.unwrap_or(0);
        if (src_ip, sp) <= (dst_ip, dp) {
            Self {
                proto,
                a_ip: src_ip,
                a_port: sp,
                b_ip: dst_ip,
                b_port: dp,
            }
        } else {
            Self {
                proto,
                a_ip: dst_ip,
                a_port: dp,
                b_ip: src_ip,
                b_port: sp,
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct FlowEntry {
    rolling_bytes: u64,
    last_seen_ns: u64,
}

#[derive(Clone, Debug)]
struct HostEntry {
    host: String,
    last_seen_ns: u64,
}

#[derive(Clone, Debug)]
struct StoredAlert {
    peer: Option<PeerKey>,
    alert: RecentAlert,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct LinkKey {
    app_id: u32, // 0 = unattributed
    peer: PeerKey,
}

#[derive(Clone, Copy, Debug, Default)]
struct AppEntry {
    id: u32,
    rolling_bytes: u64,
    rolling_down: u64,
    rolling_up: u64,
    errors: u32,
    last_seen_ns: u64,
}

#[derive(Clone, Copy, Debug)]
struct PeerEntry {
    protocol: &'static str,
    rolling_bytes: u64,
    rolling_down: u64,
    rolling_up: u64,
    errors: u32,
    last_named_app_id: u32,
    last_seen_ns: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct LinkEntry {
    rolling_bytes: u64,
    has_error: bool,
    last_seen_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProtocolBucket {
    Tcp,
    Tls,
    Quic,
    Dns,
    Udp,
    Icmp,
    Other,
}

#[derive(Clone, Copy, Debug)]
struct FrameAlert {
    kind: AlertKind,
    severity: u8,
    summary: &'static str,
}

#[derive(Clone, Copy, Debug)]
struct ParsedFrame {
    bucket: ProtocolBucket,
    label: &'static str,
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    ip_proto: Option<u8>,
    peer: Option<PeerKey>,
    flow: Option<FlowKey>,
    alerts: [Option<FrameAlert>; 2],
}

enum CompiledHost {
    ExactIp(IpAddr),
    Cidr { low: IpAddr, high: IpAddr },
    Hostname(String),
    WildcardSuffix(String),
    Invalid,
}

impl CompiledHost {
    fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self::Invalid;
        }
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            if let (Ok(ip), Ok(prefix)) = (ip_part.trim().parse::<IpAddr>(), prefix_part.trim().parse::<u8>()) {
                if let Some((low, high)) = crate::source::cidr_bounds(ip, prefix) {
                    return Self::Cidr { low, high };
                }
            }
            return Self::Invalid;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Self::ExactIp(ip);
        }
        let host = trimmed.trim_end_matches('.');
        if host.is_empty() {
            return Self::Invalid;
        }
        if let Some(suffix) = host.strip_prefix("*.") {
            if !suffix.is_empty() {
                return Self::WildcardSuffix(format!(".{}", suffix.to_ascii_lowercase()));
            }
            return Self::Invalid;
        }
        Self::Hostname(host.to_ascii_lowercase())
    }

    fn matches(&self, facts: &WatchFrameFacts<'_>) -> bool {
        match self {
            Self::ExactIp(ip) => facts.parsed.src_ip == Some(*ip) || facts.parsed.dst_ip == Some(*ip),
            Self::Cidr { low, high } => {
                facts.parsed.src_ip.is_some_and(|ip| ip >= *low && ip <= *high)
                    || facts.parsed.dst_ip.is_some_and(|ip| ip >= *low && ip <= *high)
            }
            Self::Hostname(expected) => {
                facts
                    .src_host
                    .is_some_and(|h| h.eq_ignore_ascii_case(expected))
                    || facts
                        .dst_host
                        .is_some_and(|h| h.eq_ignore_ascii_case(expected))
            }
            Self::WildcardSuffix(suffix) => {
                let check = |h: &str| {
                    h.len() > suffix.len()
                        && h.as_bytes()[h.len() - suffix.len()..]
                            .eq_ignore_ascii_case(suffix.as_bytes())
                };
                facts.src_host.is_some_and(check) || facts.dst_host.is_some_and(check)
            }
            Self::Invalid => false,
        }
    }
}

enum CompiledPred {
    Protocol(String),
    ProcessName(String),
    ProcessId(i32),
    Host(CompiledHost),
    Port(u16),
    PortRange { start: u16, end: u16 },
    DirectionInbound(bool),
    LengthRange { min: Option<u32>, max: Option<u32> },
    HasError,
}

struct CompiledTerm {
    negated: bool,
    pred: CompiledPred,
}

struct CompiledWatchMatcher {
    groups: Vec<Vec<Vec<CompiledTerm>>>,
}

struct WatchFrameFacts<'a> {
    parsed: &'a ParsedFrame,
    raw_eff_name: Option<&'a str>,
    raw_proc_name: Option<&'a str>,
    friendly_app_name: Option<&'a str>,
    eff_pid: Option<i32>,
    proc_pid: Option<i32>,
    src_host: Option<&'a str>,
    dst_host: Option<&'a str>,
    direction: Option<PacketDirection>,
    original_len: u32,
    had_error: bool,
}

impl CompiledWatchMatcher {
    fn from_matcher(matcher: &WatchMatcher) -> Self {
        let groups = matcher
            .groups
            .iter()
            .map(|group| {
                group
                    .iter()
                    .map(|row| {
                        row.iter()
                            .map(|term| {
                                let pred = match &term.pred {
                                    WatchPred::Protocol(p) => {
                                        CompiledPred::Protocol(p.trim().to_ascii_uppercase())
                                    }
                                    WatchPred::ProcessName(n) => {
                                        CompiledPred::ProcessName(n.trim().to_owned())
                                    }
                                    WatchPred::ProcessId(pid) => CompiledPred::ProcessId(*pid),
                                    WatchPred::Host(h) => {
                                        CompiledPred::Host(CompiledHost::parse(h))
                                    }
                                    WatchPred::Port(p) => CompiledPred::Port(*p),
                                    WatchPred::PortRange { start, end } => {
                                        CompiledPred::PortRange {
                                            start: *start,
                                            end: *end,
                                        }
                                    }
                                    WatchPred::DirectionInbound(inbound) => {
                                        CompiledPred::DirectionInbound(*inbound)
                                    }
                                    WatchPred::LengthRange { min, max } => {
                                        CompiledPred::LengthRange {
                                            min: *min,
                                            max: *max,
                                        }
                                    }
                                    WatchPred::HasError => CompiledPred::HasError,
                                };
                                CompiledTerm {
                                    negated: term.negated,
                                    pred,
                                }
                            })
                            .collect()
                    })
                    .collect()
            })
            .collect();
        Self { groups }
    }

    fn matches(&self, facts: &WatchFrameFacts<'_>) -> bool {
        if self.groups.is_empty() {
            return false;
        }
        self.groups.iter().all(|group| {
            !group.is_empty()
                && group.iter().any(|row| {
                    !row.is_empty()
                        && row.iter().all(|term| {
                            let hit = term.pred.matches(facts);
                            if term.negated {
                                !hit
                            } else {
                                hit
                            }
                        })
                })
        })
    }
}

impl CompiledPred {
    fn matches(&self, facts: &WatchFrameFacts<'_>) -> bool {
        match self {
            Self::Protocol(proto) => matches_watch_protocol(proto, facts.parsed),
            Self::ProcessName(expected) => matches_watch_process_name(
                expected,
                facts.raw_eff_name,
                facts.raw_proc_name,
                facts.friendly_app_name,
            ),
            Self::ProcessId(pid) => facts.eff_pid == Some(*pid) || facts.proc_pid == Some(*pid),
            Self::Host(host) => host.matches(facts),
            Self::Port(port) => {
                facts.parsed.src_port == Some(*port) || facts.parsed.dst_port == Some(*port)
            }
            Self::PortRange { start, end } => {
                facts
                    .parsed
                    .src_port
                    .is_some_and(|p| p >= *start && p <= *end)
                    || facts
                        .parsed
                        .dst_port
                        .is_some_and(|p| p >= *start && p <= *end)
            }
            Self::DirectionInbound(want_inbound) => match facts.direction {
                Some(PacketDirection::Inbound) => *want_inbound,
                Some(PacketDirection::Outbound) => !*want_inbound,
                None => false,
            },
            Self::LengthRange { min, max } => {
                min.is_none_or(|lo| facts.original_len >= lo)
                    && max.is_none_or(|hi| facts.original_len <= hi)
            }
            Self::HasError => facts.had_error,
        }
    }
}

fn matches_watch_protocol(expected_upper: &str, parsed: &ParsedFrame) -> bool {
    match expected_upper {
        "TCP" => {
            parsed.ip_proto == Some(6)
                || matches!(parsed.bucket, ProtocolBucket::Tcp | ProtocolBucket::Tls)
        }
        "UDP" => {
            parsed.ip_proto == Some(17)
                || matches!(parsed.bucket, ProtocolBucket::Udp | ProtocolBucket::Quic)
        }
        "TLS" | "HTTPS" | "SSL" => parsed.bucket == ProtocolBucket::Tls,
        "QUIC" | "HTTP3" | "H3" => parsed.bucket == ProtocolBucket::Quic,
        "DNS" => parsed.bucket == ProtocolBucket::Dns,
        "MDNS" => {
            parsed.bucket == ProtocolBucket::Dns
                && (parsed.src_port == Some(5353) || parsed.dst_port == Some(5353))
        }
        "HTTP" => {
            parsed.ip_proto == Some(6)
                && parsed.bucket == ProtocolBucket::Tcp
                && (parsed.src_port == Some(80)
                    || parsed.dst_port == Some(80)
                    || parsed.src_port == Some(8080)
                    || parsed.dst_port == Some(8080))
        }
        "ICMP" => parsed.bucket == ProtocolBucket::Icmp,
        "ICMPV4" => parsed.ip_proto == Some(1),
        "ICMPV6" => parsed.ip_proto == Some(58),
        "ARP" => parsed.label.eq_ignore_ascii_case("ARP"),
        "IPV4" => {
            matches!(parsed.src_ip, Some(IpAddr::V4(_))) || parsed.label.eq_ignore_ascii_case("IPv4")
        }
        "IPV6" => {
            matches!(parsed.src_ip, Some(IpAddr::V6(_))) || parsed.label.eq_ignore_ascii_case("IPv6")
        }
        other => parsed.label.eq_ignore_ascii_case(other),
    }
}

fn matches_watch_process_name(
    expected: &str,
    raw_eff_name: Option<&str>,
    raw_proc_name: Option<&str>,
    friendly_app_name: Option<&str>,
) -> bool {
    if expected.is_empty() {
        return false;
    }
    if friendly_app_name.is_some_and(|n| n.eq_ignore_ascii_case(expected)) {
        return true;
    }
    if raw_eff_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|n| n.eq_ignore_ascii_case(expected))
    {
        return true;
    }
    if let Some(proc_name) = raw_proc_name.map(str::trim).filter(|s| !s.is_empty()) {
        if proc_name.eq_ignore_ascii_case(expected) {
            return true;
        }
        if normalize_app_name(proc_name).eq_ignore_ascii_case(expected) {
            return true;
        }
    }
    false
}

struct TrackedWatch {
    rule: WatchRule,
    compiled: CompiledWatchMatcher,
    down_bytes: u64,
    up_bytes: u64,
    other_bytes: u64,
    frames: u64,
    errors: u64,
}

#[derive(Default)]
struct TelemetryState {
    next_app_id: u32,
    apps: HashMap<String, AppEntry>,
    unattributed_app: AppEntry,
    peers: HashMap<PeerKey, PeerEntry>,
    links: HashMap<LinkKey, LinkEntry>,
    flows: HashMap<FlowKey, FlowEntry>,
    host_cache: HashMap<IpAddr, HostEntry>,
    protocol_mix: ProtocolMix,
    errors: ErrorCounts,
    pub severe_errors: ErrorCounts,
    recent_alerts: Vec<StoredAlert>,
    watches: Vec<TrackedWatch>,
    last_decay_ns: Option<u64>,
}

pub(crate) fn friendly_process_name(raw: &str) -> String {
    normalize_app_name(raw).into_owned()
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn capitalize_if_all_lower(segment: &str) -> Cow<'_, str> {
    let has_ascii_alpha = segment.bytes().any(|b| b.is_ascii_alphabetic());
    let all_lower = has_ascii_alpha && !segment.bytes().any(|b| b.is_ascii_uppercase());
    if all_lower {
        let mut chars = segment.chars();
        match chars.next() {
            Some(first) => {
                let mut out = String::with_capacity(segment.len());
                out.extend(first.to_uppercase());
                out.push_str(chars.as_str());
                Cow::Owned(out)
            }
            None => Cow::Borrowed(""),
        }
    } else {
        Cow::Borrowed(segment)
    }
}

fn normalize_app_name(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Cow::Borrowed("");
    }

    if trimmed.contains('.') {
        let mut parts = trimmed.split('.').filter(|s| !s.is_empty());
        if let (Some(first), Some(second), Some(_)) = (parts.next(), parts.next(), parts.next()) {
            if REVERSE_DNS_PREFIXES
                .iter()
                .any(|p| first.eq_ignore_ascii_case(p))
            {
                if contains_ascii_case_insensitive(trimmed, "webkit") {
                    return Cow::Borrowed("Safari WebKit");
                }
                if contains_ascii_case_insensitive(trimmed, "tailscale") {
                    return Cow::Borrowed("Tailscale");
                }
                if contains_ascii_case_insensitive(trimmed, "clash") {
                    return Cow::Borrowed("Clash Verge");
                }
                if contains_ascii_case_insensitive(trimmed, "aldente") {
                    return Cow::Borrowed("AlDente");
                }
                if contains_ascii_case_insensitive(trimmed, "antigravity") {
                    return Cow::Borrowed("Antigravity");
                }
                if contains_ascii_case_insensitive(trimmed, "google.chrome") {
                    return Cow::Borrowed("Chrome");
                }

                let seg_count = trimmed.split('.').filter(|s| !s.is_empty()).count();
                let chosen = trimmed
                    .rsplit('.')
                    .filter(|s| !s.is_empty())
                    .take(seg_count.saturating_sub(1))
                    .find(|seg| {
                        !REVERSE_DNS_PREFIXES
                            .iter()
                            .any(|p| seg.eq_ignore_ascii_case(p))
                            && !GENERIC_BUNDLE_SUFFIXES
                                .iter()
                                .any(|s| seg.eq_ignore_ascii_case(s))
                    })
                    .unwrap_or(second);
                return capitalize_if_all_lower(chosen);
            }
        }
    }

    let stripped = trimmed
        .strip_suffix(".app")
        .filter(|s| !s.is_empty())
        .unwrap_or(trimmed);
    Cow::Borrowed(stripped)
}

pub(crate) struct LiveTelemetry {
    state: Mutex<TelemetryState>,
    total_error_frames: AtomicU64,
    total_warn_frames: AtomicU64,
}

impl Default for LiveTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveTelemetry {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(TelemetryState {
                next_app_id: 1,
                apps: HashMap::with_capacity(MAX_APPS),
                unattributed_app: AppEntry::default(),
                peers: HashMap::with_capacity(MAX_PEERS),
                links: HashMap::with_capacity(MAX_LINKS),
                flows: HashMap::with_capacity(MAX_FLOWS),
                host_cache: HashMap::with_capacity(MAX_HOST_CACHE),
                protocol_mix: ProtocolMix::default(),
                errors: ErrorCounts::default(),
                severe_errors: ErrorCounts::default(),
                recent_alerts: Vec::with_capacity(MAX_RECENT_ALERTS),
                watches: Vec::with_capacity(MAX_STATUS_WATCHES),
                last_decay_ns: None,
            }),
            total_error_frames: AtomicU64::new(0),
            total_warn_frames: AtomicU64::new(0),
        }
    }

    pub(crate) fn set_watches(&self, rules: &[WatchRule]) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let old = std::mem::take(&mut state.watches);
        let mut next = Vec::with_capacity(rules.len().min(MAX_STATUS_WATCHES));
        for rule in rules {
            if rule.id.is_empty() || rule.matcher.groups.is_empty() {
                continue;
            }
            if next.iter().any(|w: &TrackedWatch| w.rule.id == rule.id) {
                continue;
            }
            let compiled = CompiledWatchMatcher::from_matcher(&rule.matcher);
            if let Some(prev) = old.iter().find(|w| w.rule.id == rule.id) {
                next.push(TrackedWatch {
                    rule: rule.clone(),
                    compiled,
                    down_bytes: prev.down_bytes,
                    up_bytes: prev.up_bytes,
                    other_bytes: prev.other_bytes,
                    frames: prev.frames,
                    errors: prev.errors,
                });
            } else {
                next.push(TrackedWatch {
                    rule: rule.clone(),
                    compiled,
                    down_bytes: 0,
                    up_bytes: 0,
                    other_bytes: 0,
                    frames: 0,
                    errors: 0,
                });
            }
            if next.len() >= MAX_STATUS_WATCHES {
                break;
            }
        }
        state.watches = next;
    }

    pub(crate) fn watch_totals(&self) -> Vec<(String, u64, u64, u64, u64, u64)> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .watches
            .iter()
            .map(|w| {
                (
                    w.rule.id.clone(),
                    w.down_bytes,
                    w.up_bytes,
                    w.other_bytes,
                    w.frames,
                    w.errors,
                )
            })
            .collect()
    }

    pub(crate) fn error_warn_totals(&self) -> (u64, u64) {
        (
            self.total_error_frames.load(Ordering::Relaxed),
            self.total_warn_frames.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn clear_alerts(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.errors = ErrorCounts::default();
        state.severe_errors = ErrorCounts::default();
        state.recent_alerts.clear();
        state.unattributed_app.errors = 0;
        for app in state.apps.values_mut() {
            app.errors = 0;
        }
        for peer in state.peers.values_mut() {
            peer.errors = 0;
        }
        for link in state.links.values_mut() {
            link.has_error = false;
        }
        for watch in &mut state.watches {
            watch.errors = 0;
        }
        self.total_error_frames.store(0, Ordering::Relaxed);
        self.total_warn_frames.store(0, Ordering::Relaxed);
    }

    pub(crate) fn observe_batch(&self, frames: &[ObservedFrame]) {
        if frames.is_empty() {
            return;
        }
        let mut fallback_now_ns: Option<u64> = None;
        let mut batch_err_frames = 0u64;
        let mut batch_warn_frames = 0u64;

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for frame in frames {
            let bytes = u64::from(frame.observation.original_len);
            let time_ns = frame_time_ns(&frame.observation, &mut fallback_now_ns);
            state.maybe_decay(time_ns);

            let parsed = inspect_frame(
                frame.observation.linktype,
                &frame.observation.data,
                frame.direction,
                &mut |ip, host| state.record_host(ip, host, time_ns),
            );
            state.add_protocol_bytes(parsed.bucket, bytes);

            let mut pid_buf = [0u8; 24];
            let app_name = extract_app_name(frame, &mut pid_buf)
                .map(normalize_app_name)
                .filter(|s| !s.is_empty());
            let app_name_ref = app_name.as_deref();

            let mut frame_has_error = false;
            let mut frame_has_warn = false;
            for alert in parsed.alerts.into_iter().flatten() {
                state.record_error_count(alert.kind);
                let effective_severity =
                    state.record_recent_alert(alert, parsed.peer, app_name_ref, time_ns);
                if effective_severity >= 2 {
                    state.record_severe_error_count(alert.kind);
                    frame_has_error = true;
                } else if effective_severity == 1 {
                    frame_has_warn = true;
                }
            }
            if frame_has_error {
                batch_err_frames = batch_err_frames.saturating_add(1);
            } else if frame_has_warn {
                batch_warn_frames = batch_warn_frames.saturating_add(1);
            }

            let app_id = state.record_app(app_name_ref, frame.direction, bytes, frame_has_error, time_ns);

            if let Some(peer) = parsed.peer {
                state.record_peer(
                    peer,
                    parsed.label,
                    frame.direction,
                    bytes,
                    frame_has_error,
                    app_id,
                    time_ns,
                );
                state.record_link(app_id, peer, bytes, frame_has_error, time_ns);
            }

            if let Some(flow) = parsed.flow {
                state.record_flow(flow, bytes, time_ns);
            }

            if !state.watches.is_empty() {
                let state_ref = &mut *state;
                let attr = frame.attribution.as_ref();
                let raw_eff_name = attr
                    .and_then(|a| a.effective_process.as_ref())
                    .and_then(|p| p.name.as_deref());
                let raw_proc_name = attr
                    .and_then(|a| a.process.as_ref())
                    .and_then(|p| p.name.as_deref());
                let eff_pid = attr
                    .and_then(|a| a.effective_process.as_ref())
                    .and_then(|p| p.pid);
                let proc_pid = attr
                    .and_then(|a| a.process.as_ref())
                    .and_then(|p| p.pid);
                let src_host = parsed
                    .src_ip
                    .and_then(|ip| state_ref.host_cache.get(&ip))
                    .map(|h| h.host.as_str());
                let dst_host = parsed
                    .dst_ip
                    .and_then(|ip| state_ref.host_cache.get(&ip))
                    .map(|h| h.host.as_str());
                let facts = WatchFrameFacts {
                    parsed: &parsed,
                    raw_eff_name,
                    raw_proc_name,
                    friendly_app_name: app_name_ref,
                    eff_pid,
                    proc_pid,
                    src_host,
                    dst_host,
                    direction: frame.direction,
                    original_len: frame.observation.original_len,
                    had_error: frame_has_error,
                };
                for watch in &mut state_ref.watches {
                    if watch.compiled.matches(&facts) {
                        match frame.direction {
                            Some(PacketDirection::Inbound) => {
                                watch.down_bytes = watch.down_bytes.saturating_add(bytes);
                            }
                            Some(PacketDirection::Outbound) => {
                                watch.up_bytes = watch.up_bytes.saturating_add(bytes);
                            }
                            None => {
                                watch.other_bytes = watch.other_bytes.saturating_add(bytes);
                            }
                        }
                        watch.frames = watch.frames.saturating_add(1);
                        if frame_has_error {
                            watch.errors = watch.errors.saturating_add(1);
                        }
                    }
                }
            }
        }
        if batch_err_frames > 0 {
            self.total_error_frames
                .fetch_add(batch_err_frames, Ordering::Relaxed);
        }
        if batch_warn_frames > 0 {
            self.total_warn_frames
                .fetch_add(batch_warn_frames, Ordering::Relaxed);
        }
        drop(state);
    }

    pub(crate) fn snapshot(&self) -> TelemetrySnapshot {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (total_error_frames, total_warn_frames) = self.error_warn_totals();

        let mut named_apps: Vec<(&str, &AppEntry)> = state
            .apps
            .iter()
            .filter(|(_, entry)| entry.rolling_bytes > 0)
            .map(|(name, entry)| (name.as_str(), entry))
            .collect();
        let active_named_apps = named_apps.len();
        named_apps.sort_unstable_by(|(na, a), (nb, b)| {
            Reverse(a.rolling_bytes)
                .cmp(&Reverse(b.rolling_bytes))
                .then_with(|| na.cmp(nb))
        });

        let mut top_apps = Vec::with_capacity(SNAPSHOT_TOP_APPS);
        let mut top_app_ids = Vec::with_capacity(SNAPSHOT_TOP_APPS);
        let active_apps = if active_named_apps > 0 {
            for (name, entry) in named_apps.into_iter().take(SNAPSHOT_TOP_APPS) {
                top_apps.push(MiniAppNode {
                    name: name.to_owned(),
                    bytes: entry.rolling_bytes,
                    down_bytes: entry.rolling_down,
                    up_bytes: entry.rolling_up,
                    errors: entry.errors,
                });
                top_app_ids.push(entry.id);
            }
            active_named_apps
        } else if state.unattributed_app.rolling_bytes > 0 {
            let entry = &state.unattributed_app;
            top_apps.push(MiniAppNode {
                name: "其他进程".to_owned(),
                bytes: entry.rolling_bytes,
                down_bytes: entry.rolling_down,
                up_bytes: entry.rolling_up,
                errors: entry.errors,
            });
            top_app_ids.push(0);
            1
        } else {
            0
        };

        let mut active_peer_list: Vec<(PeerKey, &PeerEntry)> = state
            .peers
            .iter()
            .filter(|(_, entry)| entry.rolling_bytes > 0)
            .map(|(&key, entry)| (key, entry))
            .collect();
        let active_peers = active_peer_list.len();
        active_peer_list.sort_unstable_by(|(ka, a), (kb, b)| {
            Reverse(a.rolling_bytes)
                .cmp(&Reverse(b.rolling_bytes))
                .then_with(|| ka.cmp(kb))
        });

        let mut app_name_by_id: HashMap<u32, &str> = HashMap::with_capacity(state.apps.len());
        for (name, entry) in &state.apps {
            app_name_by_id.insert(entry.id, name.as_str());
        }

        let mut top_peers = Vec::with_capacity(SNAPSHOT_TOP_PEERS);
        let mut top_peer_keys = Vec::with_capacity(SNAPSHOT_TOP_PEERS);
        for (peer_key, entry) in active_peer_list.into_iter().take(SNAPSHOT_TOP_PEERS) {
            let mut best_app: Option<(u64, &str)> = None;
            for (link_key, link_entry) in &state.links {
                if link_key.peer == peer_key && link_key.app_id != 0 && link_entry.rolling_bytes > 0
                {
                    if let Some(&name) = app_name_by_id.get(&link_key.app_id) {
                        let replace = match best_app {
                            None => true,
                            Some((best_bytes, best_name)) => {
                                link_entry.rolling_bytes > best_bytes
                                    || (link_entry.rolling_bytes == best_bytes && name < best_name)
                            }
                        };
                        if replace {
                            best_app = Some((link_entry.rolling_bytes, name));
                        }
                    }
                }
            }
            let top_app = best_app
                .map(|(_, name)| name.to_owned())
                .or_else(|| {
                    (entry.last_named_app_id != 0)
                        .then(|| app_name_by_id.get(&entry.last_named_app_id).copied())
                        .flatten()
                        .map(str::to_owned)
                });
            let label = format_endpoint(peer_key.ip, peer_key.port);
            let display_label = match state.host_cache.get(&peer_key.ip) {
                Some(host_entry) => format_host_endpoint(&host_entry.host, peer_key.port),
                None => label.clone(),
            };
            top_peers.push(MiniPeerNode {
                label,
                display_label,
                protocol: entry.protocol.to_owned(),
                bytes: entry.rolling_bytes,
                down_bytes: entry.rolling_down,
                up_bytes: entry.rolling_up,
                errors: entry.errors,
                top_app,
            });
            top_peer_keys.push(peer_key);
        }

        let mut links = Vec::new();
        for (app_idx, &app_id) in top_app_ids.iter().enumerate() {
            for (peer_idx, &peer) in top_peer_keys.iter().enumerate() {
                if let Some(link) = state.links.get(&LinkKey { app_id, peer }) {
                    if link.rolling_bytes > 0 {
                        links.push(MiniLink {
                            app_idx,
                            peer_idx,
                            bytes: link.rolling_bytes,
                            has_error: link.has_error,
                        });
                    }
                }
            }
        }
        links.sort_unstable_by(|a, b| {
            Reverse(a.bytes)
                .cmp(&Reverse(b.bytes))
                .then_with(|| a.app_idx.cmp(&b.app_idx))
                .then_with(|| a.peer_idx.cmp(&b.peer_idx))
        });

        let active_flows = state.flows.values().filter(|e| e.rolling_bytes > 0).count();

        let recent_alerts = state
            .recent_alerts
            .iter()
            .take(SNAPSHOT_ALERTS)
            .map(|stored| {
                let mut alert = stored.alert.clone();
                if let Some(peer) = stored.peer {
                    if let Some(host_entry) = state.host_cache.get(&peer.ip) {
                        alert.endpoint = format_host_endpoint(&host_entry.host, peer.port);
                    }
                }
                alert
            })
            .collect();

        TelemetrySnapshot {
            active_apps,
            active_peers,
            active_flows,
            top_apps,
            top_peers,
            links,
            protocol_mix: state.protocol_mix,
            errors: state.errors,
            severe_errors: state.severe_errors,
            recent_alerts,
            total_error_frames,
            total_warn_frames,
        }
    }
}

impl TelemetryState {
    fn maybe_decay(&mut self, time_ns: u64) {
        let Some(last) = self.last_decay_ns else {
            self.last_decay_ns = Some(time_ns);
            return;
        };
        let elapsed = time_ns.saturating_sub(last);
        if elapsed < DECAY_INTERVAL_NS {
            return;
        }
        let steps_u64 = elapsed / DECAY_INTERVAL_NS;
        self.last_decay_ns = Some(last.saturating_add(steps_u64.saturating_mul(DECAY_INTERVAL_NS)));
        let shift = steps_u64.min(64) as u32;
        let decay = |v: &mut u64| {
            if shift >= 64 {
                *v = 0;
            } else {
                *v >>= shift;
            }
        };

        decay(&mut self.unattributed_app.rolling_bytes);
        decay(&mut self.unattributed_app.rolling_down);
        decay(&mut self.unattributed_app.rolling_up);
        if self.unattributed_app.rolling_bytes == 0 {
            self.unattributed_app.errors = 0;
        }

        self.apps.retain(|_, entry| {
            decay(&mut entry.rolling_bytes);
            decay(&mut entry.rolling_down);
            decay(&mut entry.rolling_up);
            entry.rolling_bytes > 0
        });
        self.peers.retain(|_, entry| {
            decay(&mut entry.rolling_bytes);
            decay(&mut entry.rolling_down);
            decay(&mut entry.rolling_up);
            entry.rolling_bytes > 0
        });
        self.links.retain(|key, entry| {
            decay(&mut entry.rolling_bytes);
            entry.rolling_bytes > 0 && self.peers.contains_key(&key.peer)
        });
        self.flows.retain(|_, entry| {
            decay(&mut entry.rolling_bytes);
            entry.rolling_bytes > 0
        });
    }

    fn add_protocol_bytes(&mut self, bucket: ProtocolBucket, bytes: u64) {
        match bucket {
            ProtocolBucket::Tcp => self.protocol_mix.tcp = self.protocol_mix.tcp.saturating_add(bytes),
            ProtocolBucket::Tls => self.protocol_mix.tls = self.protocol_mix.tls.saturating_add(bytes),
            ProtocolBucket::Quic => {
                self.protocol_mix.quic = self.protocol_mix.quic.saturating_add(bytes)
            }
            ProtocolBucket::Dns => self.protocol_mix.dns = self.protocol_mix.dns.saturating_add(bytes),
            ProtocolBucket::Udp => self.protocol_mix.udp = self.protocol_mix.udp.saturating_add(bytes),
            ProtocolBucket::Icmp => {
                self.protocol_mix.icmp = self.protocol_mix.icmp.saturating_add(bytes)
            }
            ProtocolBucket::Other => {
                self.protocol_mix.other = self.protocol_mix.other.saturating_add(bytes)
            }
        }
    }

    fn record_error_count(&mut self, kind: AlertKind) {
        match kind {
            AlertKind::TcpRst => self.errors.tcp_rst = self.errors.tcp_rst.saturating_add(1),
            AlertKind::TcpZeroWindow => {
                self.errors.tcp_zero_win = self.errors.tcp_zero_win.saturating_add(1)
            }
            AlertKind::IcmpError => self.errors.icmp_err = self.errors.icmp_err.saturating_add(1),
            AlertKind::DnsError => self.errors.dns_err = self.errors.dns_err.saturating_add(1),
            AlertKind::TlsAlert => self.errors.tls_alert = self.errors.tls_alert.saturating_add(1),
        }
    }

    fn record_severe_error_count(&mut self, kind: AlertKind) {
        match kind {
            AlertKind::TcpRst => {
                self.severe_errors.tcp_rst = self.severe_errors.tcp_rst.saturating_add(1)
            }
            AlertKind::TcpZeroWindow => {
                self.severe_errors.tcp_zero_win = self.severe_errors.tcp_zero_win.saturating_add(1)
            }
            AlertKind::IcmpError => {
                self.severe_errors.icmp_err = self.severe_errors.icmp_err.saturating_add(1)
            }
            AlertKind::DnsError => {
                self.severe_errors.dns_err = self.severe_errors.dns_err.saturating_add(1)
            }
            AlertKind::TlsAlert => {
                self.severe_errors.tls_alert = self.severe_errors.tls_alert.saturating_add(1)
            }
        }
    }

    fn record_app(
        &mut self,
        name: Option<&str>,
        direction: Option<PacketDirection>,
        bytes: u64,
        has_error: bool,
        time_ns: u64,
    ) -> u32 {
        let Some(name) = name else {
            accumulate_app(&mut self.unattributed_app, direction, bytes, has_error, time_ns);
            return 0;
        };
        if let Some(entry) = self.apps.get_mut(name) {
            accumulate_app(entry, direction, bytes, has_error, time_ns);
            return entry.id;
        }
        if self.apps.len() >= MAX_APPS {
            if let Some((evict_key, evict_id)) = self
                .apps
                .iter()
                .min_by_key(|(_, e)| (e.rolling_bytes, e.last_seen_ns))
                .map(|(k, e)| (k.clone(), e.id))
            {
                self.apps.remove(&evict_key);
                self.links.retain(|k, _| k.app_id != evict_id);
            }
        }
        let id = self.allocate_app_id();
        let mut entry = AppEntry {
            id,
            ..AppEntry::default()
        };
        accumulate_app(&mut entry, direction, bytes, has_error, time_ns);
        self.apps.insert(name.to_owned(), entry);
        id
    }

    fn allocate_app_id(&mut self) -> u32 {
        let mut id = self.next_app_id;
        if id == 0 {
            id = 1;
        }
        self.next_app_id = id.wrapping_add(1).max(1);
        id
    }

    #[allow(clippy::too_many_arguments)]
    fn record_peer(
        &mut self,
        peer: PeerKey,
        protocol: &'static str,
        direction: Option<PacketDirection>,
        bytes: u64,
        has_error: bool,
        app_id: u32,
        time_ns: u64,
    ) {
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.protocol = merge_protocol_label(entry.protocol, protocol);
            entry.rolling_bytes = entry.rolling_bytes.saturating_add(bytes);
            match direction {
                Some(PacketDirection::Inbound) => {
                    entry.rolling_down = entry.rolling_down.saturating_add(bytes);
                }
                Some(PacketDirection::Outbound) => {
                    entry.rolling_up = entry.rolling_up.saturating_add(bytes);
                }
                None => {}
            }
            if has_error {
                entry.errors = entry.errors.saturating_add(1);
            }
            if app_id != 0 {
                entry.last_named_app_id = app_id;
            }
            entry.last_seen_ns = entry.last_seen_ns.max(time_ns);
            return;
        }
        if self.peers.len() >= MAX_PEERS {
            if let Some(&evict_key) = self
                .peers
                .iter()
                .min_by_key(|(_, e)| (e.rolling_bytes, e.last_seen_ns))
                .map(|(k, _)| k)
            {
                self.peers.remove(&evict_key);
                self.links.retain(|k, _| k.peer != evict_key);
            }
        }
        let mut entry = PeerEntry {
            protocol,
            rolling_bytes: bytes,
            rolling_down: 0,
            rolling_up: 0,
            errors: u32::from(has_error),
            last_named_app_id: app_id,
            last_seen_ns: time_ns,
        };
        match direction {
            Some(PacketDirection::Inbound) => entry.rolling_down = bytes,
            Some(PacketDirection::Outbound) => entry.rolling_up = bytes,
            None => {}
        }
        self.peers.insert(peer, entry);
    }

    fn record_link(
        &mut self,
        app_id: u32,
        peer: PeerKey,
        bytes: u64,
        has_error: bool,
        time_ns: u64,
    ) {
        let key = LinkKey { app_id, peer };
        if let Some(entry) = self.links.get_mut(&key) {
            entry.rolling_bytes = entry.rolling_bytes.saturating_add(bytes);
            entry.has_error |= has_error;
            entry.last_seen_ns = entry.last_seen_ns.max(time_ns);
            return;
        }
        if self.links.len() >= MAX_LINKS {
            if let Some(&evict_key) = self
                .links
                .iter()
                .min_by_key(|(_, e)| (e.rolling_bytes, e.last_seen_ns))
                .map(|(k, _)| k)
            {
                self.links.remove(&evict_key);
            }
        }
        self.links.insert(
            key,
            LinkEntry {
                rolling_bytes: bytes,
                has_error,
                last_seen_ns: time_ns,
            },
        );
    }

    fn record_flow(&mut self, flow: FlowKey, bytes: u64, time_ns: u64) {
        if bytes == 0 {
            return;
        }
        if let Some(entry) = self.flows.get_mut(&flow) {
            entry.rolling_bytes = entry.rolling_bytes.saturating_add(bytes);
            entry.last_seen_ns = entry.last_seen_ns.max(time_ns);
            return;
        }
        if self.flows.len() >= MAX_FLOWS {
            if let Some(&evict_key) = self
                .flows
                .iter()
                .min_by_key(|(_, e)| (e.rolling_bytes, e.last_seen_ns))
                .map(|(k, _)| k)
            {
                self.flows.remove(&evict_key);
            }
        }
        self.flows.insert(
            flow,
            FlowEntry {
                rolling_bytes: bytes,
                last_seen_ns: time_ns,
            },
        );
    }

    fn record_host(&mut self, ip: IpAddr, raw_host: &str, time_ns: u64) {
        if ip.is_unspecified() {
            return;
        }
        let Some(valid) = validate_hostname_slice(raw_host) else {
            return;
        };
        let updated = if let Some(entry) = self.host_cache.get_mut(&ip) {
            entry.last_seen_ns = entry.last_seen_ns.max(time_ns);
            if entry.host.eq_ignore_ascii_case(valid) {
                false
            } else {
                entry.host.clear();
                entry.host.push_str(valid);
                entry.host.make_ascii_lowercase();
                true
            }
        } else {
            if self.host_cache.len() >= MAX_HOST_CACHE {
                if let Some(&evict_ip) = self
                    .host_cache
                    .iter()
                    .min_by_key(|(_, e)| e.last_seen_ns)
                    .map(|(k, _)| k)
                {
                    self.host_cache.remove(&evict_ip);
                }
            }
            self.host_cache.insert(
                ip,
                HostEntry {
                    host: valid.to_ascii_lowercase(),
                    last_seen_ns: time_ns,
                },
            );
            true
        };

        if updated {
            if let Some(entry) = self.host_cache.get(&ip) {
                let resolved = entry.host.as_str();
                for stored in &mut self.recent_alerts {
                    if let Some(peer) = stored.peer {
                        if peer.ip == ip {
                            stored.alert.endpoint = format_host_endpoint(resolved, peer.port);
                        }
                    }
                }
            }
        }
    }

    fn format_display_endpoint(&self, peer: PeerKey) -> String {
        match self.host_cache.get(&peer.ip) {
            Some(entry) => format_host_endpoint(&entry.host, peer.port),
            None => format_endpoint(peer.ip, peer.port),
        }
    }

    fn record_recent_alert(
        &mut self,
        alert: FrameAlert,
        peer: Option<PeerKey>,
        app_name: Option<&str>,
        time_ns: u64,
    ) -> u8 {
        let endpoint = match peer {
            Some(p) => self.format_display_endpoint(p),
            None => "未知端点".to_owned(),
        };
        if let Some(idx) = self.recent_alerts.iter().position(|existing| {
            existing.alert.kind == alert.kind
                && existing.peer == peer
                && time_ns.abs_diff(existing.alert.time_ns) <= ALERT_COALESCE_WINDOW_NS
        }) {
            let mut existing = self.recent_alerts.remove(idx);
            existing.alert.count = existing.alert.count.saturating_add(1);
            existing.alert.time_ns = existing.alert.time_ns.max(time_ns);
            existing.alert.endpoint = endpoint;
            let effective_severity = if alert.kind == AlertKind::TcpRst
                && existing.alert.count >= TCP_RST_ESCALATION_COUNT
            {
                2
            } else {
                alert.severity
            };
            if effective_severity > existing.alert.severity {
                existing.alert.severity = effective_severity;
                existing.alert.summary = alert.summary.to_owned();
            }
            if existing.alert.app.is_none() {
                existing.alert.app = app_name.map(str::to_owned);
            }
            self.recent_alerts.insert(0, existing);
            return effective_severity;
        }
        if self.recent_alerts.len() >= MAX_RECENT_ALERTS {
            self.recent_alerts.pop();
        }
        self.recent_alerts.insert(
            0,
            StoredAlert {
                peer,
                alert: RecentAlert {
                    kind: alert.kind,
                    severity: alert.severity,
                    summary: alert.summary.to_owned(),
                    endpoint,
                    app: app_name.map(str::to_owned),
                    time_ns,
                    count: 1,
                },
            },
        );
        alert.severity
    }
}

fn accumulate_app(
    entry: &mut AppEntry,
    direction: Option<PacketDirection>,
    bytes: u64,
    has_error: bool,
    time_ns: u64,
) {
    entry.rolling_bytes = entry.rolling_bytes.saturating_add(bytes);
    match direction {
        Some(PacketDirection::Inbound) => {
            entry.rolling_down = entry.rolling_down.saturating_add(bytes);
        }
        Some(PacketDirection::Outbound) => {
            entry.rolling_up = entry.rolling_up.saturating_add(bytes);
        }
        None => {}
    }
    if has_error {
        entry.errors = entry.errors.saturating_add(1);
    }
    entry.last_seen_ns = entry.last_seen_ns.max(time_ns);
}

fn merge_protocol_label(current: &'static str, next: &'static str) -> &'static str {
    match (current, next) {
        ("TLS", "TCP") | ("DNS", "TCP" | "UDP") | ("QUIC", "UDP") => current,
        _ => next,
    }
}

fn frame_time_ns(obs: &Observation, fallback_now_ns: &mut Option<u64>) -> u64 {
    if let Ok(Some(ns)) = obs.validated_timestamp_ns() {
        if let Ok(ts) = u64::try_from(ns) {
            return ts;
        }
    }
    *fallback_now_ns.get_or_insert_with(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or_default()
    })
}

fn extract_app_name<'a>(frame: &'a ObservedFrame, pid_buf: &'a mut [u8; 24]) -> Option<&'a str> {
    let attr = frame.attribution.as_ref()?;
    if let Some(name) = attr
        .effective_process
        .as_ref()
        .and_then(|p| p.name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(name);
    }
    if let Some(name) = attr
        .process
        .as_ref()
        .and_then(|p| p.name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(name);
    }
    let pid = attr
        .effective_process
        .as_ref()
        .and_then(|p| p.pid)
        .or_else(|| attr.process.as_ref().and_then(|p| p.pid))?;
    if pid == 0 {
        return Some("系统服务");
    }
    if pid > 0 {
        let mut cursor = std::io::Cursor::new(&mut pid_buf[..]);
        if write!(cursor, "PID {pid}").is_ok() {
            let len = cursor.position() as usize;
            return std::str::from_utf8(&pid_buf[..len]).ok();
        }
    }
    None
}

fn read_u16_be(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn match_loopback_family(linktype: u32, data: &[u8]) -> Option<u16> {
    if data.len() < 5 {
        return None;
    }
    let raw: [u8; 4] = data[0..4].try_into().ok()?;
    let ip_version = data[4] >> 4;
    let check = |family: u32| -> Option<u16> {
        match (family, ip_version) {
            (2, 4) => Some(ETH_IPV4),
            (10 | 24 | 28 | 30, 6) => Some(ETH_IPV6),
            _ => None,
        }
    };
    match linktype {
        DLT_LOOP => check(u32::from_be_bytes(raw)),
        DLT_NULL => check(u32::from_le_bytes(raw)).or_else(|| check(u32::from_be_bytes(raw))),
        _ => None,
    }
}

enum NetworkSlice<'a> {
    Ipv4(&'a [u8]),
    Ipv6(&'a [u8]),
    Arp(&'a [u8]),
}

fn locate_network_slice(linktype: u32, data: &[u8]) -> Option<NetworkSlice<'_>> {
    let (inner_dlt, inner_data) = if linktype == DLT_PKTAP || linktype == DLT_PKTAP_USER {
        let view = pktap::inner_frame_view(data)?;
        if view.linktype == DLT_PKTAP || view.linktype == DLT_PKTAP_USER {
            return None;
        }
        (view.linktype, data.get(view.payload_offset..)?)
    } else {
        (linktype, data)
    };

    let (mut ethertype, mut offset) = match inner_dlt {
        DLT_EN10MB => {
            if inner_data.len() < 14 {
                return None;
            }
            (read_u16_be(inner_data, 12)?, 14usize)
        }
        DLT_LINUX_SLL => {
            if inner_data.len() < 16 {
                return None;
            }
            (read_u16_be(inner_data, 14)?, 16usize)
        }
        DLT_LINUX_SLL2 => {
            if inner_data.len() < 20 {
                return None;
            }
            (read_u16_be(inner_data, 0)?, 20usize)
        }
        DLT_RAW | DLT_RAW_OPENBSD | DLT_IPV4 | DLT_IPV6 => {
            let ver = inner_data.first()? >> 4;
            return match (inner_dlt, ver) {
                (DLT_IPV6, 4) | (DLT_IPV4, 6) => None,
                (_, 4) => Some(NetworkSlice::Ipv4(inner_data)),
                (_, 6) => Some(NetworkSlice::Ipv6(inner_data)),
                _ => None,
            };
        }
        DLT_NULL | DLT_LOOP => {
            let et = match_loopback_family(inner_dlt, inner_data)?;
            let payload = inner_data.get(4..)?;
            return match et {
                ETH_IPV4 => Some(NetworkSlice::Ipv4(payload)),
                ETH_IPV6 => Some(NetworkSlice::Ipv6(payload)),
                _ => None,
            };
        }
        _ => return None,
    };

    let mut tags = 0usize;
    while VLAN_TYPES.contains(&ethertype) && tags < MAX_VLAN_TAGS {
        if inner_data.len().saturating_sub(offset) < 4 {
            return None;
        }
        ethertype = read_u16_be(inner_data, offset + 2)?;
        offset += 4;
        tags += 1;
    }

    let payload = inner_data.get(offset..)?;
    match ethertype {
        ETH_IPV4 => Some(NetworkSlice::Ipv4(payload)),
        ETH_IPV6 => Some(NetworkSlice::Ipv6(payload)),
        ETH_ARP => Some(NetworkSlice::Arp(payload)),
        _ => None,
    }
}

fn parse_ipv4(ip: &[u8]) -> Option<(IpAddr, IpAddr, u8, Option<&[u8]>)> {
    if ip.len() < 20 || (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ihl < 20 || ihl > ip.len() {
        return None;
    }
    let declared_len = usize::from(read_u16_be(ip, 2)?);
    let end = if declared_len == 0 {
        ip.len()
    } else if declared_len < ihl {
        return None;
    } else {
        declared_len.min(ip.len())
    };
    let proto = ip[9];
    let src = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]));
    let frag_off = read_u16_be(ip, 6)? & 0x1fff;
    let l4 = (frag_off == 0).then_some(&ip[ihl..end]);
    Some((src, dst, proto, l4))
}

fn parse_ipv6(ip: &[u8]) -> Option<(IpAddr, IpAddr, u8, Option<&[u8]>)> {
    if ip.len() < 40 || (ip[0] >> 4) != 6 {
        return None;
    }
    let payload_len = usize::from(read_u16_be(ip, 4)?);
    let end = if payload_len == 0 {
        ip.len()
    } else {
        40usize.saturating_add(payload_len).min(ip.len())
    };
    let bounded = &ip[..end];
    let src_bytes: [u8; 16] = bounded[8..24].try_into().ok()?;
    let dst_bytes: [u8; 16] = bounded[24..40].try_into().ok()?;
    let src = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst = IpAddr::V6(Ipv6Addr::from(dst_bytes));

    let mut pos = 40usize;
    let mut next_header = bounded[6];
    let mut valid_l4 = true;
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        let ext_len = match next_header {
            0 | 43 | 60 => {
                if pos + 2 > bounded.len() {
                    valid_l4 = false;
                    break;
                }
                (usize::from(bounded[pos + 1]) + 1) * 8
            }
            44 => {
                if pos + 8 > bounded.len() {
                    valid_l4 = false;
                    break;
                }
                8
            }
            51 => {
                if pos + 2 > bounded.len() {
                    valid_l4 = false;
                    break;
                }
                let ah_len = (usize::from(bounded[pos + 1]) + 2) * 4;
                if ah_len < 16 || ah_len % 8 != 0 {
                    valid_l4 = false;
                    break;
                }
                ah_len
            }
            _ => break,
        };
        if pos.checked_add(ext_len).is_none_or(|e| e > bounded.len()) {
            valid_l4 = false;
            break;
        }
        let nh = bounded[pos];
        if next_header == 44 {
            let frag_field = u16::from_be_bytes([bounded[pos + 2], bounded[pos + 3]]);
            let frag_off = frag_field >> 3;
            pos += ext_len;
            next_header = nh;
            if frag_off != 0 {
                valid_l4 = false;
                break;
            }
            continue;
        }
        pos += ext_len;
        next_header = nh;
    }

    let l4 = valid_l4.then_some(&bounded[pos..]);
    Some((src, dst, next_header, l4))
}

fn ip_significance(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                0
            } else if v4.is_loopback() {
                1
            } else if v4.is_link_local() {
                2
            } else if v4.is_private()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
            {
                3
            } else if v4.is_multicast() || v4.is_broadcast() {
                4
            } else {
                5
            }
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            if v6.is_unspecified() {
                0
            } else if v6.is_loopback() {
                1
            } else if (segs[0] & 0xffc0) == 0xfe80 {
                2
            } else if (segs[0] & 0xfe00) == 0xfc00 {
                3
            } else if v6.is_multicast() {
                4
            } else {
                5
            }
        }
    }
}

fn is_service_port(port: u16) -> bool {
    port < 1024 || matches!(port, 5353 | 8080 | 8443)
}

fn select_remote_endpoint(
    direction: Option<PacketDirection>,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: Option<u16>,
    dst_port: Option<u16>,
) -> PeerKey {
    match direction {
        Some(PacketDirection::Inbound) => PeerKey {
            ip: src_ip,
            port: src_port,
        },
        Some(PacketDirection::Outbound) => PeerKey {
            ip: dst_ip,
            port: dst_port,
        },
        None => {
            let src_sig = ip_significance(src_ip);
            let dst_sig = ip_significance(dst_ip);
            if src_sig > dst_sig {
                PeerKey {
                    ip: src_ip,
                    port: src_port,
                }
            } else if dst_sig > src_sig {
                PeerKey {
                    ip: dst_ip,
                    port: dst_port,
                }
            } else if let (Some(sp), Some(dp)) = (src_port, dst_port) {
                if is_service_port(sp) && !is_service_port(dp) {
                    PeerKey {
                        ip: src_ip,
                        port: src_port,
                    }
                } else {
                    PeerKey {
                        ip: dst_ip,
                        port: dst_port,
                    }
                }
            } else {
                PeerKey {
                    ip: dst_ip,
                    port: dst_port,
                }
            }
        }
    }
}

fn format_endpoint(ip: IpAddr, port: Option<u16>) -> String {
    match (ip, port) {
        (IpAddr::V4(v4), Some(p)) => format!("{v4}:{p}"),
        (IpAddr::V4(v4), None) => v4.to_string(),
        (IpAddr::V6(v6), Some(p)) => format!("[{v6}]:{p}"),
        (IpAddr::V6(v6), None) => v6.to_string(),
    }
}

fn format_host_endpoint(host: &str, port: Option<u16>) -> String {
    match port {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    }
}

fn validate_hostname_slice(raw: &str) -> Option<&str> {
    let trimmed = raw.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.starts_with('.') {
        return None;
    }
    let mut has_dot = false;
    let mut has_alpha = false;
    let mut prev_dot = false;
    for b in trimmed.bytes() {
        if b == b'.' {
            if prev_dot {
                return None;
            }
            has_dot = true;
            prev_dot = true;
        } else if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            if b.is_ascii_alphabetic() {
                has_alpha = true;
            }
            prev_dot = false;
        } else {
            return None;
        }
    }
    (has_dot && has_alpha).then_some(trimmed)
}

fn extract_tls_sni(payload: &[u8]) -> Option<&str> {
    if payload.len() < 9
        || payload[0] != 22
        || payload[1] != 0x03
        || payload[2] > 0x04
        || payload[5] != 1
    {
        return None;
    }
    let record_len = usize::from(read_u16_be(payload, 3)?);
    if record_len == 0 || record_len > usize::from(MAX_TLS_RECORD_LEN) {
        return None;
    }
    let record_end = 5usize.saturating_add(record_len).min(payload.len());
    let hs_len = (usize::from(payload[6]) << 16)
        | (usize::from(payload[7]) << 8)
        | usize::from(payload[8]);
    let hs_end = 9usize.saturating_add(hs_len).min(record_end);
    let body = payload.get(..hs_end)?;

    // ClientHello: legacy_version (2B) + random (32B)
    let mut pos = 9usize.checked_add(34)?;
    if pos >= body.len() {
        return None;
    }

    // session_id (1B len + payload)
    let sid_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(sid_len)?;

    // cipher_suites (2B len + payload)
    let cs_len = usize::from(read_u16_be(body, pos)?);
    pos = pos.checked_add(2)?.checked_add(cs_len)?;

    // compression_methods (1B len + payload)
    let cm_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(cm_len)?;

    // extensions (2B len + TLV entries)
    let ext_len = usize::from(read_u16_be(body, pos)?);
    pos = pos.checked_add(2)?;
    let ext_end = pos.saturating_add(ext_len).min(body.len());

    while pos.checked_add(4).is_some_and(|e| e <= ext_end) {
        let ext_type = read_u16_be(body, pos)?;
        let ext_size = usize::from(read_u16_be(body, pos + 2)?);
        pos += 4;
        let next_pos = pos.checked_add(ext_size)?;
        if next_pos > ext_end {
            return None;
        }
        if ext_type == 0x0000 {
            let ext = &body[pos..next_pos];
            if ext.len() < 2 {
                return None;
            }
            let list_len = usize::from(read_u16_be(ext, 0)?);
            let list_end = 2usize.saturating_add(list_len).min(ext.len());
            let mut ep = 2usize;
            while ep.checked_add(3).is_some_and(|e| e <= list_end) {
                let name_type = ext[ep];
                let name_len = usize::from(read_u16_be(ext, ep + 1)?);
                ep += 3;
                let name_end = ep.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == 0x00 {
                    let raw = std::str::from_utf8(&ext[ep..name_end]).ok()?;
                    return validate_hostname_slice(raw);
                }
                ep = name_end;
            }
            return None;
        }
        pos = next_pos;
    }
    None
}

fn parse_dns_name(dns: &[u8], start: usize) -> Option<(Option<String>, usize)> {
    let mut pos = start;
    let mut next_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut labels = 0usize;
    let mut name = String::new();
    let mut valid_name = true;

    loop {
        let len_byte = *dns.get(pos)?;
        if len_byte == 0 {
            let end = pos + 1;
            let out = valid_name
                .then(|| validate_hostname_slice(&name).map(|s| s.to_ascii_lowercase()))
                .flatten();
            return Some((out, next_offset.unwrap_or(end)));
        }
        match len_byte & 0xC0 {
            0xC0 => {
                if jumps >= MAX_DNS_JUMPS {
                    return None;
                }
                let b2 = *dns.get(pos + 1)?;
                let ptr = ((usize::from(len_byte & 0x3F)) << 8) | usize::from(b2);
                if ptr >= dns.len() || ptr == pos {
                    return None;
                }
                if next_offset.is_none() {
                    next_offset = Some(pos + 2);
                }
                pos = ptr;
                jumps += 1;
            }
            0x00 => {
                labels += 1;
                if labels > MAX_DNS_LABELS {
                    return None;
                }
                let label_len = usize::from(len_byte);
                let label_start = pos + 1;
                let label_end = label_start.checked_add(label_len)?;
                let label = dns.get(label_start..label_end)?;
                if valid_name {
                    let extra = label_len + usize::from(!name.is_empty());
                    if name.len().saturating_add(extra) > 128 {
                        valid_name = false;
                    } else if let Ok(s) = std::str::from_utf8(label) {
                        if !name.is_empty() {
                            name.push('.');
                        }
                        name.push_str(s);
                    } else {
                        valid_name = false;
                    }
                }
                pos = label_end;
            }
            _ => return None,
        }
    }
}

fn extract_dns_answers(dns: &[u8], on_host: &mut impl FnMut(IpAddr, &str)) {
    if dns.len() < 12 {
        return;
    }
    let flags = u16::from_be_bytes([dns[2], dns[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return;
    }
    let qdcount = usize::from(u16::from_be_bytes([dns[4], dns[5]]));
    let ancount = usize::from(u16::from_be_bytes([dns[6], dns[7]]));
    if ancount == 0 || qdcount > MAX_DNS_QUESTIONS {
        return;
    }

    let mut pos = 12usize;
    let mut qname: Option<String> = None;
    for i in 0..qdcount {
        let Some((parsed_name, after_name)) = parse_dns_name(dns, pos) else {
            return;
        };
        let Some(after_q) = after_name.checked_add(4) else {
            return;
        };
        if after_q > dns.len() {
            return;
        }
        if i == 0 && qdcount == 1 {
            qname = parsed_name;
        }
        pos = after_q;
    }

    for _ in 0..ancount.min(MAX_DNS_ANSWERS) {
        let Some((rr_name, after_name)) = parse_dns_name(dns, pos) else {
            return;
        };
        let Some(rdata_start) = after_name.checked_add(10) else {
            return;
        };
        if rdata_start > dns.len() {
            return;
        }
        let Some(rtype) = read_u16_be(dns, after_name) else {
            return;
        };
        let Some(rdlength) = read_u16_be(dns, after_name + 8).map(usize::from) else {
            return;
        };
        let Some(rdata_end) = rdata_start.checked_add(rdlength) else {
            return;
        };
        if rdata_end > dns.len() {
            return;
        }
        let rdata = &dns[rdata_start..rdata_end];
        let ip = match (rtype, rdlength) {
            (1, 4) => Some(IpAddr::V4(Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            ))),
            (28, 16) => match <[u8; 16]>::try_from(rdata) {
                Ok(bytes) => Some(IpAddr::V6(Ipv6Addr::from(bytes))),
                Err(_) => return,
            },
            _ => None,
        };
        if let Some(ip) = ip {
            if !ip.is_unspecified() {
                if let Some(host) = qname.as_deref().or(rr_name.as_deref()) {
                    on_host(ip, host);
                }
            }
        }
        pos = rdata_end;
    }
}

fn inspect_dns_error(dns: &[u8]) -> Option<FrameAlert> {
    if dns.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([dns[2], dns[3]]);
    if (flags & 0x8000) == 0 {
        return None;
    }
    match flags & 0x000F {
        1 => Some(FrameAlert {
            kind: AlertKind::DnsError,
            severity: 2,
            summary: "DNS FORMERR",
        }),
        2 => Some(FrameAlert {
            kind: AlertKind::DnsError,
            severity: 2,
            summary: "DNS SERVFAIL",
        }),
        3 => Some(FrameAlert {
            kind: AlertKind::DnsError,
            severity: 1,
            summary: "DNS NXDOMAIN",
        }),
        5 => Some(FrameAlert {
            kind: AlertKind::DnsError,
            severity: 2,
            summary: "DNS REFUSED",
        }),
        _ => None,
    }
}

fn inspect_frame(
    linktype: u32,
    data: &[u8],
    direction: Option<PacketDirection>,
    on_host: &mut impl FnMut(IpAddr, &str),
) -> ParsedFrame {
    let Some(net) = locate_network_slice(linktype, data) else {
        return ParsedFrame {
            bucket: ProtocolBucket::Other,
            label: "Other",
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            ip_proto: None,
            peer: None,
            flow: None,
            alerts: [None, None],
        };
    };

    let (src_ip, dst_ip, proto, l4) = match net {
        NetworkSlice::Arp(arp) => {
            let (peer, src_ip, dst_ip) = if arp.len() >= 28
                && read_u16_be(arp, 2) == Some(ETH_IPV4)
                && arp[4] == 6
                && arp[5] == 4
            {
                let sender = Ipv4Addr::new(arp[14], arp[15], arp[16], arp[17]);
                let target = Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]);
                let chosen = match direction {
                    Some(PacketDirection::Inbound) => sender,
                    _ => {
                        if !target.is_unspecified() {
                            target
                        } else {
                            sender
                        }
                    }
                };
                (
                    (!chosen.is_unspecified()).then_some(PeerKey {
                        ip: IpAddr::V4(chosen),
                        port: None,
                    }),
                    (!sender.is_unspecified()).then_some(IpAddr::V4(sender)),
                    (!target.is_unspecified()).then_some(IpAddr::V4(target)),
                )
            } else {
                (None, None, None)
            };
            return ParsedFrame {
                bucket: ProtocolBucket::Other,
                label: "ARP",
                src_ip,
                dst_ip,
                src_port: None,
                dst_port: None,
                ip_proto: None,
                peer,
                flow: None,
                alerts: [None, None],
            };
        }
        NetworkSlice::Ipv4(ip) => match parse_ipv4(ip) {
            Some(parts) => parts,
            None => {
                return ParsedFrame {
                    bucket: ProtocolBucket::Other,
                    label: "IPv4",
                    src_ip: None,
                    dst_ip: None,
                    src_port: None,
                    dst_port: None,
                    ip_proto: None,
                    peer: None,
                    flow: None,
                    alerts: [None, None],
                };
            }
        },
        NetworkSlice::Ipv6(ip) => match parse_ipv6(ip) {
            Some(parts) => parts,
            None => {
                return ParsedFrame {
                    bucket: ProtocolBucket::Other,
                    label: "IPv6",
                    src_ip: None,
                    dst_ip: None,
                    src_port: None,
                    dst_port: None,
                    ip_proto: None,
                    peer: None,
                    flow: None,
                    alerts: [None, None],
                };
            }
        },
    };

    let mut alerts = [None, None];
    let mut alert_len = 0usize;
    let mut push_alert = |alert: FrameAlert| {
        if alert_len < alerts.len() {
            alerts[alert_len] = Some(alert);
            alert_len += 1;
        }
    };

    match proto {
        1 => {
            if let Some(icmp) = l4 {
                if let Some(&icmp_type) = icmp.first() {
                    let icmp_code = icmp.get(1).copied();
                    let alert = match (icmp_type, icmp_code) {
                        (3, Some(3)) => Some((1u8, "ICMP 端口不可达")),
                        (3, _) => Some((2u8, "ICMP 目标不可达")),
                        (4, _) => Some((2u8, "ICMP 源抑制")),
                        (11, _) => Some((2u8, "ICMP 超时")),
                        (12, _) => Some((2u8, "ICMP 参数错误")),
                        _ => None,
                    };
                    if let Some((severity, summary)) = alert {
                        push_alert(FrameAlert {
                            kind: AlertKind::IcmpError,
                            severity,
                            summary,
                        });
                    }
                }
            }
            ParsedFrame {
                bucket: ProtocolBucket::Icmp,
                label: "ICMP",
                src_ip: Some(src_ip),
                dst_ip: Some(dst_ip),
                src_port: None,
                dst_port: None,
                ip_proto: Some(proto),
                peer: Some(select_remote_endpoint(direction, src_ip, dst_ip, None, None)),
                flow: Some(FlowKey::canonical(proto, src_ip, None, dst_ip, None)),
                alerts,
            }
        }
        58 => {
            if let Some(icmp) = l4 {
                if let Some(&icmp_type) = icmp.first() {
                    let icmp_code = icmp.get(1).copied();
                    let alert = match (icmp_type, icmp_code) {
                        (1, Some(4)) => Some((1u8, "ICMPv6 端口不可达")),
                        (1, _) => Some((2u8, "ICMPv6 目标不可达")),
                        // Type 2 (Packet Too Big) is routine Path MTU Discovery, not an error.
                        (3, _) => Some((2u8, "ICMPv6 超时")),
                        (4, _) => Some((2u8, "ICMPv6 参数错误")),
                        _ => None,
                    };
                    if let Some((severity, summary)) = alert {
                        push_alert(FrameAlert {
                            kind: AlertKind::IcmpError,
                            severity,
                            summary,
                        });
                    }
                }
            }
            ParsedFrame {
                bucket: ProtocolBucket::Icmp,
                label: "ICMPv6",
                src_ip: Some(src_ip),
                dst_ip: Some(dst_ip),
                src_port: None,
                dst_port: None,
                ip_proto: Some(proto),
                peer: Some(select_remote_endpoint(direction, src_ip, dst_ip, None, None)),
                flow: Some(FlowKey::canonical(proto, src_ip, None, dst_ip, None)),
                alerts,
            }
        }
        17 => {
            let (src_port, dst_port, payload) = match l4 {
                Some(udp) if udp.len() >= 8 => {
                    let sp = u16::from_be_bytes([udp[0], udp[1]]);
                    let dp = u16::from_be_bytes([udp[2], udp[3]]);
                    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
                    let end = if udp_len >= 8 {
                        udp_len.min(udp.len())
                    } else {
                        udp.len()
                    };
                    (Some(sp), Some(dp), &udp[8..end])
                }
                _ => (None, None, &[][..]),
            };
            let has_port = |p: u16| src_port == Some(p) || dst_port == Some(p);
            let (bucket, label) = if has_port(53) || has_port(5353) {
                if let Some(alert) = inspect_dns_error(payload) {
                    push_alert(alert);
                } else {
                    extract_dns_answers(payload, on_host);
                }
                (ProtocolBucket::Dns, "DNS")
            } else if has_port(443) || has_port(8443) {
                (ProtocolBucket::Quic, "QUIC")
            } else {
                (ProtocolBucket::Udp, "UDP")
            };
            ParsedFrame {
                bucket,
                label,
                src_ip: Some(src_ip),
                dst_ip: Some(dst_ip),
                src_port,
                dst_port,
                ip_proto: Some(proto),
                peer: Some(select_remote_endpoint(
                    direction, src_ip, dst_ip, src_port, dst_port,
                )),
                flow: Some(FlowKey::canonical(proto, src_ip, src_port, dst_ip, dst_port)),
                alerts,
            }
        }
        6 => {
            let (src_port, dst_port, payload) = match l4 {
                Some(tcp) if tcp.len() >= 20 => {
                    let sp = u16::from_be_bytes([tcp[0], tcp[1]]);
                    let dp = u16::from_be_bytes([tcp[2], tcp[3]]);
                    let data_offset = usize::from(tcp[12] >> 4) * 4;
                    let flags = tcp[13];
                    let window = u16::from_be_bytes([tcp[14], tcp[15]]);

                    if (flags & 0x04) != 0 {
                        push_alert(FrameAlert {
                            kind: AlertKind::TcpRst,
                            severity: 1,
                            summary: "TCP RST 连接重置",
                        });
                    } else if window == 0 && (flags & 0x05) == 0 && (flags & 0x10) != 0 {
                        push_alert(FrameAlert {
                            kind: AlertKind::TcpZeroWindow,
                            severity: 1,
                            summary: "TCP 零窗口拥塞",
                        });
                    }

                    let payload = if data_offset >= 20 && data_offset <= tcp.len() {
                        &tcp[data_offset..]
                    } else {
                        &[][..]
                    };
                    (Some(sp), Some(dp), payload)
                }
                _ => (None, None, &[][..]),
            };

            let peer = select_remote_endpoint(direction, src_ip, dst_ip, src_port, dst_port);

            let is_tls_record = payload.len() >= 5
                && (20..=23).contains(&payload[0])
                && payload[1] == 0x03
                && payload[2] <= 0x04
                && read_u16_be(payload, 3)
                    .is_some_and(|rec_len| rec_len > 0 && rec_len <= MAX_TLS_RECORD_LEN);

            if is_tls_record && payload[0] == 21 && payload.len() >= 7 {
                let rec_len = u16::from_be_bytes([payload[3], payload[4]]);
                let level = payload[5];
                let desc = payload[6];
                if rec_len >= 2 && desc != 0 && desc != 90 {
                    if level == 2 {
                        push_alert(FrameAlert {
                            kind: AlertKind::TlsAlert,
                            severity: 2,
                            summary: "TLS 致命告警",
                        });
                    } else if level == 1 {
                        push_alert(FrameAlert {
                            kind: AlertKind::TlsAlert,
                            severity: 1,
                            summary: "TLS 告警",
                        });
                    }
                }
            } else if is_tls_record
                && payload[0] == 22
                && direction != Some(PacketDirection::Inbound)
                && peer.ip == dst_ip
            {
                if let Some(sni) = extract_tls_sni(payload) {
                    on_host(dst_ip, sni);
                }
            }

            let has_port = |p: u16| src_port == Some(p) || dst_port == Some(p);
            let (bucket, label) = if has_port(53) || has_port(5353) {
                if payload.len() >= 14 {
                    if let Some(dns_len) = read_u16_be(payload, 0).map(usize::from) {
                        if dns_len >= 12 {
                            let end = 2usize.saturating_add(dns_len).min(payload.len());
                            let dns = &payload[2..end];
                            if let Some(alert) = inspect_dns_error(dns) {
                                push_alert(alert);
                            } else {
                                extract_dns_answers(dns, on_host);
                            }
                        }
                    }
                }
                (ProtocolBucket::Dns, "DNS")
            } else if has_port(443) || has_port(8443) || is_tls_record {
                (ProtocolBucket::Tls, "TLS")
            } else if has_port(853) {
                (ProtocolBucket::Dns, "DNS")
            } else {
                (ProtocolBucket::Tcp, "TCP")
            };

            ParsedFrame {
                bucket,
                label,
                src_ip: Some(src_ip),
                dst_ip: Some(dst_ip),
                src_port,
                dst_port,
                ip_proto: Some(proto),
                peer: Some(peer),
                flow: Some(FlowKey::canonical(proto, src_ip, src_port, dst_ip, dst_port)),
                alerts,
            }
        }
        _ => ParsedFrame {
            bucket: ProtocolBucket::Other,
            label: "IP",
            src_ip: Some(src_ip),
            dst_ip: Some(dst_ip),
            src_port: None,
            dst_port: None,
            ip_proto: Some(proto),
            peer: Some(select_remote_endpoint(direction, src_ip, dst_ip, None, None)),
            flow: Some(FlowKey::canonical(proto, src_ip, None, dst_ip, None)),
            alerts,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_analyzer_core::pktap::{ProcessAttribution, ProcessIdentity};

    fn make_obs(linktype: u32, data: Vec<u8>, time_ns: u64) -> Observation {
        Observation {
            timestamp_ticks: Some(time_ns),
            ticks_per_second: Some(1_000_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype,
            original_len: data.len() as u32,
            data,
        }
    }

    fn make_attr(process: Option<&str>, effective: Option<&str>) -> Option<ProcessAttribution> {
        Some(ProcessAttribution {
            process: process.map(|n| ProcessIdentity {
                pid: Some(100),
                name: Some(n.to_owned()),
            }),
            effective_process: effective.map(|n| ProcessIdentity {
                pid: Some(200),
                name: Some(n.to_owned()),
            }),
        })
    }

    fn eth_ipv4_packet(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 14 + 20 + l4.len()];
        buf[12..14].copy_from_slice(&ETH_IPV4.to_be_bytes());
        buf[14] = 0x45;
        let total = (20 + l4.len()) as u16;
        buf[16..18].copy_from_slice(&total.to_be_bytes());
        buf[22] = 64;
        buf[23] = proto;
        buf[26..30].copy_from_slice(&src);
        buf[30..34].copy_from_slice(&dst);
        buf[34..].copy_from_slice(l4);
        buf
    }

    fn eth_ipv6_packet(src: [u8; 16], dst: [u8; 16], next_hdr: u8, l4: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 14 + 40 + l4.len()];
        buf[12..14].copy_from_slice(&ETH_IPV6.to_be_bytes());
        buf[14] = 0x60;
        buf[18..20].copy_from_slice(&(l4.len() as u16).to_be_bytes());
        buf[20] = next_hdr;
        buf[21] = 64;
        buf[22..38].copy_from_slice(&src);
        buf[38..54].copy_from_slice(&dst);
        buf[54..].copy_from_slice(l4);
        buf
    }

    fn tcp_segment(sp: u16, dp: u16, flags: u8, window: u16, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 20 + payload.len()];
        buf[0..2].copy_from_slice(&sp.to_be_bytes());
        buf[2..4].copy_from_slice(&dp.to_be_bytes());
        buf[12] = 0x50;
        buf[13] = flags;
        buf[14..16].copy_from_slice(&window.to_be_bytes());
        buf[20..].copy_from_slice(payload);
        buf
    }

    fn udp_datagram(sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 8 + payload.len()];
        buf[0..2].copy_from_slice(&sp.to_be_bytes());
        buf[2..4].copy_from_slice(&dp.to_be_bytes());
        buf[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        buf[8..].copy_from_slice(payload);
        buf
    }

    fn wrap_pktap_v2(inner_dlt: u16, inner: &[u8]) -> Vec<u8> {
        let hdr_len = 40usize;
        let mut buf = vec![0u8; hdr_len + inner.len()];
        buf[0] = hdr_len as u8;
        buf[6..8].copy_from_slice(&inner_dlt.to_le_bytes());
        buf[36..40].copy_from_slice(&0x0008_0000u32.to_le_bytes());
        buf[hdr_len..].copy_from_slice(inner);
        buf
    }

    #[test]
    fn classifies_protocols_across_ethernet_vlan_ipv6_and_pktap() {
        let telemetry = LiveTelemetry::new();

        // 1. Ethernet + 802.1Q VLAN -> IPv4 TCP TLS on 443
        let tls_hello = [22u8, 0x03, 0x03, 0x00, 0x04, 1, 0, 0, 0];
        let tcp_443 = tcp_segment(54321, 443, 0x18, 4096, &tls_hello);
        let ipv4 = &eth_ipv4_packet([192, 168, 1, 10], [1, 1, 1, 1], 6, &tcp_443)[14..];
        let mut vlan_eth = vec![0u8; 18 + ipv4.len()];
        vlan_eth[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        vlan_eth[14..16].copy_from_slice(&100u16.to_be_bytes());
        vlan_eth[16..18].copy_from_slice(&ETH_IPV4.to_be_bytes());
        vlan_eth[18..].copy_from_slice(ipv4);
        let tls_len = vlan_eth.len() as u64;

        // 2. PKTAP (DLT 258) -> BSD NULL (DLT 0) -> IPv6 UDP QUIC on 443
        let quic = udp_datagram(55000, 443, &[0xc0, 0x00, 0x00, 0x00, 0x01]);
        let ipv6 = &eth_ipv6_packet(
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11],
            17,
            &quic,
        )[14..];
        let mut null_v6 = vec![0u8; 4 + ipv6.len()];
        null_v6[0..4].copy_from_slice(&30u32.to_le_bytes()); // AF_INET6 on Darwin
        null_v6[4..].copy_from_slice(ipv6);
        let pktap_quic = wrap_pktap_v2(0, &null_v6);
        let quic_len = pktap_quic.len() as u64;

        // 3. PKTAP (DLT 149) -> Raw IP (DLT 101) -> IPv4 ARP? No, Ethernet ARP directly
        let mut arp = vec![0u8; 14 + 28];
        arp[12..14].copy_from_slice(&ETH_ARP.to_be_bytes());
        arp[14..16].copy_from_slice(&1u16.to_be_bytes());
        arp[16..18].copy_from_slice(&ETH_IPV4.to_be_bytes());
        arp[18] = 6;
        arp[19] = 4;
        arp[28..32].copy_from_slice(&[192, 168, 1, 10]);
        arp[38..42].copy_from_slice(&[192, 168, 1, 1]);
        let pktap_arp = wrap_pktap_v2(1, &arp);
        let arp_len = pktap_arp.len() as u64;

        // 4. Plain TCP on port 80
        let http = eth_ipv4_packet(
            [192, 168, 1, 10],
            [93, 184, 216, 34],
            6,
            &tcp_segment(50001, 80, 0x10, 8192, b"GET / HTTP/1.1\r\n"),
        );
        let tcp_len = http.len() as u64;

        // 5. Plain UDP on port 123
        let ntp = eth_ipv4_packet(
            [192, 168, 1, 10],
            [162, 159, 200, 1],
            17,
            &udp_datagram(50002, 123, &[0u8; 16]),
        );
        let udp_len = ntp.len() as u64;

        let frames = vec![
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, vlan_eth, 1_000_000_000),
                attribution: make_attr(Some("nsurlsessiond"), Some("Safari")),
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_PKTAP, pktap_quic, 1_100_000_000),
                attribution: make_attr(Some("Chrome"), None),
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_PKTAP_USER, pktap_arp, 1_200_000_000),
                attribution: None,
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, http, 1_300_000_000),
                attribution: make_attr(Some("curl"), None),
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, ntp, 1_400_000_000),
                attribution: Some(ProcessAttribution {
                    process: Some(ProcessIdentity {
                        pid: Some(0),
                        name: None,
                    }),
                    effective_process: None,
                }),
                direction: Some(PacketDirection::Outbound),
            },
        ];

        telemetry.observe_batch(&frames);
        let snap = telemetry.snapshot();
        assert_eq!(snap.protocol_mix.tls, tls_len);
        assert_eq!(snap.protocol_mix.quic, quic_len);
        assert_eq!(snap.protocol_mix.other, arp_len);
        assert_eq!(snap.protocol_mix.tcp, tcp_len);
        assert_eq!(snap.protocol_mix.udp, udp_len);
        assert_eq!(
            snap.protocol_mix.total(),
            tls_len + quic_len + arp_len + tcp_len + udp_len
        );
        // Effective process ("Safari") wins over process ("nsurlsessiond"), pid 0 becomes "系统服务"
        assert_eq!(snap.active_apps, 4);
        assert!(snap
            .top_peers
            .iter()
            .any(|p| p.label == "[2606:4700:4700::1111]:443" && p.protocol == "QUIC"));
        assert!(snap.top_apps.iter().any(|a| a.name == "Safari"));
        assert_eq!(snap.errors.total(), 0);
        assert_eq!(telemetry.error_warn_totals(), (0, 0));
    }

    #[test]
    fn detects_tcp_rst_zero_window_icmp_dns_and_tls_alerts() {
        let telemetry = LiveTelemetry::new();

        // 1. Single TCP RST (routine warning, sev 1 until burst >= 5)
        let rst = eth_ipv4_packet(
            [93, 184, 216, 34],
            [192, 168, 1, 10],
            6,
            &tcp_segment(443, 51000, 0x14, 0, &[]),
        );

        // 2. TCP Zero Window with ACK and without RST/FIN (warn, sev 1)
        let zero_win = eth_ipv4_packet(
            [93, 184, 216, 34],
            [192, 168, 1, 10],
            6,
            &tcp_segment(80, 51001, 0x10, 0, &[]),
        );

        // 2b. FIN+ACK with window 0 must NOT trigger Zero Window
        let fin_zero = eth_ipv4_packet(
            [93, 184, 216, 34],
            [192, 168, 1, 10],
            6,
            &tcp_segment(80, 51001, 0x11, 0, &[]),
        );

        // 3. ICMPv4 Host Unreachable (type 3 code 1, error sev 2)
        let icmp4 = eth_ipv4_packet([8, 8, 8, 8], [192, 168, 1, 10], 1, &[3, 1, 0, 0, 0, 0, 0, 0]);

        // 4. ICMPv6 Time Exceeded (type 3, error sev 2)
        let icmp6 = eth_ipv6_packet(
            [0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88],
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            58,
            &[3, 0, 0, 0, 0, 0, 5, 0],
        );

        // 5. DNS NXDOMAIN (response rcode 3 -> warn, sev 1)
        let mut dns_nx = [0u8; 12];
        dns_nx[2..4].copy_from_slice(&0x8183u16.to_be_bytes());
        let udp_nx = eth_ipv4_packet(
            [1, 1, 1, 1],
            [192, 168, 1, 10],
            17,
            &udp_datagram(53, 52000, &dns_nx),
        );

        // 6. DNS SERVFAIL (response rcode 2 -> error, sev 2)
        let mut dns_sf = [0u8; 12];
        dns_sf[2..4].copy_from_slice(&0x8182u16.to_be_bytes());
        let udp_sf = eth_ipv4_packet(
            [8, 8, 4, 4],
            [192, 168, 1, 10],
            17,
            &udp_datagram(53, 52001, &dns_sf),
        );

        // 7. TLS Fatal Alert (content_type 21, 0x03 0x03, len 2, level 2, desc 40 handshake_failure)
        let tls_fatal = eth_ipv4_packet(
            [104, 16, 1, 1],
            [192, 168, 1, 10],
            6,
            &tcp_segment(443, 52002, 0x18, 4096, &[21, 0x03, 0x03, 0x00, 0x02, 2, 40]),
        );

        let frames = vec![
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, rst, 1_000_000_000),
                attribution: make_attr(Some("curl"), None),
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, zero_win, 2_000_000_000),
                attribution: make_attr(Some("curl"), None),
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, fin_zero, 2_500_000_000),
                attribution: make_attr(Some("curl"), None),
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, icmp4, 3_000_000_000),
                attribution: None,
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, icmp6, 4_000_000_000),
                attribution: None,
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, udp_nx, 5_000_000_000),
                attribution: make_attr(Some("mDNSResponder"), None),
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, udp_sf, 6_000_000_000),
                attribution: make_attr(Some("mDNSResponder"), None),
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, tls_fatal, 7_000_000_000),
                attribution: make_attr(Some("Safari"), None),
                direction: Some(PacketDirection::Inbound),
            },
        ];

        telemetry.observe_batch(&frames);
        let snap = telemetry.snapshot();
        assert_eq!(snap.errors.tcp_rst, 1);
        assert_eq!(snap.errors.tcp_zero_win, 1);
        assert_eq!(snap.errors.icmp_err, 2);
        assert_eq!(snap.errors.dns_err, 2);
        assert_eq!(snap.errors.tls_alert, 1);
        assert_eq!(snap.errors.total(), 7);
        assert_eq!(snap.severe_errors.tcp_rst, 0);
        assert_eq!(snap.severe_errors.tcp_zero_win, 0);
        assert_eq!(snap.severe_errors.icmp_err, 2);
        assert_eq!(snap.severe_errors.dns_err, 1);
        assert_eq!(snap.severe_errors.tls_alert, 1);
        assert_eq!(snap.severe_errors.total(), 4);
        // 4 error frames (ICMP4 host unreach, ICMP6 time exceeded, SERVFAIL, TLS fatal),
        // 3 warn frames (single RST, zero_win, NXDOMAIN)
        assert_eq!(telemetry.error_warn_totals(), (4, 3));
        assert_eq!(snap.total_error_frames, 4);
        assert_eq!(snap.total_warn_frames, 3);
        // Snapshot returns top 5 newest alerts in newest-first order
        assert_eq!(snap.recent_alerts.len(), 5);
        assert_eq!(snap.recent_alerts[0].kind, AlertKind::TlsAlert);
        assert_eq!(snap.recent_alerts[0].severity, 2);
        assert_eq!(snap.recent_alerts[0].summary, "TLS 致命告警");
        assert_eq!(snap.recent_alerts[0].endpoint, "104.16.1.1:443");
        assert_eq!(snap.recent_alerts[0].app.as_deref(), Some("Safari"));
        assert_eq!(snap.recent_alerts[1].kind, AlertKind::DnsError);
        assert_eq!(snap.recent_alerts[1].summary, "DNS SERVFAIL");
        assert_eq!(snap.recent_alerts[2].kind, AlertKind::DnsError);
        assert_eq!(snap.recent_alerts[2].summary, "DNS NXDOMAIN");
        assert_eq!(snap.recent_alerts[2].severity, 1);
        assert_eq!(snap.recent_alerts[3].kind, AlertKind::IcmpError);
        assert_eq!(snap.recent_alerts[4].kind, AlertKind::IcmpError);
    }

    #[test]
    fn coalesces_repeated_alerts_within_ten_seconds_and_splits_after() {
        let telemetry = LiveTelemetry::new();
        let make_rst = |t_sec: u64| ObservedFrame {
            observation: make_obs(
                DLT_EN10MB,
                eth_ipv4_packet(
                    [93, 184, 216, 34],
                    [192, 168, 1, 10],
                    6,
                    &tcp_segment(443, 55000, 0x04, 0, &[]),
                ),
                t_sec * 1_000_000_000,
            ),
            attribution: make_attr(Some("curl"), None),
            direction: Some(PacketDirection::Inbound),
        };

        telemetry.observe_batch(&[make_rst(10), make_rst(14), make_rst(19)]);
        let snap1 = telemetry.snapshot();
        assert_eq!(snap1.recent_alerts.len(), 1);
        assert_eq!(snap1.recent_alerts[0].count, 3);
        assert_eq!(snap1.recent_alerts[0].time_ns, 19_000_000_000);

        // 15 seconds later (> 10s window) creates a distinct alert entry
        telemetry.observe_batch(&[make_rst(35)]);
        let snap2 = telemetry.snapshot();
        assert_eq!(snap2.recent_alerts.len(), 2);
        assert_eq!(snap2.recent_alerts[0].count, 1);
        assert_eq!(snap2.recent_alerts[0].time_ns, 35_000_000_000);
        assert_eq!(snap2.recent_alerts[1].count, 3);
    }

    #[test]
    fn builds_top_five_topology_links_and_enforces_bounded_caps() {
        let telemetry = LiveTelemetry::new();
        let mut frames = Vec::new();
        // Feed 300 distinct flows across 150 distinct apps and 200 distinct peers to verify strict O(1) caps.
        for i in 0..300u32 {
            let app_idx = i % 150;
            let app_name = format!("app-{app_idx:03}");
            let payload_len = if i < 5 {
                900 - i as usize * 100
            } else {
                16
            };
            let peer_ip = [203, 0, 113, (i % 200) as u8 + 1];
            let src_port = 40000 + (i as u16);
            let pkt = eth_ipv4_packet(
                [192, 168, 1, 10],
                peer_ip,
                6,
                &tcp_segment(src_port, 443, 0x18, 4096, &vec![0u8; payload_len]),
            );
            frames.push(ObservedFrame {
                observation: make_obs(DLT_EN10MB, pkt, 1_000_000_000 + u64::from(i) * 1_000_000),
                attribution: make_attr(Some(&app_name), None),
                direction: Some(PacketDirection::Outbound),
            });
        }
        telemetry.observe_batch(&frames);

        {
            let state = telemetry.state.lock().unwrap();
            assert!(state.apps.len() <= MAX_APPS);
            assert!(state.peers.len() <= MAX_PEERS);
            assert!(state.links.len() <= MAX_LINKS);
            assert!(state.flows.len() <= MAX_FLOWS);
        }

        let snap = telemetry.snapshot();
        assert_eq!(snap.top_apps.len(), 5);
        assert_eq!(snap.top_peers.len(), 5);
        assert_eq!(snap.active_flows, MAX_FLOWS);
        assert_eq!(snap.top_apps[0].name, "app-000");
        assert_eq!(snap.top_apps[1].name, "app-001");
        assert_eq!(snap.top_apps[2].name, "app-002");
        assert_eq!(snap.top_apps[3].name, "app-003");
        assert_eq!(snap.top_apps[4].name, "app-004");
        assert!(!snap.links.is_empty());
        for link in &snap.links {
            assert!(link.app_idx < snap.top_apps.len());
            assert!(link.peer_idx < snap.top_peers.len());
            assert!(link.bytes > 0);
        }
        assert_eq!(snap.top_peers[0].top_app.as_deref(), Some("app-000"));
        assert_eq!(snap.top_peers[0].display_label, snap.top_peers[0].label);
    }

    #[test]
    fn unattributed_traffic_falls_back_cleanly_and_decays_over_time() {
        let telemetry = LiveTelemetry::new();
        let pkt_a = eth_ipv4_packet(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            17,
            &udp_datagram(54000, 443, &[0u8; 500]),
        );
        telemetry.observe_batch(&[ObservedFrame {
            observation: make_obs(DLT_EN10MB, pkt_a, 1_000_000_000),
            attribution: None,
            direction: None, // undirected: should pick public 1.1.1.1:443
        }]);
        let snap1 = telemetry.snapshot();
        assert_eq!(snap1.active_apps, 1);
        assert_eq!(snap1.top_apps[0].name, "其他进程");
        assert_eq!(snap1.top_peers[0].label, "1.1.1.1:443");
        assert_eq!(snap1.top_peers[0].top_app, None);
        assert_eq!(snap1.links.len(), 1);

        // 120 seconds later (4 decay intervals -> previous 542 bytes >> 4 = 33 bytes),
        // a smaller fresh flow to 8.8.8.8:443 overtakes the stale peer.
        let pkt_b = eth_ipv4_packet(
            [10, 0, 0, 2],
            [8, 8, 8, 8],
            17,
            &udp_datagram(54001, 443, &[0u8; 80]),
        );
        telemetry.observe_batch(&[ObservedFrame {
            observation: make_obs(DLT_EN10MB, pkt_b, 121_000_000_000),
            attribution: None,
            direction: None,
        }]);
        let snap2 = telemetry.snapshot();
        assert_eq!(snap2.top_peers[0].label, "8.8.8.8:443");
        assert!(snap2.top_peers[0].bytes > snap2.top_peers[1].bytes);
        // Cumulative protocol_mix is never decayed.
        assert_eq!(snap2.protocol_mix.quic, (14 + 20 + 8 + 500) + (14 + 20 + 8 + 80));
    }

    #[test]
    fn handles_sll_sll2_raw_ip_loop_pktap_v1_dns_refused_tls_warning_and_truncated() {
        let telemetry = LiveTelemetry::new();

        // Linux SLL (113) -> IPv4 DNS REFUSED (rcode 5 -> error sev 2)
        let mut dns_refused = [0u8; 12];
        dns_refused[2..4].copy_from_slice(&0x8185u16.to_be_bytes());
        let ip_dns = &eth_ipv4_packet(
            [9, 9, 9, 9],
            [192, 168, 1, 20],
            17,
            &udp_datagram(53, 53000, &dns_refused),
        )[14..];
        let mut sll = vec![0u8; 16 + ip_dns.len()];
        sll[14..16].copy_from_slice(&ETH_IPV4.to_be_bytes());
        sll[16..].copy_from_slice(ip_dns);

        // Linux SLL2 (276) -> IPv4 DNS FORMERR (rcode 1 -> error sev 2)
        let mut dns_formerr = [0u8; 12];
        dns_formerr[2..4].copy_from_slice(&0x8181u16.to_be_bytes());
        let ip_dns2 = &eth_ipv4_packet(
            [1, 0, 0, 1],
            [192, 168, 1, 20],
            17,
            &udp_datagram(53, 53001, &dns_formerr),
        )[14..];
        let mut sll2 = vec![0u8; 20 + ip_dns2.len()];
        sll2[0..2].copy_from_slice(&ETH_IPV4.to_be_bytes());
        sll2[20..].copy_from_slice(ip_dns2);

        // Raw IP (101) -> IPv4 TLS genuine warning alert (level 1, desc 100 no_renegotiation -> warn sev 1)
        let raw_tls_warn = eth_ipv4_packet(
            [104, 16, 2, 2],
            [192, 168, 1, 20],
            6,
            &tcp_segment(443, 53002, 0x18, 4096, &[21, 0x03, 0x03, 0x00, 0x02, 1, 100]),
        )[14..]
            .to_vec();

        // OpenBSD LOOP (108, big-endian AF_INET=2) -> IPv4 TCP
        let ip_tcp = &eth_ipv4_packet(
            [192, 168, 1, 20],
            [198, 51, 100, 10],
            6,
            &tcp_segment(53003, 8080, 0x10, 4096, b"hello"),
        )[14..];
        let mut bsd_loop = vec![0u8; 4 + ip_tcp.len()];
        bsd_loop[0..4].copy_from_slice(&2u32.to_be_bytes());
        bsd_loop[4..].copy_from_slice(ip_tcp);

        // PKTAP v1 (108-byte header) -> Raw IPv4 (101) ICMP Time Exceeded (type 11)
        let ip_icmp = &eth_ipv4_packet(
            [203, 0, 113, 9],
            [192, 168, 1, 20],
            1,
            &[11, 0, 0, 0, 0, 0, 0, 0],
        )[14..];
        let mut pktap_v1 = vec![0u8; 108 + ip_icmp.len()];
        pktap_v1[0..4].copy_from_slice(&108u32.to_le_bytes());
        pktap_v1[4..8].copy_from_slice(&1u32.to_le_bytes());
        pktap_v1[8..12].copy_from_slice(&DLT_RAW.to_le_bytes());
        pktap_v1[108..].copy_from_slice(ip_icmp);

        // Truncated/garbage frame must never panic
        let garbage = vec![0xffu8; 3];

        let frames = vec![
            ObservedFrame {
                observation: make_obs(DLT_LINUX_SLL, sll, 1_000_000_000),
                attribution: None,
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_LINUX_SLL2, sll2, 2_000_000_000),
                attribution: None,
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_RAW, raw_tls_warn, 3_000_000_000),
                attribution: None,
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_LOOP, bsd_loop, 4_000_000_000),
                attribution: None,
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_PKTAP, pktap_v1, 5_000_000_000),
                attribution: None,
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, garbage, 6_000_000_000),
                attribution: None,
                direction: None,
            },
        ];

        telemetry.observe_batch(&frames);
        let snap = telemetry.snapshot();
        assert_eq!(snap.errors.dns_err, 2);
        assert_eq!(snap.errors.tls_alert, 1);
        assert_eq!(snap.errors.icmp_err, 1);
        // 3 errors (REFUSED, FORMERR, ICMP Time Exceeded), 1 warning (TLS warning)
        assert_eq!(telemetry.error_warn_totals(), (3, 1));
        assert!(snap.protocol_mix.dns > 0);
        assert!(snap.protocol_mix.tls > 0);
        assert!(snap.protocol_mix.tcp > 0);
        assert!(snap.protocol_mix.icmp > 0);
        assert_eq!(snap.protocol_mix.other, 3);
        assert!(snap.recent_alerts.iter().any(|a| a.summary == "DNS REFUSED"));
        assert!(snap.recent_alerts.iter().any(|a| a.summary == "DNS FORMERR"));
        assert!(snap.recent_alerts.iter().any(|a| a.summary == "TLS 告警" && a.severity == 1));
    }

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let host = sni.as_bytes();
        // SNI extension body: list_len(2) + type(1) + name_len(2) + name
        let sni_entry_len = 1 + 2 + host.len();
        let mut sni_ext = Vec::with_capacity(4 + 2 + sni_entry_len);
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&((2 + sni_entry_len) as u16).to_be_bytes());
        sni_ext.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        // Add a dummy preceding extension (supported_versions 0x002b) to test TLV walking
        let dummy_ext: [u8; 7] = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&dummy_ext);
        extensions.extend_from_slice(&sni_ext);

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        ch.extend_from_slice(&[0xaa; 32]); // random
        ch.push(0x04); // session_id_len = 4
        ch.extend_from_slice(&[1, 2, 3, 4]);
        ch.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites_len = 4
        ch.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
        ch.push(0x01); // compression_methods_len = 1
        ch.push(0x00);
        ch.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        ch.extend_from_slice(&extensions);

        let hs_len = ch.len();
        let rec_len = 4 + hs_len;
        let mut record = Vec::with_capacity(5 + rec_len);
        record.push(22); // Handshake
        record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer version
        record.extend_from_slice(&(rec_len as u16).to_be_bytes());
        record.push(1); // ClientHello
        record.push(((hs_len >> 16) & 0xff) as u8);
        record.push(((hs_len >> 8) & 0xff) as u8);
        record.push((hs_len & 0xff) as u8);
        record.extend_from_slice(&ch);
        record
    }

    fn encode_dns_labels(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn build_dns_a_aaaa_response(
        qname: &str,
        a_ips: &[[u8; 4]],
        aaaa_ips: &[[u8; 16]],
    ) -> Vec<u8> {
        let ancount = (a_ips.len() + aaaa_ips.len()) as u16;
        let mut dns = Vec::new();
        dns.extend_from_slice(&0x1234u16.to_be_bytes()); // ID
        dns.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, NOERROR
        dns.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        dns.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
        dns.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        dns.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

        // Question at offset 12 (0x000C)
        dns.extend_from_slice(&encode_dns_labels(qname));
        dns.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
        dns.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN

        for ip in a_ips {
            dns.extend_from_slice(&[0xC0, 0x0C]); // compressed pointer -> offset 12
            dns.extend_from_slice(&1u16.to_be_bytes()); // TYPE=A
            dns.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
            dns.extend_from_slice(&60u32.to_be_bytes()); // TTL
            dns.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH=4
            dns.extend_from_slice(ip);
        }
        for ip in aaaa_ips {
            dns.extend_from_slice(&[0xC0, 0x0C]); // compressed pointer -> offset 12
            dns.extend_from_slice(&28u16.to_be_bytes()); // TYPE=AAAA
            dns.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
            dns.extend_from_slice(&60u32.to_be_bytes()); // TTL
            dns.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH=16
            dns.extend_from_slice(ip);
        }
        dns
    }

    #[test]
    fn friendly_process_name_normalizes_reverse_dns_and_preserves_plain_names() {
        assert_eq!(friendly_process_name("io.tailscale.ipn.macsys"), "Tailscale");
        assert_eq!(
            friendly_process_name("com.apple.WebKit.Networking"),
            "Safari WebKit"
        );
        assert_eq!(
            friendly_process_name("io.github.clash-verge-rev.clash-verge-rev"),
            "Clash Verge"
        );
        assert_eq!(
            friendly_process_name("com.apphousekitchen.aldente-pro.helper"),
            "AlDente"
        );
        assert_eq!(
            friendly_process_name("com.google.antigravity.agent"),
            "Antigravity"
        );
        assert_eq!(friendly_process_name("com.google.Chrome.helper"), "Chrome");
        assert_eq!(friendly_process_name("com.acme.foobar.helper"), "Foobar");
        assert_eq!(friendly_process_name("com.acme.MyTool.xpc"), "MyTool");
        assert_eq!(friendly_process_name("verge-mihomo"), "verge-mihomo");
        assert_eq!(friendly_process_name("WeType"), "WeType");
        assert_eq!(friendly_process_name("curl"), "curl");
        assert_eq!(friendly_process_name("Safari.app"), "Safari");
        assert_eq!(friendly_process_name("mDNSResponder"), "mDNSResponder");

        // Multiple WebKit helper bundle IDs merge cleanly into one friendly app node & alert.
        let telemetry = LiveTelemetry::new();
        let pkt1 = eth_ipv4_packet(
            [192, 168, 1, 10],
            [1, 1, 1, 1],
            6,
            &tcp_segment(50010, 443, 0x18, 4096, &[0u8; 64]),
        );
        let pkt2 = eth_ipv4_packet(
            [1, 1, 1, 1],
            [192, 168, 1, 10],
            6,
            &tcp_segment(443, 50010, 0x14, 0, &[]),
        );
        telemetry.observe_batch(&[
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, pkt1, 1_000_000_000),
                attribution: make_attr(Some("com.apple.WebKit.Networking"), None),
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, pkt2, 2_000_000_000),
                attribution: make_attr(Some("com.apple.WebKit.WebContent"), None),
                direction: Some(PacketDirection::Inbound),
            },
        ]);
        let snap = telemetry.snapshot();
        assert_eq!(snap.active_apps, 1);
        assert_eq!(snap.top_apps[0].name, "Safari WebKit");
        assert_eq!(snap.top_peers[0].top_app.as_deref(), Some("Safari WebKit"));
        assert_eq!(snap.recent_alerts[0].app.as_deref(), Some("Safari WebKit"));
    }

    #[test]
    fn passive_tls_sni_enriches_peer_display_label_and_retroactive_alerts() {
        let telemetry = LiveTelemetry::new();

        // Alert happens BEFORE TLS SNI is observed -> initially raw IP:port.
        let rst = eth_ipv4_packet(
            [140, 82, 121, 6],
            [192, 168, 1, 10],
            6,
            &tcp_segment(443, 55001, 0x14, 0, &[]),
        );
        telemetry.observe_batch(&[ObservedFrame {
            observation: make_obs(DLT_EN10MB, rst, 1_000_000_000),
            attribution: make_attr(Some("io.tailscale.ipn.macsys"), None),
            direction: Some(PacketDirection::Inbound),
        }]);
        let snap_before = telemetry.snapshot();
        assert_eq!(snap_before.top_peers[0].label, "140.82.121.6:443");
        assert_eq!(snap_before.top_peers[0].display_label, "140.82.121.6:443");
        assert_eq!(snap_before.recent_alerts[0].endpoint, "140.82.121.6:443");
        assert_eq!(snap_before.recent_alerts[0].app.as_deref(), Some("Tailscale"));

        // Outbound TLS ClientHello carrying SNI "API.GitHub.COM" learns mapping & retroactively updates alert.
        let ch = build_tls_client_hello("API.GitHub.COM");
        let ch_pkt = eth_ipv4_packet(
            [192, 168, 1, 10],
            [140, 82, 121, 6],
            6,
            &tcp_segment(55002, 443, 0x18, 4096, &ch),
        );
        telemetry.observe_batch(&[ObservedFrame {
            observation: make_obs(DLT_EN10MB, ch_pkt, 2_000_000_000),
            attribution: make_attr(Some("io.tailscale.ipn.macsys"), None),
            direction: Some(PacketDirection::Outbound),
        }]);
        let snap_after = telemetry.snapshot();
        assert_eq!(snap_after.top_peers[0].label, "140.82.121.6:443");
        assert_eq!(snap_after.top_peers[0].display_label, "api.github.com:443");
        assert_eq!(snap_after.recent_alerts[0].endpoint, "api.github.com:443");

        // Follow-up RST within 10s coalesces with the retroactively enriched alert.
        let rst2 = eth_ipv4_packet(
            [140, 82, 121, 6],
            [192, 168, 1, 10],
            6,
            &tcp_segment(443, 55002, 0x14, 0, &[]),
        );
        telemetry.observe_batch(&[ObservedFrame {
            observation: make_obs(DLT_EN10MB, rst2, 5_000_000_000),
            attribution: make_attr(Some("io.tailscale.ipn.macsys"), None),
            direction: Some(PacketDirection::Inbound),
        }]);
        let snap_coalesced = telemetry.snapshot();
        assert_eq!(snap_coalesced.recent_alerts.len(), 1);
        assert_eq!(snap_coalesced.recent_alerts[0].count, 2);
        assert_eq!(snap_coalesced.recent_alerts[0].endpoint, "api.github.com:443");

        // Inbound TLS ClientHello to local IP must NOT poison host_cache with local IP.
        let inbound_ch = build_tls_client_hello("local.server.test");
        let inbound_pkt = eth_ipv4_packet(
            [198, 51, 100, 7],
            [192, 168, 1, 10],
            6,
            &tcp_segment(55009, 443, 0x18, 4096, &inbound_ch),
        );
        telemetry.observe_batch(&[ObservedFrame {
            observation: make_obs(DLT_EN10MB, inbound_pkt, 6_000_000_000),
            attribution: None,
            direction: Some(PacketDirection::Inbound),
        }]);
        assert!(!telemetry
            .state
            .lock()
            .unwrap()
            .host_cache
            .contains_key(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));
    }

    #[test]
    fn passive_dns_a_and_aaaa_responses_with_compression_pointer_resolve_peers() {
        let telemetry = LiveTelemetry::new();
        let v6_ip: [u8; 16] = [
            0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ];
        let dns = build_dns_a_aaaa_response("cloudflare-dns.com", &[[1, 1, 1, 1]], &[v6_ip]);
        let dns_pkt = eth_ipv4_packet(
            [8, 8, 8, 8],
            [192, 168, 1, 10],
            17,
            &udp_datagram(53, 53010, &dns),
        );
        let tcp_v4 = eth_ipv4_packet(
            [192, 168, 1, 10],
            [1, 1, 1, 1],
            6,
            &tcp_segment(53011, 443, 0x18, 4096, &[0u8; 300]),
        );
        let udp_v6 = eth_ipv6_packet(
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            v6_ip,
            17,
            &udp_datagram(53012, 443, &[0u8; 200]),
        );

        telemetry.observe_batch(&[
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, dns_pkt, 1_000_000_000),
                attribution: make_attr(Some("mDNSResponder"), None),
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, tcp_v4, 2_000_000_000),
                attribution: make_attr(Some("curl"), None),
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, udp_v6, 3_000_000_000),
                attribution: make_attr(Some("curl"), None),
                direction: Some(PacketDirection::Outbound),
            },
        ]);

        let snap = telemetry.snapshot();
        let v4_peer = snap
            .top_peers
            .iter()
            .find(|p| p.label == "1.1.1.1:443")
            .expect("v4 peer present");
        assert_eq!(v4_peer.display_label, "cloudflare-dns.com:443");

        let v6_peer = snap
            .top_peers
            .iter()
            .find(|p| p.label == "[2606:4700:4700::1111]:443")
            .expect("v6 peer present");
        assert_eq!(v6_peer.display_label, "cloudflare-dns.com:443");

        // TCP DNS response (with 2-byte length prefix) + CNAME chain resolves to question QNAME.
        let mut tcp_dns_body = Vec::new();
        tcp_dns_body.extend_from_slice(&0x5678u16.to_be_bytes()); // ID
        tcp_dns_body.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, NOERROR
        tcp_dns_body.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        tcp_dns_body.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2 (CNAME + A)
        tcp_dns_body.extend_from_slice(&0u16.to_be_bytes());
        tcp_dns_body.extend_from_slice(&0u16.to_be_bytes());
        tcp_dns_body.extend_from_slice(&encode_dns_labels("www.example.com"));
        tcp_dns_body.extend_from_slice(&1u16.to_be_bytes());
        tcp_dns_body.extend_from_slice(&1u16.to_be_bytes());
        // Answer 1: CNAME -> edge.cdn.net
        let cname_target = encode_dns_labels("edge.cdn.net");
        tcp_dns_body.extend_from_slice(&[0xC0, 0x0C]);
        tcp_dns_body.extend_from_slice(&5u16.to_be_bytes()); // TYPE=CNAME
        tcp_dns_body.extend_from_slice(&1u16.to_be_bytes());
        tcp_dns_body.extend_from_slice(&60u32.to_be_bytes());
        tcp_dns_body.extend_from_slice(&(cname_target.len() as u16).to_be_bytes());
        let cname_rdata_offset = tcp_dns_body.len();
        tcp_dns_body.extend_from_slice(&cname_target);
        // Answer 2: A for edge.cdn.net -> 93.184.216.34
        tcp_dns_body.extend_from_slice(&[0xC0, cname_rdata_offset as u8]);
        tcp_dns_body.extend_from_slice(&1u16.to_be_bytes()); // TYPE=A
        tcp_dns_body.extend_from_slice(&1u16.to_be_bytes());
        tcp_dns_body.extend_from_slice(&60u32.to_be_bytes());
        tcp_dns_body.extend_from_slice(&4u16.to_be_bytes());
        tcp_dns_body.extend_from_slice(&[93, 184, 216, 34]);

        let mut tcp_dns_payload = Vec::with_capacity(2 + tcp_dns_body.len());
        tcp_dns_payload.extend_from_slice(&(tcp_dns_body.len() as u16).to_be_bytes());
        tcp_dns_payload.extend_from_slice(&tcp_dns_body);
        let tcp_dns_pkt = eth_ipv4_packet(
            [8, 8, 4, 4],
            [192, 168, 1, 10],
            6,
            &tcp_segment(53, 53099, 0x18, 4096, &tcp_dns_payload),
        );
        telemetry.observe_batch(&[ObservedFrame {
            observation: make_obs(DLT_EN10MB, tcp_dns_pkt, 4_000_000_000),
            attribution: make_attr(Some("mDNSResponder"), None),
            direction: Some(PacketDirection::Inbound),
        }]);
        assert_eq!(
            telemetry
                .state
                .lock()
                .unwrap()
                .host_cache
                .get(&IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
                .map(|e| e.host.as_str()),
            Some("www.example.com")
        );

        // Host cache stays strictly bounded at MAX_HOST_CACHE.
        let mut flood = Vec::with_capacity(300);
        for i in 0..300u32 {
            let domain = format!("host-{i:03}.example.net");
            let ip = [198, 51, ((i >> 8) as u8) + 1, (i & 0xff) as u8];
            let resp = build_dns_a_aaaa_response(&domain, &[ip], &[]);
            let pkt = eth_ipv4_packet(
                [8, 8, 8, 8],
                [192, 168, 1, 10],
                17,
                &udp_datagram(53, 54000, &resp),
            );
            flood.push(ObservedFrame {
                observation: make_obs(DLT_EN10MB, pkt, 5_000_000_000 + u64::from(i) * 1_000),
                attribution: None,
                direction: Some(PacketDirection::Inbound),
            });
        }
        telemetry.observe_batch(&flood);
        assert!(telemetry.state.lock().unwrap().host_cache.len() <= MAX_HOST_CACHE);
    }

    #[test]
    fn malformed_dns_pointer_loops_and_truncated_tls_client_hello_never_panic() {
        // 1. Self-pointing DNS compression pointer at offset 12 -> 0xC00C
        let mut dns_self_loop = vec![0u8; 16];
        dns_self_loop[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        dns_self_loop[4..6].copy_from_slice(&1u16.to_be_bytes());
        dns_self_loop[6..8].copy_from_slice(&1u16.to_be_bytes());
        dns_self_loop[12..14].copy_from_slice(&[0xC0, 0x0C]);
        let mut found = Vec::new();
        extract_dns_answers(&dns_self_loop, &mut |ip, host| {
            found.push((ip, host.to_owned()))
        });
        assert!(found.is_empty());

        // 2. Two-node ping-pong DNS pointer loop: offset 12 -> 14, offset 14 -> 12
        let mut dns_ping_pong = vec![0u8; 24];
        dns_ping_pong[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        dns_ping_pong[4..6].copy_from_slice(&1u16.to_be_bytes());
        dns_ping_pong[6..8].copy_from_slice(&1u16.to_be_bytes());
        dns_ping_pong[12..14].copy_from_slice(&[0xC0, 0x0E]);
        dns_ping_pong[14..16].copy_from_slice(&[0xC0, 0x0C]);
        extract_dns_answers(&dns_ping_pong, &mut |ip, host| {
            found.push((ip, host.to_owned()))
        });
        assert!(found.is_empty());

        // 3. Out-of-bounds pointer and truncated answer RDATA
        let mut dns_oob = vec![0u8; 18];
        dns_oob[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        dns_oob[6..8].copy_from_slice(&5u16.to_be_bytes());
        dns_oob[12..14].copy_from_slice(&[0xC0, 0xFF]);
        extract_dns_answers(&dns_oob, &mut |ip, host| found.push((ip, host.to_owned())));
        assert!(found.is_empty());

        // 4. Every prefix truncation of a valid TLS ClientHello must never panic.
        let full_ch = build_tls_client_hello("safe.example.org");
        assert_eq!(extract_tls_sni(&full_ch), Some("safe.example.org"));
        for cut in 0..full_ch.len() {
            let res = extract_tls_sni(&full_ch[..cut]);
            assert!(res.is_none(), "truncated prefix len {cut} unexpectedly matched");
        }

        // 5. Also verify truncated ClientHello & DNS loop through full observe_batch pipeline.
        let telemetry = LiveTelemetry::new();
        let bad_dns_frame = eth_ipv4_packet(
            [1, 1, 1, 1],
            [192, 168, 1, 10],
            17,
            &udp_datagram(53, 54321, &dns_ping_pong),
        );
        let bad_tls_frame = eth_ipv4_packet(
            [192, 168, 1, 10],
            [93, 184, 216, 34],
            6,
            &tcp_segment(54322, 443, 0x18, 4096, &full_ch[..20]),
        );
        telemetry.observe_batch(&[
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, bad_dns_frame, 1_000_000_000),
                attribution: None,
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, bad_tls_frame, 2_000_000_000),
                attribution: None,
                direction: Some(PacketDirection::Outbound),
            },
        ]);
        assert!(telemetry.state.lock().unwrap().host_cache.is_empty());
    }

    #[test]
    fn active_flows_deduplicates_bidirectional_five_tuples_and_decays_to_zero() {
        let telemetry = LiveTelemetry::new();
        // Outbound and inbound packets on the SAME 5-tuple count as 1 flow.
        let out_1 = eth_ipv4_packet(
            [192, 168, 1, 10],
            [1, 1, 1, 1],
            6,
            &tcp_segment(51000, 443, 0x18, 4096, &[0u8; 64]),
        );
        let in_1 = eth_ipv4_packet(
            [1, 1, 1, 1],
            [192, 168, 1, 10],
            6,
            &tcp_segment(443, 51000, 0x18, 4096, &[0u8; 64]),
        );
        // Second ephemeral port to same peer counts as a 2nd distinct flow.
        let out_2 = eth_ipv4_packet(
            [192, 168, 1, 10],
            [1, 1, 1, 1],
            6,
            &tcp_segment(51001, 443, 0x18, 4096, &[0u8; 64]),
        );
        telemetry.observe_batch(&[
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, out_1, 1_000_000_000),
                attribution: make_attr(Some("Safari"), None),
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, in_1, 1_100_000_000),
                attribution: make_attr(Some("Safari"), None),
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, out_2, 1_200_000_000),
                attribution: make_attr(Some("Safari"), None),
                direction: Some(PacketDirection::Outbound),
            },
        ]);
        let snap1 = telemetry.snapshot();
        assert_eq!(snap1.active_peers, 1);
        assert_eq!(snap1.active_flows, 2);

        // After 64 * 30s = 1920s, old flows decay to 0 and are evicted; 1 new flow remains.
        let fresh = eth_ipv4_packet(
            [192, 168, 1, 10],
            [8, 8, 8, 8],
            17,
            &udp_datagram(52000, 443, &[0u8; 40]),
        );
        telemetry.observe_batch(&[ObservedFrame {
            observation: make_obs(DLT_EN10MB, fresh, 2_000_000_000_000),
            attribution: make_attr(Some("Chrome"), None),
            direction: Some(PacketDirection::Outbound),
        }]);
        let snap2 = telemetry.snapshot();
        assert_eq!(snap2.active_flows, 1);
    }

    #[test]
    fn alarm_fatigue_ignores_tls_close_and_icmpv6_pmtu_downgrades_port_unreach_and_escalates_rst_burst() {
        let telemetry = LiveTelemetry::new();

        // 1. TLS close_notify (desc=0) & user_canceled (desc=90) must be completely ignored.
        let tls_close_warn = eth_ipv4_packet(
            [104, 16, 1, 1],
            [192, 168, 1, 10],
            6,
            &tcp_segment(443, 51010, 0x18, 4096, &[21, 0x03, 0x03, 0x00, 0x02, 1, 0]),
        );
        let tls_close_fatal = eth_ipv4_packet(
            [104, 16, 1, 1],
            [192, 168, 1, 10],
            6,
            &tcp_segment(443, 51011, 0x18, 4096, &[21, 0x03, 0x03, 0x00, 0x02, 2, 0]),
        );
        let tls_user_canceled = eth_ipv4_packet(
            [104, 16, 1, 1],
            [192, 168, 1, 10],
            6,
            &tcp_segment(443, 51012, 0x18, 4096, &[21, 0x03, 0x03, 0x00, 0x02, 1, 90]),
        );

        // 2. ICMPv6 Packet Too Big (type=2) must be completely ignored (routine PMTUD).
        let icmp6_ptb = eth_ipv6_packet(
            [0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88],
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            58,
            &[2, 0, 0, 0, 0, 0, 5, 0],
        );

        telemetry.observe_batch(&[
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, tls_close_warn, 1_000_000_000),
                attribution: make_attr(Some("Safari"), None),
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, tls_close_fatal, 1_100_000_000),
                attribution: make_attr(Some("Safari"), None),
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, tls_user_canceled, 1_200_000_000),
                attribution: make_attr(Some("Safari"), None),
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, icmp6_ptb, 1_300_000_000),
                attribution: None,
                direction: Some(PacketDirection::Inbound),
            },
        ]);
        let snap0 = telemetry.snapshot();
        assert_eq!(snap0.errors.total(), 0);
        assert!(snap0.recent_alerts.is_empty());
        assert_eq!(telemetry.error_warn_totals(), (0, 0));

        // 3. Routine ICMPv4 Port Unreachable (3/3) & ICMPv6 Port Unreachable (1/4) -> severity=1 warnings.
        let icmp4_port_unreach =
            eth_ipv4_packet([8, 8, 8, 8], [192, 168, 1, 10], 1, &[3, 3, 0, 0, 0, 0, 0, 0]);
        let icmp6_port_unreach = eth_ipv6_packet(
            [0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x44],
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            58,
            &[1, 4, 0, 0, 0, 0, 0, 0],
        );
        telemetry.observe_batch(&[
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, icmp4_port_unreach, 2_000_000_000),
                attribution: None,
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, icmp6_port_unreach, 2_100_000_000),
                attribution: None,
                direction: Some(PacketDirection::Inbound),
            },
        ]);
        let snap_icmp = telemetry.snapshot();
        assert_eq!(snap_icmp.errors.icmp_err, 2);
        assert_eq!(snap_icmp.severe_errors.icmp_err, 0);
        assert_eq!(snap_icmp.severe_errors.total(), 0);
        assert_eq!(telemetry.error_warn_totals(), (0, 2));
        assert!(snap_icmp.recent_alerts.iter().all(|a| a.severity == 1));

        // 4. TCP RST burst escalation: first 4 RSTs within 10s stay severity=1 warnings
        // with 0 error frames and 0 app/peer errors; 5th & 6th escalate to severity=2 errors.
        let make_rst = |t_sec: u64, peer_ip: [u8; 4]| ObservedFrame {
            observation: make_obs(
                DLT_EN10MB,
                eth_ipv4_packet(
                    peer_ip,
                    [192, 168, 1, 10],
                    6,
                    &tcp_segment(443, 55000 + (t_sec as u16), 0x14, 0, &[]),
                ),
                t_sec * 1_000_000_000,
            ),
            attribution: make_attr(Some("verge-mihomo"), None),
            direction: Some(PacketDirection::Inbound),
        };

        telemetry.observe_batch(&[
            make_rst(10, [93, 184, 216, 34]),
            make_rst(11, [93, 184, 216, 34]),
            make_rst(12, [93, 184, 216, 34]),
            make_rst(13, [93, 184, 216, 34]),
        ]);
        let snap4 = telemetry.snapshot();
        assert_eq!(telemetry.error_warn_totals(), (0, 6)); // 2 ICMP port unreach + 4 RST warns
        assert_eq!(snap4.errors.tcp_rst, 4);
        assert_eq!(snap4.severe_errors.tcp_rst, 0);
        assert_eq!(snap4.severe_errors.total(), 0);
        assert_eq!(snap4.recent_alerts[0].kind, AlertKind::TcpRst);
        assert_eq!(snap4.recent_alerts[0].count, 4);
        assert_eq!(snap4.recent_alerts[0].severity, 1);
        let app4 = snap4
            .top_apps
            .iter()
            .find(|a| a.name == "verge-mihomo")
            .unwrap();
        assert_eq!(app4.errors, 0);
        let peer4 = snap4
            .top_peers
            .iter()
            .find(|p| p.label == "93.184.216.34:443")
            .unwrap();
        assert_eq!(peer4.errors, 0);

        // 5th & 6th RSTs within 10s escalate to severity=2 error!
        telemetry.observe_batch(&[
            make_rst(14, [93, 184, 216, 34]),
            make_rst(15, [93, 184, 216, 34]),
        ]);
        let snap6 = telemetry.snapshot();
        assert_eq!(telemetry.error_warn_totals(), (2, 6));
        assert_eq!(snap6.errors.tcp_rst, 6);
        assert_eq!(snap6.severe_errors.tcp_rst, 2);
        assert_eq!(snap6.severe_errors.total(), 2);
        assert_eq!(snap6.recent_alerts[0].kind, AlertKind::TcpRst);
        assert_eq!(snap6.recent_alerts[0].count, 6);
        assert_eq!(snap6.recent_alerts[0].severity, 2);
        let app6 = snap6
            .top_apps
            .iter()
            .find(|a| a.name == "verge-mihomo")
            .unwrap();
        assert_eq!(app6.errors, 2);
        let peer6 = snap6
            .top_peers
            .iter()
            .find(|p| p.label == "93.184.216.34:443")
            .unwrap();
        assert_eq!(peer6.errors, 2);

        // A single RST to a DIFFERENT peer does not inherit the burst escalation.
        telemetry.observe_batch(&[make_rst(16, [198, 51, 100, 9])]);
        let snap_other = telemetry.snapshot();
        assert_eq!(telemetry.error_warn_totals(), (2, 7));
        assert_eq!(snap_other.errors.tcp_rst, 7);
        assert_eq!(snap_other.severe_errors.tcp_rst, 2);
        assert_eq!(snap_other.recent_alerts[0].endpoint, "198.51.100.9:443");
        assert_eq!(snap_other.recent_alerts[0].count, 1);
        assert_eq!(snap_other.recent_alerts[0].severity, 1);
    }

    #[test]
    fn compile_watch_rule_translates_predicates_deterministically_and_rejects_empty() {
        use crate::source::{
            packet_filter::{
                DecodedField, FilterCondition, FilterMode, FilterPredicate, FilterRelation,
                PacketFilterSet,
            },
            Address, AddressDirection, AddressMatcher, AppKey,
        };
        use protocol_analyzer_core::{TransportFlowKey, TransportProtocol};
        use protocol_analyzer_paged_history::membership::Group;
        use std::net::SocketAddr;

        // Empty filter -> None.
        assert!(compile_watch_rule("Empty".into(), 0, &PacketFilterSet::default()).is_none());

        // MAC-only / unsupported-only filter -> None.
        let mac_only = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Address {
                    direction: AddressDirection::Either,
                    matcher: AddressMatcher::Exact(Address::Mac([1, 2, 3, 4, 5, 6])),
                },
            }],
        )
        .unwrap();
        assert!(compile_watch_rule("MAC".into(), 0, &mac_only).is_none());

        // Compound rule compiles deterministically and deduplicates ID across identical rules.
        let filter_a = PacketFilterSet::from_rows(vec![
            vec![
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("tls".into()),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Port {
                        direction: AddressDirection::Either,
                        range: 443..=443,
                    },
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Address {
                        direction: AddressDirection::Destination,
                        matcher: AddressMatcher::Cidr {
                            network: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                            prefix: 24,
                        },
                    },
                },
                FilterCondition {
                    relation: FilterRelation::IsNot,
                    predicate: FilterPredicate::ProcessName("Chrome".into()),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Direction(PacketDirection::Outbound),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::CapturedLength(64..=1500),
                },
            ],
            vec![
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Application(Some(AppKey {
                        effective: false,
                        pid: Some(4242),
                        name: None,
                    })),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::ProcessId(4242),
                },
            ],
        ])
        .unwrap();

        let compiled_a1 = compile_watch_rule("Rule A".into(), 1, &filter_a).unwrap();
        let compiled_a2 = compile_watch_rule("Rule A Renamed".into(), 3, &filter_a).unwrap();
        assert_eq!(compiled_a1.id, compiled_a2.id);
        assert_eq!(compiled_a1.rule_json, compiled_a2.rule_json);
        assert_eq!(compiled_a1.matcher.groups.len(), 1);
        assert_eq!(compiled_a1.matcher.groups[0].len(), 2);
        let row0 = &compiled_a1.matcher.groups[0][0];
        assert!(row0.contains(&WatchTerm {
            negated: false,
            pred: WatchPred::Protocol("TLS".into()),
        }));
        assert!(row0.contains(&WatchTerm {
            negated: false,
            pred: WatchPred::Port(443),
        }));
        assert!(row0.contains(&WatchTerm {
            negated: false,
            pred: WatchPred::Host("198.51.100.0/24".into()),
        }));
        assert!(row0.contains(&WatchTerm {
            negated: true,
            pred: WatchPred::ProcessName("Chrome".into()),
        }));
        assert!(row0.contains(&WatchTerm {
            negated: false,
            pred: WatchPred::DirectionInbound(false),
        }));
        assert!(row0.contains(&WatchTerm {
            negated: false,
            pred: WatchPred::LengthRange {
                min: Some(64),
                max: Some(1500),
            },
        }));
        assert_eq!(
            compiled_a1.matcher.groups[0][1],
            vec![WatchTerm {
                negated: false,
                pred: WatchPred::ProcessId(4242),
            }]
        );

        // TransportFlow expands into protocol + both endpoint IPs & ports.
        let flow = PacketFilterSet::for_transport_flow(TransportFlowKey {
            section: 0,
            interface: 0,
            protocol: TransportProtocol::Tcp,
            a: SocketAddr::from(([192, 168, 1, 10], 51234)),
            b: SocketAddr::from(([1, 1, 1, 1], 443)),
            vlan: None,
        });
        let flow_rule = compile_watch_rule("Flow".into(), 2, &flow).unwrap();
        let flow_terms = &flow_rule.matcher.groups[0][0];
        assert!(flow_terms.contains(&WatchTerm {
            negated: false,
            pred: WatchPred::Protocol("TCP".into()),
        }));
        assert!(flow_terms.contains(&WatchTerm {
            negated: false,
            pred: WatchPred::Host("192.168.1.10".into()),
        }));
        assert!(flow_terms.contains(&WatchTerm {
            negated: false,
            pred: WatchPred::Port(51234),
        }));
        assert!(flow_terms.contains(&WatchTerm {
            negated: false,
            pred: WatchPred::Host("1.1.1.1".into()),
        }));
        assert!(flow_terms.contains(&WatchTerm {
            negated: false,
            pred: WatchPred::Port(443),
        }));

        // Projected Group variants & DecodedField::TlsSni compile cleanly.
        let projected = PacketFilterSet::from_rows(vec![
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Projected(Group::Application("Safari".into())),
            }],
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Projected(Group::Pair(
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                )),
            }],
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Projected(Group::Protocol("QUIC".into())),
            }],
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: DecodedField::TlsSni.predicate("TLS SNI", "api.github.com"),
            }],
        ])
        .unwrap();
        let proj_rule = compile_watch_rule("Proj".into(), 4, &projected).unwrap();
        assert_eq!(proj_rule.matcher.groups[0].len(), 4);
        assert_eq!(
            proj_rule.matcher.groups[0][0],
            vec![WatchTerm {
                negated: false,
                pred: WatchPred::ProcessName("Safari".into()),
            }]
        );
        assert_eq!(
            proj_rule.matcher.groups[0][1],
            vec![
                WatchTerm {
                    negated: false,
                    pred: WatchPred::Host("10.0.0.1".into()),
                },
                WatchTerm {
                    negated: false,
                    pred: WatchPred::Host("10.0.0.2".into()),
                },
            ]
        );
        assert_eq!(
            proj_rule.matcher.groups[0][2],
            vec![WatchTerm {
                negated: false,
                pred: WatchPred::Protocol("QUIC".into()),
            }]
        );
        assert_eq!(
            proj_rule.matcher.groups[0][3],
            vec![WatchTerm {
                negated: false,
                pred: WatchPred::Host("api.github.com".into()),
            }]
        );
    }

    #[test]
    fn live_watches_evaluate_predicates_host_cache_negation_and_preserve_counters() {
        let telemetry = LiveTelemetry::new();

        let make_rule = |id: &str, name: &str, color_idx: u8, groups: Vec<Vec<Vec<WatchTerm>>>| {
            WatchRule {
                id: id.to_owned(),
                name: name.to_owned(),
                color_idx,
                rule_json: serde_json::json!({"id": id}),
                matcher: WatchMatcher { groups },
            }
        };

        // 1. TCP watch (must match plain TCP + TLS, NOT UDP/QUIC)
        let w_tcp = make_rule(
            "w-tcp",
            "TCP",
            0,
            vec![vec![vec![WatchTerm {
                negated: false,
                pred: WatchPred::Protocol("TCP".into()),
            }]]],
        );
        // 2. UDP watch (must match UDP + QUIC + UDP DNS, NOT TCP/TLS)
        let w_udp = make_rule(
            "w-udp",
            "UDP",
            1,
            vec![vec![vec![WatchTerm {
                negated: false,
                pred: WatchPred::Protocol("UDP".into()),
            }]]],
        );
        // 3. Friendly process name + DNS/SNI resolved hostname (case-insensitive)
        let w_app_host = make_rule(
            "w-app-host",
            "Safari -> GitHub",
            2,
            vec![vec![vec![
                WatchTerm {
                    negated: false,
                    pred: WatchPred::ProcessName("safari webkit".into()),
                },
                WatchTerm {
                    negated: false,
                    pred: WatchPred::Host("API.GitHub.COM".into()),
                },
            ]]],
        );
        // 4. Raw bundle ID match + CIDR match
        let w_raw_cidr = make_rule(
            "w-raw-cidr",
            "WebKit CIDR",
            3,
            vec![vec![vec![
                WatchTerm {
                    negated: false,
                    pred: WatchPred::ProcessName("com.apple.WebKit.Networking".into()),
                },
                WatchTerm {
                    negated: false,
                    pred: WatchPred::Host("140.82.121.0/24".into()),
                },
            ]]],
        );
        // 5. Multi-group AND/OR + negated term: (TLS OR QUIC) AND Port(443) AND NOT ProcessName("Chrome")
        let w_compound = make_rule(
            "w-compound",
            "Non-Chrome 443",
            4,
            vec![
                vec![
                    vec![WatchTerm {
                        negated: false,
                        pred: WatchPred::Protocol("HTTPS".into()),
                    }],
                    vec![WatchTerm {
                        negated: false,
                        pred: WatchPred::Protocol("QUIC".into()),
                    }],
                ],
                vec![vec![
                    WatchTerm {
                        negated: false,
                        pred: WatchPred::Port(443),
                    },
                    WatchTerm {
                        negated: true,
                        pred: WatchPred::ProcessName("Chrome".into()),
                    },
                ]],
            ],
        );
        // 6. Error watch (HasError)
        let w_errors = make_rule(
            "w-err",
            "Errors",
            5,
            vec![vec![vec![WatchTerm {
                negated: false,
                pred: WatchPred::HasError,
            }]]],
        );
        // 7. Extra watch beyond MAX_STATUS_WATCHES (must be truncated at 6)
        let w_extra = make_rule(
            "w-extra",
            "Overflow",
            6,
            vec![vec![vec![WatchTerm {
                negated: false,
                pred: WatchPred::Protocol("ARP".into()),
            }]]],
        );

        telemetry.set_watches(&[
            w_tcp.clone(),
            w_udp.clone(),
            w_app_host.clone(),
            w_raw_cidr.clone(),
            w_compound.clone(),
            w_errors.clone(),
            w_extra,
        ]);
        assert_eq!(telemetry.watch_totals().len(), MAX_STATUS_WATCHES);

        // Frame 1: DNS response mapping 140.82.121.6 -> api.github.com (UDP DNS, inbound)
        let dns_resp = build_dns_a_aaaa_response("api.github.com", &[[140, 82, 121, 6]], &[]);
        let f_dns = eth_ipv4_packet(
            [8, 8, 8, 8],
            [192, 168, 1, 10],
            17,
            &udp_datagram(53, 53000, &dns_resp),
        );
        let f_dns_len = f_dns.len() as u64;

        // Frame 2: TLS ClientHello from com.apple.WebKit.Networking -> 140.82.121.6:443 (outbound)
        let ch = build_tls_client_hello("api.github.com");
        let f_tls = eth_ipv4_packet(
            [192, 168, 1, 10],
            [140, 82, 121, 6],
            6,
            &tcp_segment(54000, 443, 0x18, 4096, &ch),
        );
        let f_tls_len = f_tls.len() as u64;

        // Frame 3: Plain TCP HTTP from curl -> 93.184.216.34:80 (outbound)
        let f_http = eth_ipv4_packet(
            [192, 168, 1, 10],
            [93, 184, 216, 34],
            6,
            &tcp_segment(54001, 80, 0x18, 4096, b"GET / HTTP/1.1\r\n"),
        );
        let f_http_len = f_http.len() as u64;

        // Frame 4: QUIC from Chrome -> 1.1.1.1:443 (outbound)
        let f_quic_chrome = eth_ipv4_packet(
            [192, 168, 1, 10],
            [1, 1, 1, 1],
            17,
            &udp_datagram(54002, 443, &[0xc0, 0x00, 0x00, 0x00, 0x01]),
        );
        let f_quic_chrome_len = f_quic_chrome.len() as u64;

        // Frame 5: TLS Fatal Alert (error sev 2) from 140.82.121.6:443 -> local (inbound, WebKit)
        let f_tls_err = eth_ipv4_packet(
            [140, 82, 121, 6],
            [192, 168, 1, 10],
            6,
            &tcp_segment(443, 54000, 0x18, 4096, &[21, 0x03, 0x03, 0x00, 0x02, 2, 40]),
        );
        let f_tls_err_len = f_tls_err.len() as u64;

        telemetry.observe_batch(&[
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, f_dns, 1_000_000_000),
                attribution: make_attr(Some("mDNSResponder"), None),
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, f_tls, 1_100_000_000),
                attribution: make_attr(Some("com.apple.WebKit.Networking"), None),
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, f_http, 1_200_000_000),
                attribution: make_attr(Some("curl"), None),
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, f_quic_chrome, 1_300_000_000),
                attribution: make_attr(Some("com.google.Chrome.helper"), None),
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, f_tls_err, 1_400_000_000),
                attribution: make_attr(Some("com.apple.WebKit.Networking"), None),
                direction: Some(PacketDirection::Inbound),
            },
        ]);

        let totals = telemetry.watch_totals();
        let by_id = |id: &str| {
            totals
                .iter()
                .find(|(wid, ..)| wid == id)
                .cloned()
                .unwrap_or_else(|| panic!("missing watch {id}"))
        };
        let (_, tcp_down, tcp_up, tcp_other, tcp_frames, tcp_errs) = by_id("w-tcp");
        assert_eq!(tcp_down, f_tls_err_len);
        assert_eq!(tcp_up, f_tls_len + f_http_len);
        assert_eq!(tcp_other, 0);
        assert_eq!(tcp_frames, 3);
        assert_eq!(tcp_errs, 1);

        let (_, udp_down, udp_up, _, udp_frames, udp_errs) = by_id("w-udp");
        assert_eq!(udp_down, f_dns_len);
        assert_eq!(udp_up, f_quic_chrome_len);
        assert_eq!(udp_frames, 2);
        assert_eq!(udp_errs, 0);

        let (_, ah_down, ah_up, _, ah_frames, ah_errs) = by_id("w-app-host");
        assert_eq!(ah_down, f_tls_err_len);
        assert_eq!(ah_up, f_tls_len);
        assert_eq!(ah_frames, 2);
        assert_eq!(ah_errs, 1);

        let (_, rc_down, rc_up, _, rc_frames, _) = by_id("w-raw-cidr");
        assert_eq!(rc_down, f_tls_err_len);
        assert_eq!(rc_up, f_tls_len);
        assert_eq!(rc_frames, 2);

        // Non-Chrome 443: matches f_tls and f_tls_err, excludes f_quic_chrome (Chrome) and f_http (port 80)
        let (_, comp_down, comp_up, _, comp_frames, _) = by_id("w-compound");
        assert_eq!(comp_down, f_tls_err_len);
        assert_eq!(comp_up, f_tls_len);
        assert_eq!(comp_frames, 2);

        let (_, err_down, err_up, _, err_frames, err_cnt) = by_id("w-err");
        assert_eq!(err_down, f_tls_err_len);
        assert_eq!(err_up, 0);
        assert_eq!(err_frames, 1);
        assert_eq!(err_cnt, 1);

        // set_watches preserves counters for unchanged IDs even when renamed/recolored,
        // drops removed watches, and starts newly added watches at 0.
        let mut renamed_tcp = w_tcp.clone();
        renamed_tcp.name = "All TCP".into();
        renamed_tcp.color_idx = 5;
        let w_new = make_rule(
            "w-icmp",
            "ICMP",
            2,
            vec![vec![vec![WatchTerm {
                negated: false,
                pred: WatchPred::Protocol("ICMP".into()),
            }]]],
        );
        telemetry.set_watches(&[renamed_tcp, w_new]);
        let after = telemetry.watch_totals();
        assert_eq!(after.len(), 2);
        assert_eq!(after[0].0, "w-tcp");
        assert_eq!(after[0].1, f_tls_err_len);
        assert_eq!(after[0].2, f_tls_len + f_http_len);
        assert_eq!(after[0].4, 3);
        assert_eq!(after[0].5, 1);
        assert_eq!(after[1], ("w-icmp".into(), 0, 0, 0, 0, 0));
    }

    #[test]
    fn compile_watch_rule_supports_port_range_in_o1_and_rejects_unsupported_conjuncts_or_overflow() {
        use crate::source::{
            packet_filter::{
                FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet,
            },
            Address, AddressDirection, AddressMatcher,
        };
        use protocol_analyzer_core::{TransportFlowKey, TransportProtocol};
        use std::net::SocketAddr;

        // (a) Wide port range 8000..=9000 compiles directly to a single O(1) PortRange term and matches cleanly.
        let range_filter = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Port {
                    direction: AddressDirection::Either,
                    range: 8000..=9000,
                },
            }],
        )
        .unwrap();
        let range_rule = compile_watch_rule("App Ports".into(), 0, &range_filter).unwrap();
        assert_eq!(range_rule.matcher.groups.len(), 1);
        assert_eq!(range_rule.matcher.groups[0].len(), 1);
        assert_eq!(
            range_rule.matcher.groups[0][0],
            vec![WatchTerm {
                negated: false,
                pred: WatchPred::PortRange {
                    start: 8000,
                    end: 9000,
                },
            }]
        );

        let telemetry = LiveTelemetry::new();
        telemetry.set_watches(&[range_rule.clone()]);
        let in_range_low = eth_ipv4_packet(
            [192, 168, 1, 10],
            [10, 0, 0, 1],
            6,
            &tcp_segment(54000, 8000, 0x18, 4096, b"a"),
        );
        let in_range_mid = eth_ipv4_packet(
            [10, 0, 0, 1],
            [192, 168, 1, 10],
            6,
            &tcp_segment(8500, 54001, 0x18, 4096, b"bb"),
        );
        let in_range_high = eth_ipv4_packet(
            [192, 168, 1, 10],
            [10, 0, 0, 1],
            17,
            &udp_datagram(54002, 9000, b"ccc"),
        );
        let below_range = eth_ipv4_packet(
            [192, 168, 1, 10],
            [10, 0, 0, 1],
            6,
            &tcp_segment(54003, 7999, 0x18, 4096, b"dddd"),
        );
        let above_range = eth_ipv4_packet(
            [192, 168, 1, 10],
            [10, 0, 0, 1],
            6,
            &tcp_segment(54004, 9001, 0x18, 4096, b"eeeee"),
        );
        let expected_bytes =
            (in_range_low.len() + in_range_mid.len() + in_range_high.len()) as u64;
        telemetry.observe_batch(&[
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, in_range_low, 1_000_000_000),
                attribution: None,
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, in_range_mid, 1_100_000_000),
                attribution: None,
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, in_range_high, 1_200_000_000),
                attribution: None,
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, below_range, 1_300_000_000),
                attribution: None,
                direction: Some(PacketDirection::Outbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, above_range, 1_400_000_000),
                attribution: None,
                direction: Some(PacketDirection::Outbound),
            },
        ]);
        let totals = telemetry.watch_totals();
        assert_eq!(totals.len(), 1);
        assert_eq!(totals[0].0, range_rule.id);
        assert_eq!(totals[0].1 + totals[0].2 + totals[0].3, expected_bytes);
        assert_eq!(totals[0].4, 3);

        // (b) Unsupported conjunct inside an AND-row returns None instead of silently widening to TCP.
        let tcp_and_text = PacketFilterSet::new(
            FilterMode::All,
            vec![
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("TCP".into()),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::TextContains("foo".into()),
                },
            ],
        )
        .unwrap();
        assert!(compile_watch_rule("TCP+Text".into(), 0, &tcp_and_text).is_none());

        let tcp_and_mac = PacketFilterSet::new(
            FilterMode::All,
            vec![
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("TCP".into()),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Address {
                        direction: AddressDirection::Either,
                        matcher: AddressMatcher::Exact(Address::Mac([1, 2, 3, 4, 5, 6])),
                    },
                },
            ],
        )
        .unwrap();
        assert!(compile_watch_rule("TCP+MAC".into(), 0, &tcp_and_mac).is_none());

        // OR-branch explosion (> MAX_WATCH_OR_BRANCHES = 64) from 3 negated 5-tuple flows (5^3 = 125) returns None.
        let make_neg_flow = |idx: u8| FilterCondition {
            relation: FilterRelation::IsNot,
            predicate: FilterPredicate::TransportFlow(TransportFlowKey {
                section: 0,
                interface: 0,
                protocol: TransportProtocol::Tcp,
                a: SocketAddr::from(([192, 168, 1, idx], 50000 + u16::from(idx))),
                b: SocketAddr::from(([10, 0, 0, idx], 443 + u16::from(idx))),
                vlan: None,
            }),
        };
        let overflow_filter = PacketFilterSet::new(
            FilterMode::All,
            vec![make_neg_flow(1), make_neg_flow(2), make_neg_flow(3)],
        )
        .unwrap();
        assert!(compile_watch_rule("Overflow".into(), 0, &overflow_filter).is_none());
    }

    #[test]
    fn clear_alerts_zeroes_all_error_state_and_allows_subsequent_alerts() {
        let telemetry = LiveTelemetry::new();
        let watch = WatchRule {
            id: "w-tls".into(),
            name: "TLS".into(),
            color_idx: 0,
            rule_json: serde_json::json!({"proto": "TLS"}),
            matcher: WatchMatcher {
                groups: vec![vec![vec![WatchTerm {
                    negated: false,
                    pred: WatchPred::Protocol("TLS".into()),
                }]]],
            },
        };
        telemetry.set_watches(&[watch]);

        // Observe 1 severe TLS fatal alert + 1 warning TCP RST.
        let tls_fatal = eth_ipv4_packet(
            [104, 16, 1, 1],
            [192, 168, 1, 10],
            6,
            &tcp_segment(443, 52002, 0x18, 4096, &[21, 0x03, 0x03, 0x00, 0x02, 2, 40]),
        );
        let rst = eth_ipv4_packet(
            [93, 184, 216, 34],
            [192, 168, 1, 10],
            6,
            &tcp_segment(443, 52003, 0x14, 0, &[]),
        );
        telemetry.observe_batch(&[
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, tls_fatal.clone(), 1_000_000_000),
                attribution: make_attr(Some("Safari"), None),
                direction: Some(PacketDirection::Inbound),
            },
            ObservedFrame {
                observation: make_obs(DLT_EN10MB, rst, 2_000_000_000),
                attribution: make_attr(Some("curl"), None),
                direction: Some(PacketDirection::Inbound),
            },
        ]);

        let before = telemetry.snapshot();
        assert_eq!(before.errors.total(), 2);
        assert_eq!(before.severe_errors.total(), 1);
        assert_eq!(before.total_error_frames, 1);
        assert_eq!(before.total_warn_frames, 1);
        assert_eq!(before.recent_alerts.len(), 2);
        assert!(before.top_apps.iter().any(|a| a.errors > 0));
        assert!(before.top_peers.iter().any(|p| p.errors > 0));
        assert!(before.links.iter().any(|l| l.has_error));
        assert_eq!(telemetry.watch_totals()[0].5, 1);

        // clear_alerts resets all error/alert state while keeping topology & watch traffic intact.
        telemetry.clear_alerts();
        let cleared = telemetry.snapshot();
        assert_eq!(cleared.errors, ErrorCounts::default());
        assert_eq!(cleared.severe_errors, ErrorCounts::default());
        assert!(cleared.recent_alerts.is_empty());
        assert_eq!(cleared.total_error_frames, 0);
        assert_eq!(cleared.total_warn_frames, 0);
        assert_eq!(telemetry.error_warn_totals(), (0, 0));
        assert!(cleared.top_apps.iter().all(|a| a.errors == 0));
        assert!(cleared.top_peers.iter().all(|p| p.errors == 0));
        assert!(cleared.links.iter().all(|l| !l.has_error));
        assert_eq!(telemetry.watch_totals()[0].5, 0);
        assert!(cleared.active_apps > 0);
        assert!(cleared.protocol_mix.total() > 0);

        // Subsequent severe alert registers cleanly after clearing.
        telemetry.observe_batch(&[ObservedFrame {
            observation: make_obs(DLT_EN10MB, tls_fatal, 3_000_000_000),
            attribution: make_attr(Some("Safari"), None),
            direction: Some(PacketDirection::Inbound),
        }]);
        let after = telemetry.snapshot();
        assert_eq!(after.errors.tls_alert, 1);
        assert_eq!(after.severe_errors.tls_alert, 1);
        assert_eq!(after.total_error_frames, 1);
        assert_eq!(after.total_warn_frames, 0);
        assert_eq!(after.recent_alerts.len(), 1);
        assert_eq!(telemetry.watch_totals()[0].5, 1);
    }
}
