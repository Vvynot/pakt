//! Linked process/IP and remote-host view for the current packet scope.
#[path="topology_toolbar.rs"]
mod toolbar;
pub(super) use toolbar::{show_view_menu, ViewMenuOutcome};
#[path="topology_subject.rs"]
pub(super) mod subject;
use subject::{Subject,Intent};
#[path="topology_index.rs"]
pub(super) mod indexed;
#[path="topology_lens.rs"]
pub(super) mod lens;
#[path="topology_links.rs"]
mod links;
use super::workbench_integration::ExcludeTopologyTarget;
use super::{ChartStyle, plot_ui, protocol_bucket, protocol_color};
use crate::theme;
use eframe::egui::{
    self,
    Align::{Max, Min},
    Color32, FontId, Painter, Pos2, Rect, Sense, Stroke, StrokeKind, Ui,
    epaint::CubicBezierShape,
    pos2, vec2,
};
use protocol_analyzer_paged_history::topology::{Mode as TopologyMode, Rank};
use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::atomic::{AtomicU64, Ordering},
};

pub const UNATTRIBUTED_NODE_KEY: &str = "__unattributed__";
        const PROTOCOL_ORDER: &[&str] = &[
            "TCP", "UDP", "DNS", "TLS", "QUIC", "HTTP", "ICMP", "ICMPv6", "ARP",
        ];
pub const SPARKLINE_BINS: usize = 120;
static NEXT_GRAPH_REVISION: AtomicU64 = AtomicU64::new(1);
#[cfg(test)]
const EXCLUDE_NODE_LABEL: &str = "排除此节点";

fn exclude_node_label(lang: crate::i18n::Language) -> &'static str {
    crate::i18n::t(lang, "Exclude Node", "排除此节点")
}

fn exclude_node_action(target: ExcludeTopologyTarget<'_>) -> TopologyInteractiveAction {
    match target {
        ExcludeTopologyTarget::Process(Some(name)) => {
            TopologyInteractiveAction::ExcludeProcess(name.to_owned())
        }
        ExcludeTopologyTarget::Process(None) => TopologyInteractiveAction::ExcludeUnattributed,
        ExcludeTopologyTarget::Host(key) => TopologyInteractiveAction::ExcludeHost(key.to_owned()),
    }
}

pub(super) fn port_display_label(port: u16) -> String {
    let service = match port {
        20 | 21 => Some("FTP"),
        22 => Some("SSH"),
        23 => Some("Telnet"),
        25 => Some("SMTP"),
        53 => Some("DNS"),
        67 | 68 => Some("DHCP"),
        80 => Some("HTTP"),
        110 => Some("POP3"),
        123 => Some("NTP"),
        143 => Some("IMAP"),
        161 | 162 => Some("SNMP"),
        443 => Some("HTTPS"),
        465 | 587 => Some("SMTPS"),
        853 => Some("DoT"),
        993 => Some("IMAPS"),
        995 => Some("POP3S"),
        1900 => Some("SSDP"),
        3306 => Some("MySQL"),
        5353 => Some("mDNS"),
        5432 => Some("PostgreSQL"),
        6379 => Some("Redis"),
        8080 => Some("HTTP-Alt"),
        8443 => Some("HTTPS-Alt"),
        _ => None,
    };
    match service {
        Some(name) => format!(":{port} ({name})"),
        None => format!(":{port}"),
    }
}

/// Lightweight per-packet input so aggregation stays independent of the session.
pub struct TopologyPacketInput<'a, I> {
    /// The two IPs arrive in wire order. Only source evidence may orient them.
    pub direction: Option<protocol_analyzer_core::PacketDirection>,
    pub index: usize,
    pub process: Option<&'a str>,
    pub local_ip: I,
    pub remote_ip: I,
    pub remote_host: Option<&'a str>,
    pub protocol: &'a str,
    pub bytes: u64,
    pub rtt_ms: Option<f32>,
    pub is_error: bool,
    pub is_warn: bool,
}

pub type TopologyPacket<'a> = TopologyPacketInput<'a, &'a str>;
pub type TopologyPacketCompact<'a> = TopologyPacketInput<'a, IpAddr>;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Endpoint<'a> {
    Text(&'a str),
    Ip(IpAddr),
    Pair(IpAddr, IpAddr),
    Port(u16),
}

impl<'a> Endpoint<'a> {
    fn text(self) -> Cow<'a, str> {
        match self {
            Self::Text(text) => Cow::Borrowed(text),
            Self::Ip(ip) => Cow::Owned(ip.to_string()),
            Self::Pair(a,b) => Cow::Owned(format!("{a} ↔ {b}")),
            Self::Port(port) => Cow::Owned(port.to_string()),
        }
    }
}

impl<'a> From<&'a str> for Endpoint<'a> {
    fn from(text: &'a str) -> Self {
        Self::Text(text)
    }
}

impl From<IpAddr> for Endpoint<'_> {
    fn from(ip: IpAddr) -> Self {
        Self::Ip(ip)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TopologyNode {
    pub key: String,
    pub title: String,
    pub subtitle: Option<String>,
    pub is_process: bool,
    pub is_unattributed: bool,
    pub observed_pairs: Option<u64>,
    pub spark_total: Vec<[usize; 7]>,
    pub spark_matched: Vec<[usize; 7]>,
    pub spark_bytes: Vec<[usize; 7]>,
    pub spark_matched_bytes: Vec<[usize; 7]>,
    pub frames: u64,
    pub bytes: u64,
    pub matched_frames: u64,
    pub matched_bytes: u64,
    pub selected: bool,
    pub errors: u64,
    pub warnings: u64,
    sample_frame: usize,
}

impl TopologyNode {
    fn display_title(&self, lang: crate::i18n::Language) -> &str {
        if self.is_unattributed {
            crate::i18n::t(lang, "Unattributed Traffic", "未归属流量")
        } else {
            &self.title
        }
    }

    fn display_subtitle(&self, lang: crate::i18n::Language) -> Option<&str> {
        if self.is_unattributed {
            Some(crate::i18n::t(
                lang,
                "System / ARP / Multicast",
                "系统 / ARP / 组播",
            ))
        } else {
            self.subtitle.as_deref()
        }
    }

    fn exclude_action(&self) -> TopologyInteractiveAction {
        let target = if self.is_unattributed {
            ExcludeTopologyTarget::Process(None)
        } else if self.is_process {
            ExcludeTopologyTarget::Process(Some(&self.key))
        } else {
            ExcludeTopologyTarget::Host(&self.key)
        };
        exclude_node_action(target)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TopologyEdge {
    pub left: usize,
    pub right: usize,
    pub frames: u64,
    pub bytes: u64,
    pub matched_frames: u64,
    pub matched_bytes: u64,
    pub dominant_proto: String,
    pub avg_rtt_ms: Option<f32>,
    pub errors: u64,
    pub warnings: u64,
    pub sample_frame: usize,
    pub filter_process: Option<String>,
    pub filter_remote_ip: String,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum OverflowNodeKind {
    Process,
    Unattributed,
    LocalHost,
    RemoteHost,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverflowNode {
    pub kind: OverflowNodeKind,
    pub key: String,
    pub label: String,
    pub secondary_label: Option<String>,
    pub matched_frames: u64,
    pub total_frames: u64,
    pub bytes: u64,
    pub sample_frame: usize,
}

impl OverflowNode {
    fn display_label(&self, lang: crate::i18n::Language) -> &str {
        if self.kind == OverflowNodeKind::Unattributed {
            crate::i18n::t(lang, "Unattributed Traffic", "未归属流量")
        } else {
            &self.label
        }
    }

    fn display_secondary_label(&self, lang: crate::i18n::Language) -> Option<&str> {
        if self.kind == OverflowNodeKind::Unattributed {
            Some(crate::i18n::t(
                lang,
                "System / ARP / Multicast",
                "系统 / ARP / 组播",
            ))
        } else {
            self.secondary_label.as_deref()
        }
    }

    fn matches(&self, query: &str, query_ip: Option<IpAddr>) -> bool {
        query.is_empty()
            || self.key.to_lowercase().contains(query)
            || self.label.to_lowercase().contains(query)
            || self
                .secondary_label
                .as_ref()
                .is_some_and(|label| label.to_lowercase().contains(query))
            || (self.kind == OverflowNodeKind::Unattributed
                && ("unattributed traffic".contains(query)
                    || "system / arp / multicast".contains(query)))
            || query_ip.is_some_and(|ip| self.key.parse::<IpAddr>() == Ok(ip))
    }

    fn is_process(&self) -> bool {
        matches!(
            self.kind,
            OverflowNodeKind::Process | OverflowNodeKind::Unattributed
        )
    }

    fn filter_action(&self) -> TopologyInteractiveAction {
        if self.is_process() {
            TopologyInteractiveAction::ToggleProcess(self.key.clone())
        } else {
            TopologyInteractiveAction::ToggleHost(self.key.clone())
        }
    }

    fn exclude_action(&self) -> TopologyInteractiveAction {
        exclude_node_action(match self.kind {
            OverflowNodeKind::Process => ExcludeTopologyTarget::Process(Some(&self.key)),
            OverflowNodeKind::Unattributed => ExcludeTopologyTarget::Process(None),
            OverflowNodeKind::LocalHost | OverflowNodeKind::RemoteHost => {
                ExcludeTopologyTarget::Host(&self.key)
            }
        })
    }
}

#[derive(Clone, Debug)]
pub struct TopologyGraph {
    revision: u64,
    pub(super) unknown_direction: u64,
    pub(super) unpaired: u64,
    edge_splits: Vec<(u64,u64,u64)>,
    primary_links: Vec<bool>,
    edge_activity:Vec<Vec<u64>>,
    page: Option<indexed::Page>,
    pub display_mode: TopologyMode,
    pub left_nodes: Vec<TopologyNode>,
    pub right_nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
    pub overflow_nodes: Vec<OverflowNode>,
    pub omitted_left: usize,
    pub omitted_right: usize,
    pub total_frames: u64,
    pub has_active_filter: bool,
    pub matched_frames_total: u64,
    pub active_protocols: Vec<String>,
    pub available_protocols: Vec<String>,
    pub view_range: Option<(f64, f64)>,
    pub selection: Option<(f64, f64)>,
    pub spark_grid: Option<plot_ui::StableGrid>,
    pub spark_style: u8,
    pub live_bounds: Option<(f64, f64)>,
    /// Exact data endpoint through which `spark_grid` bins were populated so
    /// throttled live graphs neither clip stale tails nor paint empty future dips.
    pub spark_data_end: Option<f64>,
    /// Explain why this source cannot apply exact node exclusions.
    pub exclude_disabled_reason: Option<&'static str>,
}

impl PartialEq for TopologyGraph {
    fn eq(&self, other: &Self) -> bool {
        self.unknown_direction == other.unknown_direction && self.unpaired == other.unpaired
            && self.primary_links == other.primary_links && self.edge_splits == other.edge_splits && self.edge_activity==other.edge_activity && self.page == other.page && self.display_mode == other.display_mode &&
            self.left_nodes == other.left_nodes
            && self.right_nodes == other.right_nodes
            && self.edges == other.edges
            && self.overflow_nodes == other.overflow_nodes
            && self.omitted_left == other.omitted_left
            && self.omitted_right == other.omitted_right
            && self.total_frames == other.total_frames
            && self.has_active_filter == other.has_active_filter
            && self.matched_frames_total == other.matched_frames_total
            && self.active_protocols == other.active_protocols
            && self.available_protocols == other.available_protocols
            && self.view_range == other.view_range
            && self.selection == other.selection
            && self.spark_grid == other.spark_grid
            && self.spark_style == other.spark_style
            && self.live_bounds == other.live_bounds
            && self.spark_data_end == other.spark_data_end
            && self.exclude_disabled_reason == other.exclude_disabled_reason
    }
}

impl Default for TopologyGraph {
    fn default() -> Self {
        Self {
            revision: NEXT_GRAPH_REVISION.fetch_add(1, Ordering::Relaxed),
            unknown_direction: 0, unpaired: 0, edge_splits:Vec::new(), primary_links:Vec::new(), edge_activity:Vec::new(), page:None,
            display_mode: TopologyMode::Application,
            left_nodes: Vec::new(),
            right_nodes: Vec::new(),
            edges: Vec::new(),
            overflow_nodes: Vec::new(),
            omitted_left: 0,
            omitted_right: 0,
            total_frames: 0,
            has_active_filter: false,
            matched_frames_total: 0,
            active_protocols: Vec::new(),
            available_protocols: Vec::new(),
            view_range: None,
            selection: None,
            spark_grid: None,
            spark_style: ChartStyle::Line as u8,
            live_bounds: None,
            spark_data_end: None,
            exclude_disabled_reason: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TopologyAction {
    FilterProcess(String),
    FilterHost(String),
    InspectPair {
        process: Option<String>,
        remote_ip: String,
        sample_frame: usize,
    },
    PinTrack {
        label: String,
        process: Option<String>,
        remote_ip: Option<String>,
    },
}

/// Actions from the filter-aware view. The legacy analyzer exhaustively matches `TopologyAction`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TopologyInteractiveAction {
    Projected(Subject,Intent),
    ScopeNode { is_process: bool, key: String },
    ScopePort(u16),
    ToggleProcess(String),
    ToggleHost(String),
    TogglePort(u16),
    ExcludeProcess(String),
    ExcludeUnattributed,
    ExcludeHost(String),
    ExcludePort(u16),
    InspectPort {
        port: u16,
        sample_frame: usize,
    },
    InspectNode {
        is_process: bool,
        key: String,
        sample_frame: usize,
    },
    InspectPair {
        process: Option<String>,
        remote_ip: String,
        sample_frame: usize,
    },
    ToggleProtocol(Option<String>),
    PinTrack {
        label: String,
        process: Option<String>,
        remote_ip: Option<String>,
    },
    PinPort(u16),
    ExcludeSelection,
    ViewPackets,
    ClearSelection,
}

#[derive(Default)]
pub struct AlignedTopologyOutput {
    pub action: Option<TopologyInteractiveAction>,
    pub hover_frac: Option<f32>,
    /// `Some(None)` clears the shared selection, and `None` leaves it as is.
    pub selection_update: Option<Option<(f64, f64)>>,
}

#[derive(Default)]
struct Traffic {
    bytes: u64,
    frames: u64,
    matched_bytes: u64,
    matched_frames: u64,
    errors: u64,
    warnings: u64,
}

impl Traffic {
    fn record<I>(&mut self, packet: &TopologyPacketInput<'_, I>, matched: bool) {
        self.bytes = self.bytes.saturating_add(packet.bytes);
        self.frames += 1;
        if matched {
            self.matched_bytes = self.matched_bytes.saturating_add(packet.bytes);
            self.matched_frames += 1;
        }
        self.errors += u64::from(packet.is_error);
        self.warnings += u64::from(packet.is_warn);
    }

    fn rank(&self) -> Reverse<(bool, u64, u64, u64, u64)> {
        Reverse((
            self.matched_frames > 0,
            self.matched_bytes,
            self.matched_frames,
            self.bytes,
            self.frames,
        ))
    }

    fn merge(&mut self, other: Self) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.frames += other.frames;
        self.matched_bytes = self.matched_bytes.saturating_add(other.matched_bytes);
        self.matched_frames += other.matched_frames;
        self.errors += other.errors;
        self.warnings += other.warnings;
    }
}

impl TopologyNode {
    fn new(
        key: &str,
        is_process: bool,
        host: Option<&str>,
        selected: bool,
        bins: usize,
        traffic: Traffic,
    ) -> Self {
        Self {
            key: key.into(),
            title: host.unwrap_or(key).into(),
            subtitle: host.map(|_| key.into()),
            is_process,
            is_unattributed: false,
            observed_pairs: None,
            spark_total: vec![[0; 7]; bins],
            spark_matched: vec![[0; 7]; bins],
            spark_bytes: vec![[0; 7]; bins],
            spark_matched_bytes: vec![[0; 7]; bins],
            frames: traffic.frames,
            bytes: traffic.bytes,
            matched_frames: traffic.matched_frames,
            matched_bytes: traffic.matched_bytes,
            selected,
            errors: traffic.errors,
            warnings: traffic.warnings,
            sample_frame: 0,
        }
    }

    fn record_spark(&mut self, bin: usize, bucket: usize, matched: bool, bytes: u64) {
        self.spark_total[bin][bucket] += 1;
        self.spark_matched[bin][bucket] += usize::from(matched);
        let volume = usize::try_from(bytes).unwrap_or(usize::MAX);
        self.spark_bytes[bin][bucket] = self.spark_bytes[bin][bucket].saturating_add(volume);
        if matched {
            self.spark_matched_bytes[bin][bucket] = self.spark_matched_bytes[bin][bucket].saturating_add(volume);
        }
    }
}

#[derive(Default)]
struct Pair<'a> {
    forward: u64,
    forward_bytes: u64,
    unknown: u64,
    traffic: Traffic,
    protocols: HashMap<&'a str, u64>,
    rtt_sum: f64,
    rtt_count: u64,
    sample: Option<(Reverse<bool>, usize, usize)>,
}

impl Pair<'_> {
    fn keep_sample(&mut self, sample: (Reverse<bool>, usize, usize)) {
        if self.sample.is_none_or(|prior| sample < prior) {
            self.sample = Some(sample);
        }
    }

    fn merge(&mut self, other: Self) {
        self.traffic.merge(other.traffic);
        self.forward+=other.forward;
        self.forward_bytes=self.forward_bytes.saturating_add(other.forward_bytes);
        self.unknown+=other.unknown;
        self.rtt_sum += other.rtt_sum;
        self.rtt_count += other.rtt_count;
        for (protocol, count) in other.protocols {
            *self.protocols.entry(protocol).or_default() += count;
        }
        self.keep_sample(other.sample.expect("pair has packet traffic"));
    }
}

impl TopologyGraph {
    pub(super) fn set_display_mode(&mut self, mode: TopologyMode) {
        self.display_mode = mode;
        if mode == TopologyMode::Port {
            for node in self.left_nodes.iter_mut().chain(&mut self.right_nodes) {
                if let Ok(port) = node.key.parse::<u16>() {
                    node.title = port_display_label(port);
                    node.subtitle = None;
                }
            }
            for node in &mut self.overflow_nodes {
                if let Ok(port) = node.key.parse::<u16>() {
                    node.label = port_display_label(port);
                    node.secondary_label = None;
                }
            }
        }
    }

    pub(super) fn mark_selected_ports(&mut self, ports: &HashSet<u16>) {
        if self.display_mode != TopologyMode::Port {
            return;
        }
        for node in self.left_nodes.iter_mut().chain(&mut self.right_nodes) {
            if let Ok(port) = node.key.parse::<u16>() {
                node.selected = ports.contains(&port);
            }
        }
    }

    /// Apply newly resolved names to existing nodes. An absent answer keeps the current label.
    pub fn refresh_remote_labels(
        &mut self,
        mut resolve: impl FnMut(&str) -> Option<String>,
    ) -> bool {
        if self.display_mode == TopologyMode::Port {
            return false;
        }
        let cards = self
            .right_nodes
            .iter_mut()
            .map(|node| (&node.key, &mut node.title, &mut node.subtitle));
        let overflow = self
            .overflow_nodes
            .iter_mut()
            .filter(|node| node.kind == OverflowNodeKind::RemoteHost)
            .map(|node| (&node.key, &mut node.label, &mut node.secondary_label));
        let mut changed = false;
        for (key, label, secondary) in cards.chain(overflow) {
            if let Some(name) = resolve(key).filter(|name| !name.trim().is_empty()) {
                if *label != name {
                    *secondary = (name != *key).then(|| key.clone());
                    *label = name;
                    changed = true;
                }
            }
        }
        if changed {
            self.revision = NEXT_GRAPH_REVISION.fetch_add(1, Ordering::Relaxed);
        }
        changed
    }

    pub fn build<'a>(packets: impl Iterator<Item = TopologyPacket<'a>>) -> Self {
        Self::build_focus_context(
            packets.map(|packet| (packet, true)),
            false,
            &HashSet::new(),
            &HashSet::new(),
            &[],
        )
    }

    /// Aggregate the whole time window, including packets excluded by the active filter.
    pub fn build_focus_context<'a>(
        packets: impl Iterator<Item = (TopologyPacket<'a>, bool)>,
        has_active_filter: bool,
        selected_processes: &HashSet<String>,
        selected_hosts: &HashSet<String>,
        active_protocols: &[String],
    ) -> Self {
        Self {
            has_active_filter,
            active_protocols: active_protocols.to_vec(),
            ..Self::default()
        }
        .aggregate(
            packets.map(|(packet, matched)| (packet, None, matched, true)),
            selected_processes,
            selected_hosts,
            false,
            |_| None,
            None,
        )
    }

    /// The final flag controls inclusion in graph totals. All rows can fill the plot grid.
    pub fn build_focus_context_timed<'a>(
        packets: impl Iterator<Item = (TopologyPacket<'a>, Option<f64>, bool, bool)>,
        view_range: (f64, f64),
        spark_style: u8,
        live_bounds: Option<(f64, f64)>,
        has_active_filter: bool,
        selected_processes: &HashSet<String>,
        selected_hosts: &HashSet<String>,
        unattributed_selected: bool,
        active_protocols: &[String],
    ) -> Self {
        Self::build_timed(
            packets,
            view_range,
            spark_style,
            live_bounds,
            has_active_filter,
            selected_processes,
            selected_hosts,
            unattributed_selected,
            active_protocols,
            |_| None,
            None,
        )
    }

    /// Resolve remote names for the active section, including nodes outside the canvas.
    #[cfg(test)]
    pub fn from_compact_packets<'a>(
        packets: impl Iterator<Item = (TopologyPacketCompact<'a>, Option<f64>, bool, bool)>,
        view_range: (f64, f64),
        spark_style: u8,
        live_bounds: Option<(f64, f64)>,
        has_active_filter: bool,
        selected_processes: &HashSet<String>,
        selected_hosts: &HashSet<String>,
        unattributed_selected: bool,
        active_protocols: &[String],
        resolve_host: impl Fn(IpAddr) -> Option<&'a str>,
    ) -> Self {
        Self::build_timed(
            packets,
            view_range,
            spark_style,
            live_bounds,
            has_active_filter,
            selected_processes,
            selected_hosts,
            unattributed_selected,
            active_protocols,
            |ip| match ip {
                Endpoint::Ip(ip) => resolve_host(ip),
                Endpoint::Text(_) | Endpoint::Pair(..) | Endpoint::Port(_) => None,
            },
            None,
        )
    }

    pub(super) fn from_workbench<'a>(
        packets: impl Iterator<Item = (TopologyPacketCompact<'a>, Option<f64>, bool, bool)>,
        view_range: (f64, f64),
        spark_style: u8,
        live_bounds: Option<(f64, f64)>,
        has_active_filter: bool,
        selected_processes: &HashSet<String>,
        selected_hosts: &HashSet<String>,
        unattributed_selected: bool,
        active_protocols: &[String],
        resolve_host: impl Fn(IpAddr) -> Option<&'a str>,
        layout:indexed::Layout,
        source:&crate::source::Session,
    ) -> Self {
        Self::build_timed(packets,view_range,spark_style,live_bounds,has_active_filter,
            selected_processes,selected_hosts,unattributed_selected,active_protocols,
            |ip|match ip{Endpoint::Ip(ip)=>resolve_host(ip),_=>None},Some((layout,source)))
    }

    fn build_timed<'a, I: Copy + Into<Endpoint<'a>>>(
        packets: impl Iterator<Item = (TopologyPacketInput<'a, I>, Option<f64>, bool, bool)>,
        view_range: (f64, f64),
        spark_style: u8,
        live_bounds: Option<(f64, f64)>,
        has_active_filter: bool,
        selected_processes: &HashSet<String>,
        selected_hosts: &HashSet<String>,
        unattributed_selected: bool,
        active_protocols: &[String],
        resolve_host: impl Fn(Endpoint<'a>) -> Option<&'a str>,
        layout: Option<(indexed::Layout,&crate::source::Session)>,
    ) -> Self {
        Self {
            has_active_filter,
            active_protocols: active_protocols.to_vec(),
            view_range: Some(view_range),
            spark_grid: Some(plot_ui::stable_grid(view_range, SPARKLINE_BINS)),
            spark_style,
            live_bounds,
            spark_data_end: live_bounds.map(|(_, last)| last),
            ..Self::default()
        }
        .aggregate(
            packets,
            selected_processes,
            selected_hosts,
            unattributed_selected,
            resolve_host,
            layout,
        )
    }

    fn aggregate<'a, I: Copy + Into<Endpoint<'a>>>(
        mut self,
        packets: impl Iterator<Item = (TopologyPacketInput<'a, I>, Option<f64>, bool, bool)>,
        selected_processes: &HashSet<String>,
        selected_hosts: &HashSet<String>,
        unattributed_selected: bool,
        resolve_host: impl Fn(Endpoint<'a>) -> Option<&'a str>,
        layout: Option<(indexed::Layout,&crate::source::Session)>,
    ) -> Self {
        let mode = layout.map_or(TopologyMode::Application, |(cfg, _)| cfg.mode);
        self.display_mode = mode;
        let unattributed = (Endpoint::Text(UNATTRIBUTED_NODE_KEY), false);
        let local_key = |ip, process, attributed: bool| match process {
            _ if !attributed => (ip, false),
            Some(process) => (Endpoint::Text(process), true),
            None => unattributed,
        };
        let left_selected = |key: &str, is_process| {
            if mode == TopologyMode::Port {
                false
            } else if is_process {
                selected_processes.contains(key)
            } else if key == UNATTRIBUTED_NODE_KEY {
                unattributed_selected || selected_processes.contains(key)
            } else {
                selected_hosts.contains(key)
            }
        };
        let mut left = HashMap::<_, Traffic>::new();
        let mut right = HashMap::<_, (Traffic, Option<&str>)>::new();
        let mut pairs = HashMap::<_, Pair<'a>>::new();
        let mut protocols = HashSet::new();
        let mut has_process_attribution = false;
        let mut observed=HashSet::new();
        let mut left_pairs=HashMap::new();
        let mut right_pairs=HashMap::new();
        let bins = self.spark_grid.map_or(0, |grid| grid.bins);
        let mut spark_rows = Vec::new();
        for (order, (packet, time, hit, in_scope)) in packets.enumerate() {
            let src = packet.local_ip.into();
            let dst = packet.remote_ip.into();
            let (local_ep, remote_ep, forward) = match mode {
                TopologyMode::Port => {
                    let Some((_, source)) = layout else {
                        continue;
                    };
                    let Some((src_sock, dst_sock)) = source
                        .packets
                        .get(packet.index)
                        .and_then(|_| source.packet_socket_endpoints(packet.index))
                    else {
                        if in_scope {
                            self.unpaired += 1;
                        }
                        continue;
                    };
                    let (sp, dp) = (src_sock.port(), dst_sock.port());
                    match (packet.direction, src, dst) {
                        (Some(protocol_analyzer_core::PacketDirection::Inbound), _, _) => {
                            (Endpoint::Port(dp), Endpoint::Port(sp), false)
                        }
                        (None, Endpoint::Ip(a), Endpoint::Ip(b)) if a > b => {
                            (Endpoint::Port(dp), Endpoint::Port(sp), false)
                        }
                        _ => (Endpoint::Port(sp), Endpoint::Port(dp), true),
                    }
                }
                TopologyMode::Ip => match (packet.direction, src, dst) {
                    (Some(protocol_analyzer_core::PacketDirection::Inbound), _, _) => {
                        (dst, src, false)
                    }
                    (None, Endpoint::Ip(a), Endpoint::Ip(b)) => {
                        let first = a.min(b);
                        let other = a.max(b);
                        (Endpoint::Ip(first), Endpoint::Ip(other), a <= b)
                    }
                    _ => (src, dst, true),
                },
                TopologyMode::Application => match (packet.direction, src, dst) {
                    (Some(protocol_analyzer_core::PacketDirection::Inbound), _, _) => {
                        (dst, src, false)
                    }
                    (None, Endpoint::Ip(a), Endpoint::Ip(b)) => {
                        let first = a.min(b);
                        let other = a.max(b);
                        // An attributed observation without direction does not tell us
                        // which of the two addresses belongs to that process.
                        let peer = if packet.process.is_some() {
                            Endpoint::Pair(first, other)
                        } else {
                            Endpoint::Ip(other)
                        };
                        (Endpoint::Ip(first), peer, a <= b)
                    }
                    _ => (src, dst, true),
                },
            };
            let effective_process = if mode == TopologyMode::Application {
                packet.process
            } else {
                None
            };
            let matched = !self.has_active_filter || hit;
            if let Some(bin) = time
                .zip(self.spark_grid)
                .and_then(|(time, grid)| grid.bin_index(time))
            {
                spark_rows.push((
                    local_ep,
                    effective_process,
                    remote_ep,
                    bin,
                    protocol_bucket(packet.protocol),
                    matched,
                    packet.bytes,
                    in_scope,
                ));
            }
            if !in_scope {
                continue;
            }
            if mode == TopologyMode::Application
                && !has_process_attribution
                && effective_process.is_some()
            {
                // Until attribution appears, keep the offline IP groups. Fold the prefix once.
                for (_, traffic) in std::mem::take(&mut left) {
                    left.entry(unattributed).or_default().merge(traffic);
                }
                for ((_, remote), pair) in std::mem::take(&mut pairs) {
                    use std::collections::hash_map::Entry;
                    match pairs.entry((unattributed, remote)) {
                        Entry::Occupied(mut slot) => slot.get_mut().merge(pair),
                        Entry::Vacant(slot) => {
                            slot.insert(pair);
                        }
                    }
                }
                has_process_attribution = true;
            }
            let local = local_key(local_ep, effective_process, has_process_attribution);
            if let Some((_, source)) = layout.filter(|(config, _)| config.rank == Rank::Pairs) {
                if let Some((a, b)) = source.packet_socket_endpoints(packet.index) {
                    let sockets = if forward { (a, b) } else { (b, a) };
                    observed.insert((
                        local,
                        remote_ep,
                        source.packet_interface(packet.index),
                        packet.protocol,
                        sockets,
                    ));
                }
            }
            left.entry(local).or_default().record(&packet, matched);
            let (traffic, host) = right.entry(remote_ep).or_default();
            traffic.record(&packet, matched);
            if mode != TopologyMode::Port {
                *host = host.or(packet.remote_host.filter(|host| !host.trim().is_empty()));
            }
            let pair = pairs.entry((local, remote_ep)).or_default();
            pair.keep_sample((Reverse(matched), order, packet.index));
            if forward { pair.forward+=1;pair.forward_bytes=pair.forward_bytes.saturating_add(packet.bytes); }
            if packet.direction.is_none() {
                self.unknown_direction+=1;
                pair.unknown+=1;
            }
            pair.traffic.record(&packet, matched);
            protocols.insert(packet.protocol);
            *pair.protocols.entry(packet.protocol).or_default() += 1;
            if let Some(rtt) = packet.rtt_ms.filter(|rtt| rtt.is_finite() && *rtt >= 0.0) {
                pair.rtt_sum += f64::from(rtt);
                pair.rtt_count += 1;
            }
            self.total_frames += 1;
            self.matched_frames_total += u64::from(matched);
        }

        for (mut local,remote,_,_,_) in &observed {
            if has_process_attribution && !local.1 {local=unattributed;}
            *left_pairs.entry(local).or_insert(0u64)+=1;
            *right_pairs.entry(*remote).or_insert(0u64)+=1;
        }
        drop(observed);
        let mut protocols: Vec<_> = protocols.into_iter().collect();
        protocols.sort_unstable_by_key(|&name| {
            (
                PROTOCOL_ORDER
                    .iter()
                    .position(|&p| p == name)
                    .unwrap_or(PROTOCOL_ORDER.len()),
                name,
            )
        });
        self.available_protocols = protocols.into_iter().map(str::to_owned).collect();

        let mut left: Vec<_> = left
            .into_iter()
            .map(|(key, traffic)| (key, key.0.text(), traffic))
            .collect();
        let mut right: Vec<_> = right
            .into_iter()
            .map(|(ip, (traffic, host))| (ip, ip.text(), traffic, host))
            .collect();
        if let Some((cfg,_))=layout {
            // A filter only highlights matches. Clicking a row cannot promote it
            // and displace the next target under the pointer.
            let score=|t:&Traffic,pairs:Option<&u64>|match cfg.rank{
                Rank::Bytes=>(t.bytes,t.frames),
                Rank::Packets=>(t.frames,t.bytes),
                Rank::Pairs=>(pairs.copied().unwrap_or(0),t.bytes),
                Rank::Name=>(0,0),
            };
            let port_rank = |ep: Endpoint<'_>| match ep {
                Endpoint::Port(p) if cfg.rank == Rank::Name => Some(p),
                _ => None,
            };
            left.sort_unstable_by(|a, b| {
                score(&b.2, left_pairs.get(&b.0))
                    .cmp(&score(&a.2, left_pairs.get(&a.0)))
                    .then_with(|| port_rank(a.0.0).cmp(&port_rank(b.0.0)))
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.0.1.cmp(&b.0.1))
            });
            right.sort_unstable_by(|a, b| {
                score(&b.2, right_pairs.get(&b.0))
                    .cmp(&score(&a.2, right_pairs.get(&a.0)))
                    .then_with(|| port_rank(a.0).cmp(&port_rank(b.0)))
                    .then_with(|| a.3.unwrap_or(&a.1).cmp(b.3.unwrap_or(&b.1)))
                    .then_with(|| a.1.cmp(&b.1))
            });
        }else{
        left.sort_unstable_by(|a, b| {
            let rank = |row: &((Endpoint<'_>, bool), Cow<'_, str>, Traffic)| {
                (
                    Reverse(!self.has_active_filter && left_selected(&row.1, row.0.1)),
                    row.2.rank(),
                )
            };
            rank(a)
                .cmp(&rank(b))
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.0.1.cmp(&b.0.1))
        });
        right.sort_unstable_by(|a, b| {
            let rank = |row: &(_, Cow<'_, str>, Traffic, _)| {
                (
                    Reverse(!self.has_active_filter && selected_hosts.contains(row.1.as_ref())),
                    row.2.rank(),
                )
            };
            rank(a).cmp(&rank(b)).then_with(|| a.1.cmp(&b.1))
        });
        }
        let [left_max,right_max]=layout.map_or([10,12],|(cfg,_)|cfg.cards);
        let left_cards=left.len().min(left_max);
        let right_cards=right.len().min(right_max);
        self.omitted_left=left.len()-left_cards;
        self.omitted_right=right.len()-right_cards;
        let left_indices: HashMap<_, _> =
            left.iter().enumerate().map(|(i, row)| (row.0, i)).collect();
        let right_indices: HashMap<_, _> = right
            .iter()
            .enumerate()
            .map(|(i, row)| (row.0, i))
            .collect();
        let mut left_samples = vec![None; left.len()];
        let mut right_samples = vec![None; right.len()];
        let mut visible_pairs = Vec::new();
        for ((local, remote), pair) in pairs {
            let l = left_indices.get(&local).copied();
            let r = right_indices.get(&remote).copied();
            // Each card can inspect its strongest pair even when that curve is capped.
            let sample = (
                pair.traffic.rank(),
                pair.sample.expect("pair has packet traffic").2,
            );
            for slot in l
                .map(|i| &mut left_samples[i])
                .into_iter()
                .chain(r.map(|i| &mut right_samples[i]))
            {
                if slot.is_none_or(|best| sample < best) {
                    *slot = Some(sample);
                }
            }
            if let (Some(l), Some(r)) = (l, r) {
                if l < left_cards && r < right_cards {
                    visible_pairs.push((l, r, pair));
                }
            }
        }
        visible_pairs.sort_unstable_by_key(|(l, r, pair)| (pair.traffic.rank(), *l, *r));
        self.edges = visible_pairs
            .into_iter()
            .take(if layout.is_some() { usize::MAX } else { 32 })
            .map(|(l, r, pair)| {
                let is_process = left[l].0.1;
                let local = &left[l].1;
                let remote = &right[r].1;
                let traffic = pair.traffic;
                self.edge_splits.push((pair.forward,pair.forward_bytes,pair.unknown));
                TopologyEdge {
                    left: l,
                    right: r,
                    frames: traffic.frames,
                    bytes: traffic.bytes,
                    matched_frames: traffic.matched_frames,
                    matched_bytes: traffic.matched_bytes,
                    dominant_proto: pair
                        .protocols
                        .into_iter()
                        .min_by_key(|&(name, n)| (Reverse(n), name))
                        .map_or("", |(name, _)| name)
                        .into(),
                    avg_rtt_ms: (pair.rtt_count > 0)
                        .then(|| (pair.rtt_sum / pair.rtt_count as f64) as f32),
                    errors: traffic.errors,
                    warnings: traffic.warnings,
                    sample_frame: pair.sample.expect("pair has packet traffic").2,
                    filter_process: is_process.then(|| local.to_string()),
                    filter_remote_ip: remote.to_string(),
                }
            })
            .collect();
        for (i, ((local, key, traffic), sample)) in left.into_iter().zip(left_samples).enumerate() {
            let sample_frame = sample.expect("every topology node has packet traffic").1;
            let (kind, label, secondary_label): (OverflowNodeKind, Cow<'_, str>, Option<&str>) =
                if local == unattributed {
                    (
                        OverflowNodeKind::Unattributed,
                        Cow::Borrowed("未归属流量"),
                        Some("系统 / ARP / 组播"),
                    )
                } else if local.1 {
                    (OverflowNodeKind::Process, Cow::Borrowed(key.as_ref()), None)
                } else if let Endpoint::Port(port) = local.0 {
                    (
                        OverflowNodeKind::LocalHost,
                        Cow::Owned(port_display_label(port)),
                        None,
                    )
                } else {
                    (OverflowNodeKind::LocalHost, Cow::Borrowed(key.as_ref()), None)
                };
            let title = label.into_owned();
            if i < left_cards {
                let mut node = TopologyNode::new(
                    &key,
                    local.1,
                    None,
                    left_selected(&key, local.1),
                    bins,
                    traffic,
                );
                node.observed_pairs=layout.filter(|(cfg,_)|cfg.rank==Rank::Pairs).map(|_|left_pairs.get(&local).copied().unwrap_or(0));
                node.title = title;
                node.subtitle = secondary_label.map(str::to_owned);
                node.is_unattributed = local == unattributed;
                node.sample_frame = sample_frame;
                self.left_nodes.push(node);
            } else {
                self.overflow_nodes.push(OverflowNode {
                    kind,
                    label: title,
                    secondary_label: secondary_label.map(str::to_owned),
                    key: key.into_owned(),
                    matched_frames: traffic.matched_frames,
                    total_frames: traffic.frames,
                    bytes: traffic.bytes,
                    sample_frame,
                });
            }
        }
        for (i, ((ip, key, traffic, host), sample)) in
            right.into_iter().zip(right_samples).enumerate()
        {
            let sample_frame = sample.expect("every topology node has packet traffic").1;
            let host = if mode == TopologyMode::Port {
                None
            } else {
                host.or_else(|| resolve_host(ip))
                    .filter(|host| !host.trim().is_empty())
            };
            let right_selected = mode != TopologyMode::Port && selected_hosts.contains(key.as_ref());
            if i < right_cards {
                let mut node = TopologyNode::new(
                    &key,
                    false,
                    host,
                    right_selected,
                    bins,
                    traffic,
                );
                node.sample_frame = sample_frame;
                node.observed_pairs=layout.filter(|(cfg,_)|cfg.rank==Rank::Pairs).map(|_|right_pairs.get(&ip).copied().unwrap_or(0));
                if let Endpoint::Pair(a,b)=ip {
                    node.title=a.to_string();
                    node.subtitle=Some(format!("↔ {b}"));
                } else if let Endpoint::Port(port) = ip {
                    node.title = port_display_label(port);
                    node.subtitle = None;
                }
                self.right_nodes.push(node);
            } else {
                let (label, secondary_label) = if let Endpoint::Port(port) = ip {
                    (port_display_label(port), None)
                } else {
                    (host.unwrap_or(&key).to_owned(), host.map(|_| key.to_string()))
                };
                self.overflow_nodes.push(OverflowNode {
                    kind: OverflowNodeKind::RemoteHost,
                    label,
                    secondary_label,
                    key: key.into_owned(),
                    matched_frames: traffic.matched_frames,
                    total_frames: traffic.frames,
                    bytes: traffic.bytes,
                    sample_frame,
                });
            }
        }
        if let Some((cfg, _))=layout { self.plan_links(cfg.limit); }
        let visible_edges=self.edges.iter().enumerate().map(|(i,edge)|((edge.left,edge.right),i)).collect::<HashMap<_,_>>();
        let words=self.spark_grid.map_or(0,|grid|grid.bins.div_ceil(64));
        self.edge_activity=vec![vec![0;words];self.edges.len()];
        for (local_ip, process, remote_ip, bin, bucket, matched, bytes, in_scope) in spark_rows {
            if matched && in_scope {
                if let Some(pair)=left_indices.get(&local_key(local_ip,process,has_process_attribution)).copied().zip(right_indices.get(&remote_ip).copied()){
                    if let Some(&i)=visible_edges.get(&pair) {
                        self.edge_activity[i][bin/64]|=1_u64<<(bin%64);
                    }
                }
            }
            if let Some(node) = left_indices
                .get(&local_key(local_ip, process, has_process_attribution))
                .and_then(|&index| self.left_nodes.get_mut(index))
            {
                node.record_spark(bin, bucket, matched, bytes);
            }
            if let Some(node) = right_indices
                .get(&remote_ip)
                .and_then(|&index| self.right_nodes.get_mut(index))
            {
                node.record_spark(bin, bucket, matched, bytes);
            }
        }
        self
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Left(usize),
    Right(usize),
    Edge(usize),
}

impl Target {
    fn node(self, graph: &TopologyGraph) -> Option<&TopologyNode> {
        match self {
            Self::Left(i) => graph.left_nodes.get(i),
            Self::Right(i) => graph.right_nodes.get(i),
            Self::Edge(_) => None,
        }
    }

    fn connects(self, index: usize, edge: &TopologyEdge) -> bool {
        match self {
            Self::Left(i) => edge.left == i,
            Self::Right(i) => edge.right == i,
            Self::Edge(i) => index == i,
        }
    }

    fn focus_id(self, graph: &TopologyGraph, canvas: egui::Id) -> Option<egui::Id> {
        self.node(graph).map(|node| {
            canvas.with((
                matches!(self, Self::Left(_)),
                node.is_process,
                node.is_unattributed,
                &node.key,
            ))
        })
    }

    fn from_node(graph:&TopologyGraph,node:&TopologyNode)->Option<Self>{
        graph.left_nodes.iter().position(|n|std::ptr::eq(n,node)).map(Self::Left)
            .or_else(||graph.right_nodes.iter().position(|n|std::ptr::eq(n,node)).map(Self::Right))
    }
    fn exclude(self,graph:&TopologyGraph)->Option<TopologyInteractiveAction>{
        let node=self.node(graph)?;
        if let Some(subject) = Subject::at(graph, self) {
            return Some(subject.select(Intent::Exclude));
        }
        if graph.display_mode == TopologyMode::Port {
            return node
                .key
                .parse::<u16>()
                .ok()
                .map(TopologyInteractiveAction::ExcludePort);
        }
        Some(node.exclude_action())
    }
    fn inspect(self, graph: &TopologyGraph) -> TopologyInteractiveAction {
        if let Some(subject)=Subject::at(graph,self) {
            let sample=match self {Self::Edge(i)=>graph.edges[i].sample_frame,_=>self.node(graph).unwrap().sample_frame};
            return subject.select(Intent::Inspect(sample));
        }
        if graph.display_mode == TopologyMode::Port {
            match self {
                Self::Edge(i) => {
                    let edge = &graph.edges[i];
                    if let Ok(port) = graph.right_nodes[edge.right]
                        .key
                        .parse::<u16>()
                        .or_else(|_| graph.left_nodes[edge.left].key.parse::<u16>())
                    {
                        return TopologyInteractiveAction::InspectPort {
                            port,
                            sample_frame: edge.sample_frame,
                        };
                    }
                }
                _ => {
                    if let Some(node) = self.node(graph) {
                        if let Ok(port) = node.key.parse::<u16>() {
                            return TopologyInteractiveAction::InspectPort {
                                port,
                                sample_frame: node.sample_frame,
                            };
                        }
                    }
                }
            }
        }
        self.node(graph).map_or_else(
            || self.action_with_lang(graph, false, crate::i18n::Language::En),
            |node| TopologyInteractiveAction::InspectNode {
                is_process: node.is_process || node.is_unattributed,
                key: node.key.clone(),
                sample_frame: node.sample_frame,
            },
        )
    }

    #[cfg(test)]
    fn action(self, graph: &TopologyGraph, pin: bool) -> TopologyInteractiveAction {
        self.action_with_lang(graph, pin, crate::i18n::Language::ZhCn)
    }

    fn action_with_lang(
        self,
        graph: &TopologyGraph,
        pin: bool,
        lang: crate::i18n::Language,
    ) -> TopologyInteractiveAction {
        use TopologyInteractiveAction::*;
        if let Some(subject)=Subject::at(graph,self){
            let intent=match (self,pin) {
                (Self::Edge(i),true)=>Intent::Pin(pair_label(lang,graph,&graph.edges[i])),
                (Self::Edge(_),false)=>Intent::Connections,
                (_,true)=>Intent::Pin(self.node(graph).unwrap().display_title(lang).to_owned()),
                (_,false)=>Intent::Toggle,
            };
            return subject.select(intent)
        }
        if let Self::Edge(i) = self {
            let edge = &graph.edges[i];
            if graph.display_mode == TopologyMode::Port {
                if let Ok(port) = graph.right_nodes[edge.right]
                    .key
                    .parse::<u16>()
                    .or_else(|_| graph.left_nodes[edge.left].key.parse::<u16>())
                {
                    return if pin { PinPort(port) } else { TogglePort(port) };
                }
            }
            let process = edge.filter_process.clone();
            let mut ip = edge.filter_remote_ip.clone();
            // An anonymous link must keep both addresses. A single remote
            // predicate would also select the same peer's other clients.
            if process.is_none() && ip.parse::<std::net::IpAddr>().is_ok() {
                if let Ok(local)=graph.left_nodes[edge.left].key.parse::<std::net::IpAddr>(){
                    ip=format!("{local} ↔ {ip}");
                }
            }
            return if pin {
                PinTrack {
                    label: pair_label(lang, graph, edge),
                    process,
                    remote_ip: Some(ip),
                }
            } else {
                InspectPair {
                    process,
                    remote_ip: ip,
                    sample_frame: edge.sample_frame,
                }
            };
        }
        let node = self.node(graph).unwrap();
        let key = node.key.clone();
        if graph.display_mode == TopologyMode::Port {
            if let Ok(port) = key.parse::<u16>() {
                return if pin { PinPort(port) } else { TogglePort(port) };
            }
        }
        match (pin, node.is_process || node.is_unattributed) {
            (false, true) => ToggleProcess(key),
            (false, false) => ToggleHost(key),
            (true, is_process) => PinTrack {
                label: node.display_title(lang).to_owned(),
                process: is_process.then(|| key.clone()),
                remote_ip: (!is_process).then_some(key),
            },
        }
    }

    fn tooltip(
        self,
        lang: crate::i18n::Language,
        graph: &TopologyGraph,
        interactive: bool,
    ) -> (String, String) {
        let counts = |frames, bytes, errors, warnings, matched_frames, matched_bytes| {
            let mut text = if lang.is_en() {
                format!("{frames} frames · {}", format_bytes(bytes))
            } else {
                format!("{frames} 帧 · {}", format_bytes(bytes))
            };
            if graph.has_active_filter {
                if lang.is_en() {
                    text.push_str(&format!(
                        " · matched {matched_frames} frames · {}",
                        format_bytes(matched_bytes)
                    ));
                } else {
                    text.push_str(&format!(
                        " · 命中 {matched_frames} 帧 · {}",
                        format_bytes(matched_bytes)
                    ));
                }
            }
            for (label, count) in [
                (crate::i18n::t(lang, "Errors", "异常"), errors),
                (crate::i18n::t(lang, "Warnings", "警告"), warnings),
            ] {
                if count > 0 {
                    text.push_str(&format!(" · {label} {count}"));
                }
            }
            text
        };
        if let Self::Edge(i) = self {
            let edge = &graph.edges[i];
            let mut text = counts(
                edge.frames,
                edge.bytes,
                edge.errors,
                edge.warnings,
                edge.matched_frames,
                edge.matched_bytes,
            );
            text.push_str(&format!(
                " · {}",
                theme::protocol_display_label(&edge.dominant_proto)
            ));
            if let Some(&(forward, bytes, unknown)) = graph.edge_splits.get(i) {
                let (outgoing, incoming) = if unknown > 0 {
                    ("A → B", "B → A")
                } else {
                    (
                        crate::i18n::t(lang, "Sent", "发出"),
                        crate::i18n::t(lang, "Recv", "收到"),
                    )
                };
                if lang.is_en() {
                    text.push_str(&format!(
                        "\n{outgoing}  {forward} frames · {}    {incoming}  {} frames · {}",
                        format_bytes(bytes),
                        edge.frames.saturating_sub(forward),
                        format_bytes(edge.bytes.saturating_sub(bytes))
                    ));
                } else {
                    text.push_str(&format!(
                        "\n{outgoing}  {forward} 帧 · {}    {incoming}  {} 帧 · {}",
                        format_bytes(bytes),
                        edge.frames.saturating_sub(forward),
                        format_bytes(edge.bytes.saturating_sub(bytes))
                    ));
                }
                if unknown > 0 {
                    text.push_str(crate::i18n::t(
                        lang,
                        "\nA and B are ordered by address; capture did not record direction",
                        "\nA、B 按地址排序，抓包未记录收发方向",
                    ));
                }
            }
            if let Some(rtt) = edge.avg_rtt_ms {
                if lang.is_en() {
                    text.push_str(&format!(" · avg reply RTT {rtt:.1} ms"));
                } else {
                    text.push_str(&format!(" · 按应答统计平均 RTT {rtt:.1} ms"));
                }
            }
            (pair_label(lang, graph, edge), text)
        } else {
            let node = self.node(graph).unwrap();
            let title = node
                .display_subtitle(lang)
                .map_or_else(
                    || node.display_title(lang).to_owned(),
                    |ip| format!("{} · {ip}", node.display_title(lang)),
                );
            let mut text = counts(
                node.frames,
                node.bytes,
                node.errors,
                node.warnings,
                node.matched_frames,
                node.matched_bytes,
            );
            if let Some(count) = node.observed_pairs {
                if lang.is_en() {
                    text.push_str(&format!(" · {count} endpoint pairs"));
                } else {
                    text.push_str(&format!(" · {count} 对通信端点"));
                }
            }
            if interactive {
                text.push_str(if node.selected {
                    crate::i18n::t(lang, "\nClick to remove filter", "\n点击取消筛选")
                } else if graph.has_active_filter {
                    crate::i18n::t(lang, "\nClick to add to filter", "\n点击加入筛选")
                } else {
                    crate::i18n::t(lang, "\nClick to filter", "\n点击筛选此项")
                });
            }
            (title, text)
        }
    }
}

fn pair_label(lang: crate::i18n::Language, graph: &TopologyGraph, edge: &TopologyEdge) -> String {
    let left = graph.left_nodes[edge.left].display_title(lang);
    let right = graph.right_nodes[edge.right].display_title(lang);
    format!("{left} ↔ {right}")
}

use theme::byte_count as format_bytes;
fn severity(errors: u64, warnings: u64) -> Option<Color32> {
    [(errors, theme::ERROR), (warnings, theme::ALERT)]
        .into_iter()
        .find_map(|(count, color)| (count > 0).then_some(color))
}

pub(super) const ROW_HEIGHT: f32 = 46.0;
const CARD_HEIGHT: f32 = 42.0;
const CANVAS_PADDING: f32 = 12.0;
// Keep both trend lanes at the default 960 pt macOS size, even with
// 110% text. Below this limit the endpoint cards take precedence.
const TREND_CANVAS: f32 = 668.0;
const WIDE_CANVAS: f32 = 880.0;

fn text(p: &Painter, area: Rect, value: &str, size: f32, color: Color32, align: egui::Align) {
    theme::line(p, area, value, FontId::proportional(size), color, align);
}

/// Paint the graph and return a single action for the enclosing analysis view.
pub fn show_topology(ui: &mut Ui, graph: &TopologyGraph) -> Option<TopologyAction> {
    use TopologyInteractiveAction::*;
    match show_panel(ui, graph, false, None).action? {
        ToggleProcess(key) => Some(TopologyAction::FilterProcess(key)),
        ScopeNode {is_process:true,key} => Some(TopologyAction::FilterProcess(key)),
        ScopeNode {is_process:false,key} | ToggleHost(key) => Some(TopologyAction::FilterHost(key)),
        InspectPair {
            process,
            remote_ip,
            sample_frame,
        } => Some(TopologyAction::InspectPair {
            process,
            remote_ip,
            sample_frame,
        }),
        PinTrack {
            label,
            process,
            remote_ip,
        } => Some(TopologyAction::PinTrack {
            label,
            process,
            remote_ip,
        }),
        Projected(..)
        | ToggleProtocol(_)
        | ScopePort(_)
        | TogglePort(_)
        | ExcludePort(_)
        | InspectPort { .. }
        | InspectNode { .. }
        | ExcludeProcess(_)
        | ExcludeUnattributed
        | ExcludeHost(_)
        | PinPort(_)
        | ExcludeSelection
        | ViewPackets
        | ClearSelection => None,
    }
}

/// Paint aligned endpoint charts and report changes to the shared time selection.
pub fn show_topology_synced(
    ui: &mut Ui,
    graph: &TopologyGraph,
    external_hover_frac: Option<f32>,
) -> AlignedTopologyOutput {
    show_panel(ui, graph, true, external_hover_frac)
}

/// Let an enclosing workbench suppress topology-level Escape handling while a
/// higher-precedence overlay (command palette, settings, modal, drawer, etc.) is active.
pub fn set_allow_escape(ctx: &egui::Context, allow: bool) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("topology-allow-escape"), allow));
}

fn allow_escape(ctx: &egui::Context) -> bool {
    ctx.data(|d| {
        d.get_temp::<bool>(egui::Id::new("topology-allow-escape"))
            .unwrap_or(true)
    })
}

const POPUP_WAS_OPEN_KEY: &str = "topology-popup-was-open";

/// Let an enclosing workbench record that a popup was open before header
/// controls ran this frame so dismissing that popup via outside click or Escape
/// never leaks into topology canvas clear handling.
pub fn set_popup_was_open(ctx: &egui::Context, open: bool) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::new(POPUP_WAS_OPEN_KEY), open));
}

pub fn popup_was_open_before_panel(ctx: &egui::Context) -> bool {
    ctx.data(|d| {
        d.get_temp::<bool>(egui::Id::new(POPUP_WAS_OPEN_KEY))
            .unwrap_or(false)
    })
}

fn show_panel(
    ui: &mut Ui,
    graph: &TopologyGraph,
    interactive: bool,
    external_hover_frac: Option<f32>,
) -> AlignedTopologyOutput {
    let popup_was_open =
        ui.memory(|m| m.any_popup_open()) || popup_was_open_before_panel(ui.ctx());
    set_popup_was_open(ui.ctx(), false);
    let mut action = None;
    if graph.left_nodes.is_empty() && graph.right_nodes.is_empty() {
        let lang = crate::i18n::current(ui.ctx());
        let hint = if graph.has_active_filter {
            crate::i18n::t(
                lang,
                "No traffic matches the current filters",
                "没有符合当前筛选条件的通信记录",
            )
        } else {
            crate::i18n::t(
                lang,
                "No traffic in this time range",
                "这段时间内没有可显示的通信记录",
            )
        };
        ui.vertical_centered(|ui| {
            ui.add_space(24.0);
            ui.add(
                egui::Label::new(egui::RichText::new(hint).size(13.0).color(theme::MUTED)).wrap(),
            );
            ui.add_space(24.0);
        });
        if interactive
            && allow_escape(ui.ctx())
            && graph.has_active_filter
            && action.is_none()
            && !popup_was_open
            && !ui.memory(|m| m.any_popup_open())
            && !ui.ctx().wants_keyboard_input()
            && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            action = Some(TopologyInteractiveAction::ClearSelection);
        }
        return AlignedTopologyOutput {
            action,
            ..Default::default()
        };
    }
    egui::ScrollArea::vertical()
        .show(ui, |ui| {
            show_canvas(
                ui,
                graph,
                interactive,
                action,
                external_hover_frac,
                popup_was_open,
            )
        })
        .inner
}

fn card_rects(column: Rect, top: f32, count: usize) -> Vec<Rect> {
    let size = vec2(column.width(), CARD_HEIGHT);
    let x = column.left();
    let top = top + (ROW_HEIGHT - CARD_HEIGHT) * 0.5;
    (0..count)
        .map(|i| Rect::from_min_size(pos2(x, top + i as f32 * ROW_HEIGHT), size))
        .collect()
}

fn spark_rect(card: Rect, x: f32, width: f32) -> Rect {
    Rect::from_min_max(
        pos2(x, card.top() + 4.0),
        pos2(x + width, card.bottom() - 4.0),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SparkMeshKey {
    graph_revision: u64,
    frames: u64,
    bytes: u64,
    matched_frames: u64,
    matched_bytes: u64,
    bin_count: usize,
    order: [usize; 7],
    rect_w_bits: u32,
    rect_h_bits: u32,
    bin_width_bits: u32,
    grid_step_bits: u64,
    ppp_bits: u32,
    spark_style: u8,
    quant_ceiling: u32,
    tail_quant: u32,
    has_matched_overlay: bool,
    effective_end_bits: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SparkTintKey {
    MatchedContext,
    Unsoftened,
    Softened(u16),
}

struct CachedSparkMesh {
    key: SparkMeshKey,
    raw_ceiling_key: (u64, u64, u64, u64, u32, usize),
    raw_ceiling: f64,
    base_total: egui::Shape,
    tinted_key: SparkTintKey,
    placed_total: plot_ui::PlacedPlot,
    placed_matched: Option<plot_ui::PlacedPlot>,
}

#[derive(Default)]
struct SparkColumnBucket {
    peaks: [HashMap<String, (f64, std::time::Instant)>; 2],
    orders: [HashMap<String, (f64, [usize; 7])>; 2],
    meshes: [HashMap<String, CachedSparkMesh>; 2],
}

#[derive(Default)]
struct SparkVisualCache {
    // Indexed by ((is_left as usize) << 1) | (is_process as usize) so identical
    // IPs/ports on left and right columns never collide and lookups avoid String clones.
    buckets: [SparkColumnBucket; 4],
    #[cfg(test)]
    builds: u64,
    #[cfg(test)]
    hits: u64,
}

impl SparkVisualCache {
    #[inline]
    fn bucket_index(is_left: bool, is_process: bool) -> usize {
        (usize::from(is_left) << 1) | usize::from(is_process)
    }

    fn prune(&mut self, visible: &HashSet<(bool, bool, &str)>) {
        for (idx, bucket) in self.buckets.iter_mut().enumerate() {
            let is_left = (idx & 2) != 0;
            let is_process = (idx & 1) != 0;
            for peaks in &mut bucket.peaks {
                peaks.retain(|key, _| visible.contains(&(is_left, is_process, key.as_str())));
            }
            for orders in &mut bucket.orders {
                orders.retain(|key, _| visible.contains(&(is_left, is_process, key.as_str())));
            }
            for meshes in &mut bucket.meshes {
                meshes.retain(|key, _| visible.contains(&(is_left, is_process, key.as_str())));
            }
        }
    }

    fn update_ceiling(
        &mut self,
        is_left: bool,
        is_process: bool,
        key: &str,
        bytes_mode: bool,
        raw_ceiling: f64,
        now: std::time::Instant,
    ) -> f64 {
        let peaks = &mut self.buckets[Self::bucket_index(is_left, is_process)].peaks
            [usize::from(bytes_mode)];
        match peaks.get_mut(key) {
            Some((prev, last_instant)) => {
                let dt = now.saturating_duration_since(*last_instant).as_secs_f64();
                let next = if raw_ceiling >= *prev
                    || (*prev - raw_ceiling) <= raw_ceiling.max(1.0) * 1e-4
                {
                    raw_ceiling
                } else {
                    // Time-normalized exponential decay matching 0.90/frame at 60 Hz.
                    let decay = 0.90_f64.powf((dt * 60.0).clamp(0.0, 60.0));
                    *prev * decay + raw_ceiling * (1.0 - decay)
                };
                *prev = next;
                *last_instant = now;
                next
            }
            None => {
                peaks.insert(key.to_owned(), (raw_ceiling, now));
                raw_ceiling
            }
        }
    }

    fn protocol_order(
        &mut self,
        is_left: bool,
        is_process: bool,
        key: &str,
        bytes_mode: bool,
        now_t: f64,
        total_bins: &[[usize; 7]],
    ) -> [usize; 7] {
        let orders = &mut self.buckets[Self::bucket_index(is_left, is_process)].orders
            [usize::from(bytes_mode)];
        if let Some(&(at, cached)) = orders.get(key) {
            if (now_t - at).abs() < 3.0 {
                return cached;
            }
            let fresh = plot_ui::protocol_order(total_bins);
            if let Some(slot) = orders.get_mut(key) {
                *slot = (now_t, fresh);
            }
            return fresh;
        }
        let fresh = plot_ui::protocol_order(total_bins);
        orders.insert(key.to_owned(), (now_t, fresh));
        fresh
    }
}

fn effective_spark_end(graph: &TopologyGraph) -> Option<f64> {
    match (graph.live_bounds.map(|(_, last)| last), graph.spark_data_end) {
        (Some(live), Some(built)) => Some(live.min(built)),
        (Some(end), None) | (None, Some(end)) => Some(end),
        (None, None) => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_sparkline(
    p: &Painter,
    rect: Rect,
    node: &TopologyNode,
    is_left: bool,
    graph: &TopologyGraph,
    bright: bool,
    hover_dim_t: f32,
    crosshair: Option<f32>,
    selection: Option<(f64, f64)>,
    bytes_mode: bool,
    spark_cache: &mut SparkVisualCache,
) {
    let ppp = p.ctx().pixels_per_point().max(0.1);
    let clip = p.clip_rect().intersect(rect);
    if !clip.is_positive() {
        return;
    }
    let p = p.with_clip_rect(clip);
    p.rect_filled(rect, 0.0, super::TIMELINE_BG);
    p.hline(
        rect.x_range(),
        rect.bottom() - 0.5 / ppp,
        Stroke::new(1.0 / ppp, theme::HAIRLINE),
    );
    if let Some((grid, range)) = graph.spark_grid.zip(graph.view_range) {
        let span = plot_ui::chart_span(range);
        let width = (grid.step / span) as f32 * rect.width();
        let x = rect.left() + ((grid.start - range.0) / span) as f32 * rect.width();
        let spark_end = effective_spark_end(graph);
        let plot = if let Some((first, last)) = graph.live_bounds {
            let left = plot_ui::latest_pixel_edge(rect, range, first, ppp);
            let right = plot_ui::latest_pixel_edge(rect, range, spark_end.unwrap_or(last), ppp);
            p.with_clip_rect(clip.intersect(Rect::from_min_max(
                pos2(left.min(right), rect.top()),
                pos2(right, rect.bottom()),
            )))
        } else {
            p.clone()
        };
        let total_bins = if bytes_mode {
            &node.spark_bytes
        } else {
            &node.spark_total
        };
        let tail_seconds = spark_end.and_then(|end| plot_ui::partial_tail_bin(grid, end));
        let tail_quant = plot_ui::tail_bin_quant(grid.step, tail_seconds);
        let bucket_idx = SparkVisualCache::bucket_index(is_left, node.is_process);
        let mode_idx = usize::from(bytes_mode);
        let raw_ceiling_key = (
            graph.revision,
            node.frames,
            node.bytes,
            grid.step.to_bits(),
            tail_quant,
            total_bins.len(),
        );
        let raw_ceiling = spark_cache.buckets[bucket_idx].meshes[mode_idx]
            .get(node.key.as_str())
            .filter(|entry| entry.raw_ceiling_key == raw_ceiling_key)
            .map(|entry| entry.raw_ceiling)
            .unwrap_or_else(|| {
                let unit = if bytes_mode { 1000.0 } else { 1.0 };
                let full_denom = (grid.step * unit).max(1e-6);
                let tail_override = plot_ui::tail_bin_denom(grid.step, bytes_mode, tail_seconds);
                total_bins
                    .iter()
                    .enumerate()
                    .map(|(bin_idx, bin)| {
                        let denom = tail_override
                            .filter(|&(idx, _)| idx == bin_idx)
                            .map_or(full_denom, |(_, d)| d);
                        bin.iter().copied().max().unwrap_or(0) as f64 / denom
                    })
                    .fold(0.0_f64, f64::max)
            });
        let ceiling_rate = spark_cache.update_ceiling(
            is_left,
            node.is_process,
            &node.key,
            bytes_mode,
            raw_ceiling,
            std::time::Instant::now(),
        );
        let now_t = p.ctx().input(|i| i.time);
        let order = spark_cache.protocol_order(
            is_left,
            node.is_process,
            &node.key,
            bytes_mode,
            now_t,
            total_bins,
        );
        let floor_ceiling = if bytes_mode { 2.0 } else { 4.0 };
        let log_peak = (1.0 + ceiling_rate.max(floor_ceiling)).ln().max(1e-6);
        let quant_ceiling = (log_peak * 1024.0).round() as u32;
        let matched = graph.has_active_filter && node.matched_frames > 0;
        let mesh_key = SparkMeshKey {
            graph_revision: graph.revision,
            frames: node.frames,
            bytes: node.bytes,
            matched_frames: node.matched_frames,
            matched_bytes: node.matched_bytes,
            bin_count: total_bins.len(),
            order,
            rect_w_bits: rect.width().to_bits(),
            rect_h_bits: rect.height().to_bits(),
            bin_width_bits: width.to_bits(),
            grid_step_bits: grid.step.to_bits(),
            ppp_bits: ppp.to_bits(),
            spark_style: graph.spark_style,
            quant_ceiling,
            tail_quant,
            has_matched_overlay: matched,
            effective_end_bits: spark_end.map_or(u64::MAX, f64::to_bits),
        };
        let (tint_key, soften_factor) = if matched {
            (SparkTintKey::MatchedContext, 1.0_f32)
        } else if !bright {
            let base = if graph.has_active_filter { 0.52 } else { 1.0 };
            let target = if graph.has_active_filter { 0.25 } else { 0.35 };
            let factor = egui::lerp(base..=target, hover_dim_t.clamp(0.0, 1.0));
            if factor < 0.995 {
                (SparkTintKey::Softened((factor * 255.0).round() as u16), factor)
            } else {
                (SparkTintKey::Unsoftened, 1.0_f32)
            }
        } else {
            (SparkTintKey::Unsoftened, 1.0_f32)
        };
        let mut cache_hit = false;
        if let Some(entry) = spark_cache.buckets[bucket_idx].meshes[mode_idx]
            .get_mut(node.key.as_str())
            .filter(|entry| entry.key == mesh_key)
        {
            cache_hit = true;
            if entry.tinted_key != tint_key {
                let mut tinted = entry.base_total.clone();
                if matches!(tint_key, SparkTintKey::Softened(_)) {
                    plot_ui::soften_shape(&mut tinted, soften_factor);
                }
                entry.placed_total.set(tinted);
                entry.tinted_key = tint_key;
            }
            plot.add(entry.placed_total.at(x, rect.top(), ppp));
            if let Some(matched_plot) = &mut entry.placed_matched {
                plot.add(matched_plot.at(x, rect.top(), ppp));
            }
        }
        if cache_hit {
            #[cfg(test)]
            {
                spark_cache.hits += 1;
            }
        } else {
            let shape = |bins: &[[usize; 7]]| {
                plot_ui::sparkline_shape(
                    bins,
                    order,
                    width,
                    rect.height(),
                    ppp,
                    graph.spark_style,
                    grid.step,
                    bytes_mode,
                    ceiling_rate,
                    tail_seconds,
                )
            };
            let mut total = shape(total_bins);
            let mut placed_total = plot_ui::PlacedPlot::default();
            let base_total = if matched {
                plot_ui::tint_context_shape(&mut total);
                placed_total.set(total);
                egui::Shape::Noop
            } else {
                let base = total;
                if matches!(tint_key, SparkTintKey::Softened(_)) {
                    let mut softened = base.clone();
                    plot_ui::soften_shape(&mut softened, soften_factor);
                    placed_total.set(softened);
                } else {
                    placed_total.set(base.clone());
                }
                base
            };
            let mut placed_matched = if matched {
                let mut overlay = plot_ui::PlacedPlot::default();
                overlay.set(shape(if bytes_mode {
                    &node.spark_matched_bytes
                } else {
                    &node.spark_matched
                }));
                Some(overlay)
            } else {
                None
            };
            plot.add(placed_total.at(x, rect.top(), ppp));
            if let Some(matched_plot) = &mut placed_matched {
                plot.add(matched_plot.at(x, rect.top(), ppp));
            }
            let built = CachedSparkMesh {
                key: mesh_key,
                raw_ceiling_key,
                raw_ceiling,
                base_total,
                tinted_key: tint_key,
                placed_total,
                placed_matched,
            };
            let meshes = &mut spark_cache.buckets[bucket_idx].meshes[mode_idx];
            if let Some(slot) = meshes.get_mut(node.key.as_str()) {
                *slot = built;
            } else {
                meshes.insert(node.key.clone(), built);
            }
            #[cfg(test)]
            {
                spark_cache.builds += 1;
            }
        }
    }
    if let Some(((a, b), (first, last))) = selection.zip(graph.view_range) {
        let span = last - first;
        if span > 0.0 {
            let x = |time| {
                (rect.left() + ((time - first) / span) as f32 * rect.width())
                    .clamp(rect.left(), rect.right())
            };
            let (start, end) = (a.min(b), a.max(b));
            let (x0, x1) = (x(start), x(end));
            if x1 > x0 {
                let band = Rect::from_min_max(pos2(x0, rect.top()), pos2(x1, rect.bottom()));
                p.rect_filled(band, 0.0, theme::with_alpha(super::TIME_SELECTION, 56));
                for (time, x) in [(start, x0), (end, x1)] {
                    if (first..=last).contains(&time) {
                        p.vline(
                            x,
                            band.y_range(),
                            Stroke::new(1.0 / ppp, super::TIME_SELECTION),
                        );
                    }
                }
            }
        }
    }
    if let Some(frac) = crosshair {
        let x = super::pixel_floor(egui::lerp(rect.x_range(), frac), ppp).clamp(
            super::pixel_edge(rect.left(), ppp),
            super::pixel_edge(rect.right(), ppp) - 1.0 / ppp,
        ) + 0.5 / ppp;
        p.line_segment(
            [pos2(x, rect.top()), pos2(x, rect.bottom())],
            Stroke::new(1.0 / ppp, theme::with_alpha(theme::ACCENT_STRONG, 175)),
        );
    }
}

fn paint_node(
    lang: crate::i18n::Language,
    p: &Painter,
    rect: Rect,
    node: &TopologyNode,
    bright: bool,
    hover_dim_t: f32,
    focus: bool,
    (max_total_bytes, max_matched_bytes): (u64, u64),
) {
    let dim = focus && node.matched_frames == 0;
    let t = hover_dim_t.clamp(0.0, 1.0);
    let (fade, fill, border, width) = if node.selected {
        (0.0, theme::SELECTION, theme::ACCENT, 1.5)
    } else if bright {
        (0.0, theme::SELECTION, theme::ACCENT, 1.2)
    } else if t > 0.001 {
        let base_fade = if dim { 0.16 } else { 0.0 };
        let fade = egui::lerp(base_fade..=0.36, t);
        let fill = theme::CARD_BG.lerp_to_gamma(theme::with_alpha(theme::PANEL, 72), t);
        let border = theme::HAIRLINE.lerp_to_gamma(theme::CANVAS, fade);
        (fade, fill, border, 1.0)
    } else {
        let fade = if dim { 0.16 } else { 0.0 };
        let border = if dim {
            theme::SUBTLE_BORDER
        } else {
            theme::HAIRLINE
        };
        (fade, theme::CARD_BG, border, 1.0_f32)
    };
    let tone = |color: Color32| color.lerp_to_gamma(theme::CANVAS, fade);
    p.rect(
        rect,
        9.5,
        fill,
        Stroke::new(width, border),
        StrokeKind::Inside,
    );
    let sev = severity(node.errors, node.warnings);
    if let Some(color) = sev {
        let stripe = Rect::from_min_size(rect.min + vec2(2.5, 7.0), vec2(3.0, CARD_HEIGHT - 14.0));
        p.rect_filled(stripe, 1.5, tone(color));
    }
    let mut title = Rect::from_min_max(
        pos2(rect.left() + 9.0, rect.top() + 2.5),
        pos2(rect.right() - 9.0, rect.top() + 22.5),
    );
    let mut metrics = Rect::from_min_max(
        pos2(rect.left() + 9.0, rect.top() + 22.0),
        pos2(rect.right() - 9.0, rect.bottom() - 4.0),
    );
    let dot_color = if let Some(color) = sev {
        tone(color)
    } else if node.selected || bright {
        theme::ACCENT
    } else {
        tone(theme::with_alpha(theme::MUTED, 110))
    };
    p.circle_filled(pos2(title.left() + 3.5, title.center().y), 3.0, dot_color);
    title.min.x += 11.0;
    if node.selected {
        p.circle_filled(
            pos2(title.right() - 2.0, title.center().y),
            2.5,
            theme::ACCENT,
        );
        title.max.x -= 10.0;
    }
    text(p, title, node.display_title(lang), 14.0, tone(theme::INK), Min);
    if let Some(label) = node.display_subtitle(lang) {
        let mut subtitle = metrics;
        if node.is_unattributed {
            subtitle.max.x = subtitle.left() + subtitle.width() * 0.60;
        } else {
            subtitle.max.x = subtitle.left() + subtitle.width() * 0.48;
        }
        text(p, subtitle, label, 11.0, tone(theme::MUTED), Min);
        metrics.min.x = subtitle.right() + 4.0;
    }
    let (frames, bytes) = if focus && !dim {
        (node.matched_frames, node.matched_bytes)
    } else {
        (node.frames, node.bytes)
    };
    let volume = format_bytes(bytes);
    let value = match node.observed_pairs {
        Some(pairs) => {
            if lang.is_en() {
                format!("{} pairs · {volume}", theme::grouped_u64(pairs))
            } else {
                format!("{} 对 · {volume}", theme::grouped_u64(pairs))
            }
        }
        None => {
            if lang.is_en() {
                format!("{volume} · {} pkts", theme::grouped_u64(frames))
            } else {
                format!("{volume} · {} 帧", theme::grouped_u64(frames))
            }
        }
    };
    // When attribution needs a second line, keep one complete metric
    // instead of cutting off its unit. Full values remain in the popover.
    let font = FontId::proportional(11.5);
    let color = tone(theme::MUTED);
    let label = p.layout_no_wrap(value, font.clone(), color);
    if label.size().x <= metrics.width() {
        p.galley(
            pos2(
                metrics.right() - label.size().x,
                metrics.center().y - label.size().y * 0.5,
            ),
            label,
            color,
        );
    } else {
        theme::line(p, metrics, &volume, font, color, Max);
    }
    let bar = Rect::from_min_max(
        pos2(rect.left() + 9.0, rect.bottom() - 3.0),
        pos2(rect.right() - 9.0, rect.bottom() - 2.0),
    );
    if bar.width() > 0.0 {
        p.rect_filled(bar, 0, tone(theme::HAIRLINE));
        let (volume, max_volume) = if focus && !(bright && dim) {
            (node.matched_bytes, max_matched_bytes)
        } else {
            (node.bytes, max_total_bytes)
        };
        let fill = Rect::from_min_size(
            bar.min,
            vec2(
                bar.width() * (volume as f32 / max_volume.max(1) as f32),
                bar.height(),
            ),
        );
        p.rect_filled(fill, 0, theme::with_alpha(theme::ACCENT, 120));
    }
}

fn curve_distance_sq(curve: &CubicBezierShape, pointer: Pos2) -> f32 {
    let [a, _, _, b] = curve.points;
    if !Rect::from_two_pos(a, b).expand(6.0).contains(pointer) {
        return f32::INFINITY;
    }
    let mut previous = curve.points[0];
    let mut nearest = f32::INFINITY;
    for step in 1..=24 {
        let next = curve.sample(step as f32 / 24.0);
        let segment = next - previous;
        let t = (pointer - previous).dot(segment) / segment.length_sq().max(f32::EPSILON);
        nearest = nearest.min(pointer.distance_sq(previous + segment * t.clamp(0.0, 1.0)));
        previous = next;
    }
    nearest
}

#[derive(Clone, Copy)]
enum OverflowRow {
    Heading(&'static str),
    Node(usize),
}

#[derive(Clone, Default)]
struct TopologyUiState {
    query: String,
    focus_search: bool,
    composing: bool,
    overflow_key: Option<(u64, crate::i18n::Language, String)>,
    overflow_rows: Vec<OverflowRow>,
}

// The host running the GUI may not be either end of the capture. A peer
// might also be a loopback address. Use the same terms in the map and search.
fn endpoint_headings_localized(
    lang: crate::i18n::Language,
    graph: &TopologyGraph,
) -> (&'static str, &'static str) {
    match graph.display_mode {
        TopologyMode::Ip => (
            crate::i18n::t(lang, "Local IP", "本端 IP"),
            crate::i18n::t(lang, "Peer IP", "对端 IP"),
        ),
        TopologyMode::Port => (
            crate::i18n::t(lang, "Source Port", "源端口"),
            crate::i18n::t(lang, "Destination Port", "目的端口"),
        ),
        TopologyMode::Application => {
            if graph.unknown_direction == 0 {
                (
                    crate::i18n::t(lang, "App", "应用"),
                    crate::i18n::t(lang, "Peer", "对端"),
                )
            } else if graph.left_nodes.iter().any(|n| n.is_process)
                || graph
                    .overflow_nodes
                    .iter()
                    .any(|n| n.kind == OverflowNodeKind::Process)
            {
                (
                    crate::i18n::t(lang, "App / Endpoint A", "应用 / 端点 A"),
                    crate::i18n::t(lang, "Peer", "通信端点"),
                )
            } else {
                (
                    crate::i18n::t(lang, "Endpoint A", "端点 A"),
                    crate::i18n::t(lang, "Endpoint B", "端点 B"),
                )
            }
        }
    }
}

#[cfg(test)]
fn endpoint_headings(graph: &TopologyGraph) -> (&'static str, &'static str) {
    endpoint_headings_localized(crate::i18n::Language::ZhCn, graph)
}

impl TopologyUiState {
    fn update_overflow_rows(
        &mut self,
        lang: crate::i18n::Language,
        graph: &TopologyGraph,
    ) -> bool {
        let query = self.query.trim().to_lowercase();
        if self
            .overflow_key
            .as_ref()
            .is_some_and(|(revision, cached_lang, cached)| {
                *revision == graph.revision && *cached_lang == lang && cached == &query
            })
        {
            return false;
        }
        let ip = query.parse().ok();
        self.overflow_rows.clear();
        let split = graph
            .page
            .as_ref()
            .map_or(graph.omitted_left, |page| page.left_overflow)
            .min(graph.overflow_nodes.len());
        let (left, right) = endpoint_headings_localized(lang, graph);
        for (heading, indices) in [(left, 0..split), (right, split..graph.overflow_nodes.len())] {
            let start = self.overflow_rows.len();
            self.overflow_rows.push(OverflowRow::Heading(heading));
            self.overflow_rows.extend(
                indices
                    .filter(|&i| graph.overflow_nodes[i].matches(&query, ip))
                    .map(OverflowRow::Node),
            );
            if self.overflow_rows.len() == start + 1 {
                self.overflow_rows.pop();
            }
        }
        self.overflow_key = Some((graph.revision, lang, query));
        true
    }
}

fn overflow_row_id(popup: egui::Id, node: &OverflowNode) -> egui::Id {
    popup.with((node.kind, &node.key))
}

fn overflow_button(ui: &Ui, id: egui::Id, rect: Rect, label: &str) -> egui::Response {
    let response = ui.interact(rect, id, Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), label)
    });
    if ui.is_rect_visible(rect) {
        let visuals = ui.style().interact(&response);
        let padding = ui.spacing().button_padding.x;
        let galley = egui::WidgetText::from(label).into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            (rect.width() - 2.0 * padding).max(0.0),
            egui::TextStyle::Button,
        );
        ui.painter().rect(
            rect,
            visuals.corner_radius,
            visuals.weak_bg_fill,
            visuals.bg_stroke,
            StrokeKind::Inside,
        );
        ui.painter().galley(
            pos2(
                rect.left() + padding,
                rect.center().y - galley.size().y * 0.5,
            ),
            galley,
            visuals.text_color(),
        );
    }
    response
}

fn clear_overflow_state(ui: &mut Ui, id: egui::Id) {
    let query_id = id.with("query");
    ui.data_mut(|data| {
        data.remove::<TopologyUiState>(id);
        data.remove::<egui::text_edit::TextEditState>(query_id);
    });
    ui.memory_mut(|memory| {
        memory.surrender_focus(query_id);
    });
}

fn has_overflow_query(ui: &Ui, id: egui::Id) -> bool {
    ui.data(|data| {
        data.get_temp::<TopologyUiState>(id)
            .is_some_and(|state| !state.query.trim().is_empty())
    })
}

fn show_overflow_contents(
    ui: &mut Ui,
    id: egui::Id,
    width: f32,
    height: f32,
    graph: &TopologyGraph,
    just_opened: bool,
) -> (Option<TopologyInteractiveAction>, bool) {
    let lang = crate::i18n::current(ui.ctx());
    let inspect_label = crate::i18n::t(lang, "View Packets", "定位代表帧");
    let pin_label = crate::i18n::t(lang, "Pin Track", "钉选轨道");
    let exclude_label = exclude_node_label(lang);
    let query_id = id.with("query");
    let mut state = ui.data_mut(|data| data.remove_temp::<TopologyUiState>(id));
    if just_opened {
        state = None;
    }
    let opened = state.is_none();
    let mut state = state.unwrap_or_default();
    state.focus_search |= opened;

    if state.focus_search && !ui.is_sizing_pass() {
        ui.memory_mut(|memory| memory.request_focus(query_id));
        state.focus_search = false;
    }
    let mut composition_frame = state.composing;
    let search_has_focus = ui.memory(|memory| memory.has_focus(query_id));
    let search_had_focus = ui.memory(|memory| memory.had_focus_last_frame(query_id));
    if search_has_focus || search_had_focus {
        ui.input(|input| {
            for event in &input.events {
                match event {
                    egui::Event::Ime(egui::ImeEvent::Preedit(text)) => {
                        composition_frame = true;
                        state.composing = !text.is_empty();
                    }
                    egui::Event::Ime(egui::ImeEvent::Commit(_) | egui::ImeEvent::Disabled) => {
                        composition_frame = true;
                        state.composing = false;
                    }
                    _ => {}
                }
            }
        });
    }
    if composition_frame && search_had_focus && !search_has_focus {
        ui.memory_mut(|memory| {
            if memory.focused().is_none() {
                memory.request_focus(query_id);
            }
        });
    }
    let search_hint = match graph.display_mode {
        TopologyMode::Application => {
            crate::i18n::t(lang, "Search process, host, or IP", "搜索进程、主机名或 IP")
        }
        TopologyMode::Ip => crate::i18n::t(
            lang,
            "Search local or peer IP, hostname",
            "搜索本端或对端 IP、主机名",
        ),
        TopologyMode::Port => {
            crate::i18n::t(lang, "Search port or service", "搜索端口号或服务名")
        }
    };
    let search = ui.add(
        crate::theme::metrics::Size::Compact
            .field(&mut state.query)
            .id(query_id)
            .char_limit(64)
            .hint_text(search_hint)
            .desired_width(width)
            .return_key(None),
    );
    if search.has_focus() {
        ui.memory_mut(|memory| {
            memory.set_focus_lock_filter(
                query_id,
                egui::EventFilter {
                    horizontal_arrows: true,
                    vertical_arrows: true,
                    escape: true,
                    ..Default::default()
                },
            );
        });
    } else {
        state.composing = false;
    }
    // egui's popup also watches Escape. Let the editor process IME first,
    // then consume Escape here so it cannot dismiss the popup mid-composition.
    let escape =
        ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    if escape && !composition_frame {
        return (None, true);
    }
    indexed::pagination(ui, graph, &state.query);
    if graph.page.as_ref().is_some_and(|p| {
        p.search != state.query || p.number != indexed::options(ui.ctx()).page
    }) {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.weak(crate::i18n::t(lang, "Searching peers…", "查找通信对象…"));
        });
        ui.data_mut(|data| data.insert_temp(id, state));
        return (None, false);
    }
    let updated = state.update_overflow_rows(lang, graph);
    let rows = &state.overflow_rows;
    if rows.is_empty() {
        ui.label(crate::i18n::t(lang, "No matching nodes", "没有匹配的节点"));
        ui.data_mut(|data| data.insert_temp(id, state));
        return (None, false);
    }

    let font = egui::TextStyle::Button.resolve(ui.style());
    let button_width = |label: &str| {
        ui.painter()
            .layout_no_wrap(label.into(), font.clone(), theme::MUTED)
            .size()
            .x
            + 2.0 * ui.spacing().button_padding.x
    };
    let item_height = ui.spacing().interact_size.y.max(23.0);
    let gap = ui.spacing().item_spacing.x;
    let inspect_width = button_width(inspect_label);
    let pin_width = button_width(pin_label);
    let exclude_width = button_width(exclude_label);
    let actions_width = inspect_width + pin_width + exclude_width + 2.0 * gap;
    let stacked = width < actions_width + 120.0;
    let separate_actions = width < actions_width + 16.0;
    let row_height = if separate_actions {
        item_height * 4.0 + 6.0
    } else if stacked {
        item_height * 2.0 + 2.0
    } else {
        item_height
    };
    let spacing = ui.spacing().item_spacing.y;
    let list_height = (height - search.rect.height() - spacing).max(0.0);
    let content_height = (rows.len() as f32 * (row_height + spacing) - spacing).max(0.0);
    let desired_height = content_height.min(list_height);
    let mut scroll = egui::ScrollArea::vertical()
        .id_salt("overflow-rows")
        .drag_to_scroll(false)
        .min_scrolled_height(desired_height)
        .max_height(list_height)
        .auto_shrink([false, true]);
    if opened || search.changed() {
        scroll = scroll.vertical_scroll_offset(0.0);
    } else if updated {
        // The virtual list must register the focused widget even if its rank moved.
        if let Some(focused) = ui.memory(|memory| memory.focused()) {
            if let Some(index) = rows.iter().position(|row| match row {
                OverflowRow::Heading(_) => false,
                OverflowRow::Node(index) => {
                    let row_id = overflow_row_id(id, &graph.overflow_nodes[*index]);
                    [
                        row_id,
                        row_id.with("inspect"),
                        row_id.with("pin"),
                        row_id.with("exclude"),
                    ]
                    .contains(&focused)
                }
            }) {
                let stride = row_height + spacing;
                let max_offset =
                    (rows.len() as f32 * stride - spacing - list_height).max(0.0);
                scroll =
                    scroll.vertical_scroll_offset((index as f32 * stride).min(max_offset));
            }
        }
    }
    let mut action = None;
    scroll.show_rows(ui, row_height, rows.len(), |ui, range| {
        for index in range {
            let (_, row_rect) = ui.allocate_space(vec2(ui.available_width(), row_height));
            match rows[index] {
                OverflowRow::Heading(label) => {
                    text(ui.painter(), row_rect, label, 12.0, theme::MUTED, Min);
                }
                OverflowRow::Node(index) => {
                    let node = &graph.overflow_nodes[index];
                    let row_id = overflow_row_id(id, node);
                    let left = row_rect.left();
                    let y = row_rect.top();
                    let area =
                        |x, y, width| Rect::from_min_size(pos2(x, y), vec2(width, item_height));
                    let (name, inspect, pin, exclude) = if separate_actions {
                        (
                            area(left, y, row_rect.width()),
                            area(
                                left,
                                y + item_height + 2.0,
                                row_rect.width().min(inspect_width),
                            ),
                            area(
                                left,
                                y + 2.0 * (item_height + 2.0),
                                row_rect.width().min(pin_width),
                            ),
                            area(
                                left,
                                y + 3.0 * (item_height + 2.0),
                                row_rect.width().min(exclude_width),
                            ),
                        )
                    } else if stacked {
                        let bottom = y + item_height + 2.0;
                        (
                            area(left, y, row_rect.width()),
                            area(left, bottom, inspect_width),
                            area(left + inspect_width + gap, bottom, pin_width),
                            area(row_rect.right() - exclude_width, bottom, exclude_width),
                        )
                    } else {
                        let actions_left = row_rect.right() - actions_width;
                        (
                            area(left, y, (actions_left - left - gap).max(0.0)),
                            area(actions_left, y, inspect_width),
                            area(actions_left + inspect_width + gap, y, pin_width),
                            area(row_rect.right() - exclude_width, y, exclude_width),
                        )
                    };
                    if overflow_button(ui, row_id, name, node.display_label(lang))
                        .on_hover_text(if lang.is_en() {
                            format!(
                                "{}\n{} / {} frames · {}",
                                node.display_secondary_label(lang).unwrap_or(&node.key),
                                node.matched_frames,
                                node.total_frames,
                                format_bytes(node.bytes)
                            )
                        } else {
                            format!(
                                "{}\n{} / {} 帧 · {}",
                                node.display_secondary_label(lang).unwrap_or(&node.key),
                                node.matched_frames,
                                node.total_frames,
                                format_bytes(node.bytes)
                            )
                        })
                        .clicked()
                    {
                        action = Some(
                            Subject::other(graph, node)
                                .map(|s| s.select(Intent::Toggle))
                                .or_else(|| {
                                    (graph.display_mode == TopologyMode::Port)
                                        .then(|| {
                                            node.key
                                                .parse::<u16>()
                                                .ok()
                                                .map(TopologyInteractiveAction::TogglePort)
                                        })
                                        .flatten()
                                })
                                .unwrap_or_else(|| node.filter_action()),
                        );
                    }
                    if overflow_button(ui, row_id.with("inspect"), inspect, inspect_label).clicked()
                    {
                        action = Some(
                            Subject::other(graph, node)
                                .map(|s| s.select(Intent::Inspect(node.sample_frame)))
                                .or_else(|| {
                                    (graph.display_mode == TopologyMode::Port)
                                        .then(|| {
                                            node.key.parse::<u16>().ok().map(|port| {
                                                TopologyInteractiveAction::InspectPort {
                                                    port,
                                                    sample_frame: node.sample_frame,
                                                }
                                            })
                                        })
                                        .flatten()
                                })
                                .unwrap_or_else(|| TopologyInteractiveAction::InspectNode {
                                    is_process: node.is_process(),
                                    key: node.key.clone(),
                                    sample_frame: node.sample_frame,
                                }),
                        );
                    }
                    let pin_id = row_id.with("pin");
                    if overflow_button(ui, pin_id, pin, pin_label).clicked() {
                        let pin_node_label = node.display_label(lang).to_owned();
                        action = Some(
                            Subject::other(graph, node)
                                .map(|s| s.select(Intent::Pin(pin_node_label.clone())))
                                .or_else(|| {
                                    (graph.display_mode == TopologyMode::Port)
                                        .then(|| {
                                            node.key
                                                .parse::<u16>()
                                                .ok()
                                                .map(TopologyInteractiveAction::PinPort)
                                        })
                                        .flatten()
                                })
                                .unwrap_or_else(|| TopologyInteractiveAction::PinTrack {
                                    label: pin_node_label,
                                    process: node.is_process().then(|| node.key.clone()),
                                    remote_ip: (!node.is_process()).then(|| node.key.clone()),
                                }),
                        );
                    }
                    let exclude_id = row_id.with("exclude");
                    let response = if let Some(reason) = graph.exclude_disabled_reason {
                        let disabled = ui.new_child(
                            egui::UiBuilder::new()
                                .id_salt(exclude_id)
                                .max_rect(exclude)
                                .disabled(),
                        );
                        overflow_button(&disabled, exclude_id, exclude, exclude_label)
                            .on_disabled_hover_text(reason)
                    } else {
                        overflow_button(ui, exclude_id, exclude, exclude_label)
                    };
                    if response.clicked() {
                        action = Some(
                            Subject::other(graph, node)
                                .map(|s| s.select(Intent::Exclude))
                                .or_else(|| {
                                    (graph.display_mode == TopologyMode::Port)
                                        .then(|| {
                                            node.key
                                                .parse::<u16>()
                                                .ok()
                                                .map(TopologyInteractiveAction::ExcludePort)
                                        })
                                        .flatten()
                                })
                                .unwrap_or_else(|| node.exclude_action()),
                        );
                    }
                }
            }
        }
    });
    if action.is_none() {
        ui.data_mut(|data| data.insert_temp(id, state));
    }
    (action, false)
}

fn hit_test(p: Pos2, left: &[Rect], right: &[Rect], curves: &[CubicBezierShape], visible: impl Fn(usize)->bool) -> Option<Target> {
    if let Some(i) = left.iter().position(|r| r.contains(p)) {
        return Some(Target::Left(i));
    }
    if let Some(i) = right.iter().position(|r| r.contains(p)) {
        return Some(Target::Right(i));
    }
    curves
        .iter()
        .enumerate()
        .filter(|(i, _)|visible(*i))
        .map(|(i, curve)| (i, curve_distance_sq(curve, p)))
        .filter(|&(_, distance)| distance <= 6.0 * 6.0)
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(i, _)| Target::Edge(i))
}

#[derive(Clone)]
struct CanvasMenu {
    inspect: TopologyInteractiveAction,
    neighbours:Option<TopologyInteractiveAction>,
    pin: Option<TopologyInteractiveAction>,
    exclude: Option<TopologyInteractiveAction>,
    keyboard: bool,
    focus_first: bool,
}

fn show_canvas(
    ui: &mut Ui,
    graph: &TopologyGraph,
    interactive: bool,
    mut action: Option<TopologyInteractiveAction>,
    external_hover_frac: Option<f32>,
    popup_was_open: bool,
) -> AlignedTopologyOutput {
    use egui::PointerButton::Primary;

    let bytes_mode = super::timeline_ui::timeline_metric(ui.ctx()) == super::timeline_ui::TimelineMetric::BytesPerSecond;
    let width = ui.available_width();
    let (header, _) = ui.allocate_exact_size(vec2(width, 22.0), Sense::hover());
    let span = header.shrink2(vec2(CANVAS_PADDING.min(width * 0.5), 0.0));
    let show_trends = width >= TREND_CANVAS;
    let inner = span.width();
    let (spark_width, gap, left_width, right_width) = if width >= WIDE_CANVAS {
        (
            (inner * 0.16).clamp(110.0, 180.0),
            8.0,
            (inner * 0.20).clamp(160.0, 230.0),
            (inner * 0.22).clamp(175.0, 255.0),
        )
    } else if show_trends {
        ((inner * 0.112).clamp(74.0, 110.0), 6.0, inner * 0.226, inner * 0.237)
    } else {
        (0.0, 0.0, inner * 0.32, inner * 0.35)
    };
    let mut left_header = span;
    let mut right_header = span;
    left_header.min.x += spark_width + gap;
    left_header.max.x = left_header.left() + left_width;
    right_header.max.x -= spark_width + gap;
    right_header.min.x = right_header.right() - right_width;
    let lang = crate::i18n::current(ui.ctx());
    let (local_title, peer_title) = endpoint_headings_localized(lang, graph);
    for (area, label, count, omitted, align) in [
        (
            left_header,
            local_title,
            graph.left_nodes.len(),
            graph.omitted_left,
            Min,
        ),
        (
            right_header,
            peer_title,
            graph.right_nodes.len(),
            graph.omitted_right,
            Max,
        ),
    ] {
        let label = if omitted > 0 {
            format!("{label} · {count} / {}", count + omitted)
        } else {
            format!("{label} · {count}")
        };
        text(ui.painter(), area, &label, 11.0, theme::MUTED, align);
    }
    let middle = Rect::from_min_max(
        pos2(left_header.right() + 6.0, header.top()),
        pos2(right_header.left() - 6.0, header.bottom()),
    );
    if middle.width() >= 96.0 && graph.total_frames > 0 {
        let primary_label = if graph.has_active_filter {
            if lang.is_en() {
                format!(
                    "{} matched frames in window",
                    theme::grouped_u64(graph.matched_frames_total)
                )
            } else {
                format!("视窗命中 {} 帧", theme::grouped_u64(graph.matched_frames_total))
            }
        } else if interactive {
            crate::i18n::t(
                lang,
                "Click to filter · Double-click or right-click for packets",
                "点击节点筛选 · 双击或右键看报文",
            )
            .to_owned()
        } else if lang.is_en() {
            format!("{} frames in window", theme::grouped_u64(graph.total_frames))
        } else {
            format!("视窗 {} 帧", theme::grouped_u64(graph.total_frames))
        };
        let font = FontId::proportional(11.0);
        let galley = ui
            .painter()
            .layout_no_wrap(primary_label, font.clone(), theme::MUTED);
        if galley.size().x <= middle.width() {
            ui.painter()
                .galley(middle.center() - galley.size() * 0.5, galley, theme::MUTED);
        } else if !graph.has_active_filter && interactive {
            let fallback = if lang.is_en() {
                format!("{} frames in window", theme::grouped_u64(graph.total_frames))
            } else {
                format!("视窗 {} 帧", theme::grouped_u64(graph.total_frames))
            };
            let galley = ui.painter().layout_no_wrap(fallback, font, theme::MUTED);
            if galley.size().x <= middle.width() {
                ui.painter()
                    .galley(middle.center() - galley.size() * 0.5, galley, theme::MUTED);
            }
        }
    }
    if show_trends {
        let trend_title = crate::i18n::t(lang, "Traffic Trend", "流量趋势");
        let left_spark_header =
            Rect::from_min_max(span.min, pos2(span.left() + spark_width, span.bottom()));
        let right_spark_header =
            Rect::from_min_max(pos2(span.right() - spark_width, span.top()), span.max);
        text(
            ui.painter(),
            left_spark_header,
            trend_title,
            11.0,
            theme::MUTED,
            Min,
        );
        text(
            ui.painter(),
            right_spark_header,
            trend_title,
            11.0,
            theme::MUTED,
            Max,
        );
    }
    let rows = graph.left_nodes.len().max(graph.right_nodes.len());
    let size = vec2(
        width,
        (rows as f32 * ROW_HEIGHT).max(ui.available_height().max(0.0)),
    );
    let (rect, response) = ui.allocate_exact_size(size, Sense::click_and_drag());
    let left = card_rects(left_header, rect.top(), graph.left_nodes.len());
    let right = card_rects(right_header, rect.top(), graph.right_nodes.len());
    let curves: Vec<_> = graph
        .edges
        .iter()
        .map(|edge| {
            let a = left[edge.left].right_center();
            let b = right[edge.right].left_center();
            let bend = vec2((b.x - a.x) * 0.48, 0.0);
            let points = [a, a + bend, b - bend, b];
            CubicBezierShape::from_points_stroke(points, false, Color32::TRANSPARENT, Stroke::NONE)
        })
        .collect();
    let link_id=response.id.with("topology-expanded-links");
    let expanded=links::previous(ui.ctx(),graph,link_id);
    let target_at = |p| hit_test(p, &left, &right, &curves, |i| {
        graph.prominent(i) || expanded.is_some_and(|card|card.connects(i,&graph.edges[i]))
    });
    let columns = [
        (
            &graph.left_nodes,
            &left,
            Target::Left as fn(usize) -> Target,
            span.left(),
        ),
        (
            &graph.right_nodes,
            &right,
            Target::Right,
            span.right() - spark_width,
        ),
    ];
    let spark_at = |pointer| {
        if !show_trends || !response.interact_rect.contains(pointer) {
            return None;
        }
        columns.iter().find_map(|(nodes, cards, _, x)| {
            nodes.iter().zip(*cards).find_map(|(node, &card)| {
                let spark = spark_rect(card, *x, spark_width);
                spark.contains(pointer).then_some((spark, node))
            })
        })
    };
    let pointer = response.interact_pointer_pos();
    let time_range = graph.view_range.filter(|(first, last)| last > first);
    let at_time = |spark: Rect, x: f32, (first, last): (f64, f64)| {
        first + f64::from(((x - spark.left()) / spark.width()).clamp(0.0, 1.0)) * (last - first)
    };
    let drag_id = response.id.with("spark-drag");
    type SparkDrag=(Rect,f64,TopologyInteractiveAction);
    let mut spark_drag: Option<SparkDrag> = ui.ctx().data(|data| data.get_temp(drag_id));
    if response.drag_started_by(Primary) {
        let origin = ui.input(|input| input.pointer.press_origin());
        if let Some(((origin, pointer), range)) = origin.zip(pointer).zip(time_range) {
            let delta = pointer - origin;
            if let Some((spark, node)) = spark_at(origin).filter(|_| delta.x.abs() >= delta.y.abs()) {
                let condition=Target::from_node(graph,node).and_then(|t|Subject::at(graph,t))
                    .map(|subject|subject.select(Intent::Scope))
                    .or_else(|| {
                        (graph.display_mode == TopologyMode::Port)
                            .then(|| node.key.parse::<u16>().ok().map(TopologyInteractiveAction::ScopePort))
                            .flatten()
                    })
                    .unwrap_or_else(||TopologyInteractiveAction::ScopeNode{is_process:node.is_process||node.is_unattributed,key:node.key.clone()});
                let start = (spark, at_time(spark, origin.x, range),condition);
                ui.ctx().data_mut(|data| data.insert_temp(drag_id, start.clone()));
                spark_drag = Some(start);
            }
        }
    }
    let dragging = response.dragged_by(Primary);
    let drag_finished =
        response.drag_stopped_by(Primary) || !ui.input(|i| i.pointer.primary_down());
    let spark_drag_active = spark_drag.is_some() && (dragging || drag_finished);
    if drag_finished && spark_drag.is_some() {
        ui.ctx()
            .data_mut(|data| data.remove::<SparkDrag>(drag_id));
    }
    if dragging && spark_drag.is_none() {
        ui.scroll_with_delta_animation(
            vec2(0.0, response.drag_delta().y),
            egui::style::ScrollAnimation::none(),
        );
    }
    let preview = spark_drag.as_ref().map(|(spark,t,_)|(*spark,*t))
        .zip(time_range)
        .zip(pointer)
        .filter(|_| spark_drag_active)
        .and_then(|(((spark, mut start), range), pointer)| {
            let x = pointer.x.clamp(spark.left(), spark.right());
            let mut end = at_time(spark, x, range);
            let x_start =
                spark.left() + ((start - range.0) / (range.1 - range.0)) as f32 * spark.width();
            if let Some((first, last)) = graph.live_bounds {
                start = start.clamp(first, last);
                end = end.clamp(first, last);
            }
            ((end - start).abs() > 1e-9)
                .then_some(((start.min(end), start.max(end)), (x - x_start).abs() >= 3.0))
        });
    let selection_update = match preview {
        Some((selection, true)) => Some(Some(selection)),
        _ if graph.selection.is_some()
            && response.clicked_by(Primary)
            && pointer.and_then(spark_at).is_some() =>
        {
            Some(None)
        }
        _ => None,
    };
    let selection = preview
        .filter(|_| dragging)
        .map(|(selection, _)| selection)
        .or(selection_update.unwrap_or(graph.selection));

    let hover_pos = response
        .hover_pos()
        .filter(|&p| !spark_drag_active && response.interact_rect.contains(p));
    let mut hovered = hover_pos.and_then(target_at);
    if hovered.is_none(){
        if let Some((_,node))=hover_pos.and_then(|p|spark_at(p)){
            hovered=graph.left_nodes.iter().position(|n|std::ptr::eq(n,node)).map(Target::Left)
                .or_else(||graph.right_nodes.iter().position(|n|std::ptr::eq(n,node)).map(Target::Right));
        }
    }
    links::remember(ui.ctx(),graph,link_id,expanded,hovered);
    let hover_spotlight = hovered.is_some();
    let clicked_target = pointer
        .filter(|&p| {
            (response.clicked_by(Primary)
                || response.double_clicked_by(Primary)
                || response.secondary_clicked())
                && response.interact_rect.contains(p)
        })
        .and_then(target_at);
    let focus_id = response.id.with("active-node");
    if interactive {
        if let Some(id) = clicked_target.and_then(|target| target.focus_id(graph, response.id)) {
            ui.data_mut(|data| data.insert_temp(focus_id, id));
            if response.clicked_by(Primary) || response.double_clicked_by(Primary) {
                response.request_focus();
            }
        }
    }
    let menu_id = response.id.with("node-menu");
    let mut menu = egui::menu::BarState::load(ui.ctx(), menu_id);
    let mut menu_actions = ui.data(|data| data.get_temp::<CanvasMenu>(menu_id));
    let card = |target| match target {
        Target::Left(index) => left[index],
        Target::Right(index) => right[index],
        Target::Edge(_) => unreachable!(),
    };
    let mut focused = None;
    let mut keyboard_menu = None;
    if interactive && (response.has_focus() || menu_actions.as_ref().is_some_and(|m| m.keyboard)) {
        let active_id = ui.data(|data| data.get_temp::<egui::Id>(focus_id));
        let left_count = graph.left_nodes.len();
        let right_count = graph.right_nodes.len();
        let active = (0..left_count)
            .map(Target::Left)
            .chain((0..right_count).map(Target::Right))
            .find(|&target| target.focus_id(graph, response.id) == active_id)
            .unwrap_or(if left_count > 0 {
                Target::Left(0)
            } else {
                Target::Right(0)
            });
        focused = Some(active);
        if response.has_focus() && menu.is_none() {
            ui.memory_mut(|memory| {
                memory.set_focus_lock_filter(
                    response.id,
                    egui::EventFilter {
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        ..Default::default()
                    },
                );
            });
            let (up, down, previous, next, enter, open) = ui.input_mut(|input| {
                use egui::{Key, Modifiers};
                (
                    input.count_and_consume_key(Modifiers::NONE, Key::ArrowUp),
                    input.count_and_consume_key(Modifiers::NONE, Key::ArrowDown),
                    input.consume_key(Modifiers::NONE, Key::ArrowLeft),
                    input.consume_key(Modifiers::NONE, Key::ArrowRight),
                    input.consume_key(Modifiers::NONE, Key::Enter),
                    input.consume_key(Modifiers::SHIFT, Key::F10),
                )
            });
            let (index, from_right) = match active {
                Target::Left(index) => (index, false),
                Target::Right(index) => (index, true),
                Target::Edge(_) => unreachable!(),
            };
            let on_right = if previous && left_count != 0 {
                false
            } else if next && right_count != 0 {
                true
            } else {
                from_right
            };
            let count = if on_right { right_count } else { left_count };
            let index = index.saturating_add(down).saturating_sub(up).min(count - 1);
            let target = if on_right {
                Target::Right(index)
            } else {
                Target::Left(index)
            };
            focused = Some(target);
            ui.data_mut(|data| {
                data.insert_temp(focus_id, target.focus_id(graph, response.id).unwrap())
            });
            if response.gained_focus() || target != active {
                ui.scroll_to_rect(card(target), None);
            }
            if open {
                keyboard_menu = Some(target);
            } else if enter {
                action = Some(target.action_with_lang(graph, false, lang));
            }
        }
        if let Some(node) = focused.and_then(|target| target.node(graph)) {
            response.widget_info(|| {
                egui::WidgetInfo::selected(
                    egui::WidgetType::SelectableLabel,
                    ui.is_enabled(),
                    node.selected,
                    node.display_title(lang),
                )
            });
        }
    }
    if let Some(target) = keyboard_menu {
        let mut pos = card(target).intersect(ui.clip_rect()).left_bottom();
        if let Some(transform) = ui.ctx().layer_transform_to_global(ui.layer_id()) {
            pos = transform * pos;
        }
        egui::menu::MenuRoot::handle_menu_response(
            &mut menu,
            egui::menu::MenuResponse::Create(pos, response.id),
        );
        menu_actions = Some(CanvasMenu {
            inspect: target.inspect(graph),
            neighbours:target.node(graph).and_then(|_|Subject::at(graph,target)).map(|s|s.select(Intent::Neighbours)),
            pin: Some(target.action_with_lang(graph, true, lang)),
            exclude: target.exclude(graph),
            keyboard: true,
            focus_first: true,
        });
    } else if menu.is_some() || (response.secondary_clicked() && clicked_target.is_some()) {
        egui::menu::MenuRoot::context_click_interaction(&response, &mut menu);
        if let Some(target) = clicked_target.filter(|_| response.secondary_clicked()) {
            menu_actions = Some(CanvasMenu {
                inspect: target.inspect(graph),
                neighbours:target.node(graph).and_then(|_|Subject::at(graph,target)).map(|s|s.select(Intent::Neighbours)),
                pin: Some(target.action_with_lang(graph, true, lang)),
                exclude: target.exclude(graph),
                keyboard: false,
                focus_first: false,
            });
        }
    }
    let spark_hover = hover_pos.and_then(|pointer| {
        spark_at(pointer).map(|(spark, node)| ((pointer.x - spark.left()) / spark.width(), node))
    });
    let local_hover_frac = spark_hover.map(|(frac, _)| frac);
    let crosshair = if spark_drag_active {
        None
    } else {
        local_hover_frac.or_else(|| {
            external_hover_frac
                .filter(|frac| frac.is_finite())
                .map(|frac| frac.clamp(0.0, 1.0))
        })
    };
    if let Some(node)=hovered.and_then(|target|target.node(graph)){
        lens::paint(ui.ctx(),graph,node,bytes_mode);
    }
    let moment=lens::bin(graph,crosshair).filter(|_|hovered.is_none()&&graph.edge_activity.iter().any(|b|!b.is_empty()));
    let linked = |i:usize, edge: &TopologyEdge| hovered.is_some_and(|target| target.connects(i, edge))
        ||moment.is_some_and(|bin|graph.edge_activity.get(i).is_some_and(|bits|lens::has(bits,bin)));
    let hover_spotlight=hover_spotlight||moment.is_some();
    let reduced_motion = super::reduce_workbench_motion(ui.ctx());
    let spotlight_t = theme::animate_scalar(
        ui.ctx(),
        response.id.with("topology-spotlight"),
        if hover_spotlight { 1.0 } else { 0.0 },
        theme::MOTION_FAST_SECS,
        reduced_motion,
    );
    let focus = graph.has_active_filter;
    let scale = |bytes:Option<u64>| bytes.unwrap_or(1).max(1) as f32;
    let total_scale = scale(graph.edges.iter().map(|edge| edge.bytes).max());
    let focus_scale = if focus {
        scale(graph.edges.iter().map(|edge| edge.matched_bytes).max())
    } else {
        total_scale
    };
    let painter = ui.painter().clone();
    let p = &painter;
    let mut left_bright = vec![false; graph.left_nodes.len()];
    let mut right_bright = vec![false; graph.right_nodes.len()];
    let mut left_has_edge = vec![false; graph.left_nodes.len()];
    let mut right_has_edge = vec![false; graph.right_nodes.len()];
    let mut highlights = Vec::new();
    let mut hovered_edge_pill = None;
    for (i, (mut curve, edge)) in curves.into_iter().zip(&graph.edges).enumerate().rev() {
        left_has_edge[edge.left] = true;
        right_has_edge[edge.right] = true;
        let highlight = linked(i, edge);
        if highlight {
            left_bright[edge.left] = true;
            right_bright[edge.right] = true;
        }
        if !graph.prominent(i) && !highlight {
            continue;
        }
        let dim = focus && edge.matched_frames == 0;
        let (base_alpha, base_width) = if dim {
            (
                56.0_f32,
                egui::lerp(0.8..=2.5, (edge.bytes as f32/total_scale).sqrt()),
            )
        } else {
            let alpha = if focus { 245.0_f32 } else { 115.0_f32 };
            let bytes = if focus {
                edge.matched_bytes
            } else {
                edge.bytes
            };
            let width = egui::lerp(1.2..=4.5, (bytes as f32/focus_scale).sqrt());
            (alpha, width)
        };
        let (alpha, width) = if highlight {
            (248, base_width + 0.8)
        } else if spotlight_t > 0.001 {
            let target_alpha = if dim { 18.0 } else { 72.0 };
            (
                egui::lerp(base_alpha..=target_alpha, spotlight_t).round() as u8,
                base_width,
            )
        } else {
            (base_alpha as u8, base_width)
        };
        let color = severity(edge.errors, edge.warnings)
            .unwrap_or_else(|| protocol_color(&edge.dominant_proto));
        if hovered == Some(Target::Edge(i)) {
            let bytes = if focus && edge.matched_bytes > 0 {
                edge.matched_bytes
            } else {
                edge.bytes
            };
            hovered_edge_pill = Some((
                curve.sample(0.5),
                color,
                edge.dominant_proto.as_str(),
                bytes,
            ));
        }
        curve.stroke = Stroke::new(width, theme::with_alpha(color, alpha)).into();
        if highlight {
            highlights.push(egui::Shape::CubicBezier(curve));
        } else {
            p.add(curve);
        }
    }
    p.extend(highlights);
    if let Some((mid, color, proto, bytes)) = hovered_edge_pill {
        let proto_label = theme::protocol_display_label_localized(lang, proto);
        let label = if proto_label.is_empty() {
            format_bytes(bytes)
        } else {
            format!("{proto_label} · {}", format_bytes(bytes))
        };
        let galley = p.layout_no_wrap(label, FontId::proportional(10.5), color);
        let pill_size = vec2(galley.size().x + 14.0, galley.size().y + 6.0);
        let half_w = pill_size.x * 0.5 + 4.0;
        let half_h = pill_size.y * 0.5 + 4.0;
        let cx = mid
            .x
            .clamp(rect.left() + half_w, (rect.right() - half_w).max(rect.left() + half_w));
        let cy = mid
            .y
            .clamp(rect.top() + half_h, (rect.bottom() - half_h).max(rect.top() + half_h));
        let pill = Rect::from_center_size(pos2(cx, cy), pill_size);
        p.rect(
            pill,
            pill_size.y * 0.5,
            theme::CANVAS,
            Stroke::new(1.0_f32, theme::with_alpha(color, 195)),
            StrokeKind::Inside,
        );
        p.galley(
            pos2(
                pill.center().x - galley.size().x * 0.5,
                pill.center().y - galley.size().y * 0.5,
            ),
            galley,
            color,
        );
    }
    let max_bytes = graph
        .left_nodes
        .iter()
        .chain(&graph.right_nodes)
        .fold((0_u64, 0_u64), |(total, matched), node| {
            (total.max(node.bytes), matched.max(node.matched_bytes))
        });
    let spark_cache_id = response.id.with("topology-spark-cache");
    let spark_cache_handle = ui.ctx().data_mut(|data| {
        data.get_temp_mut_or_default::<std::sync::Arc<std::sync::Mutex<SparkVisualCache>>>(
            spark_cache_id,
        )
        .clone()
    });
    let mut spark_cache = spark_cache_handle.lock().unwrap_or_else(|p| p.into_inner());
    let mut visible_spark_keys: HashSet<(bool, bool, &str)> = HashSet::new();
    for (nodes, cards, target, spark_x) in columns {
        for (i, (node, &rect)) in nodes.iter().zip(cards).enumerate() {
            if !ui.is_rect_visible(rect) {
                continue;
            }
            let target = target(i);
            let is_left = matches!(target, Target::Left(_));
            let has_edge = if is_left {
                left_has_edge[i]
            } else {
                right_has_edge[i]
            };
            let bright = hovered == Some(target)
                || if is_left {
                    left_bright[i]
                } else {
                    right_bright[i]
                };
            let hover_dim_t = if !bright { spotlight_t } else { 0.0 };
            paint_node(lang, p, rect, node, bright, hover_dim_t, focus, max_bytes);
            if let Some(a) = links::outside_button(
                ui,
                graph,
                target,
                rect,
                interactive,
                right_header.left() - left_header.right(),
                has_edge,
            ) {
                action = Some(a);
            }
            if focused == Some(target) {
                p.rect_stroke(
                    rect.shrink(1.0),
                    8.0,
                    Stroke::new(2.0_f32, theme::ACCENT_STRONG),
                    StrokeKind::Inside,
                );
            }
            if show_trends {
                visible_spark_keys.insert((is_left, node.is_process, node.key.as_str()));
                paint_sparkline(
                    p,
                    spark_rect(rect, spark_x, spark_width),
                    node,
                    is_left,
                    graph,
                    bright,
                    hover_dim_t,
                    crosshair,
                    selection,
                    bytes_mode,
                    &mut spark_cache,
                );
            }
        }
    }
    spark_cache.prune(&visible_spark_keys);
    drop(spark_cache);

    if spark_drag_active || spark_hover.is_some() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Crosshair);
    }
    if let Some((target, pointer)) = hovered.filter(|_|spark_hover.is_none()).zip(hover_pos) {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        if !response.secondary_clicked() && menu.is_none() {
            let (title, details) = target.tooltip(lang, graph, interactive);
            paint_tooltip(&response, pointer, title, Some(details));
        }
    } else if let Some(((frac, node), pointer)) = spark_hover.zip(hover_pos) {
        let spark_end = effective_spark_end(graph);
        if let Some((grid, bin)) = graph
            .spark_grid
            .zip(graph.view_range)
            .and_then(|(grid, range)| {
                let t = range.0 + f64::from(frac) * plot_ui::chart_span(range);
                if graph.live_bounds.is_some_and(|(first, _)| t < first)
                    || spark_end.is_some_and(|end| t > end)
                {
                    return None;
                }
                grid.bin_index(t).map(|bin| (grid, bin))
            })
            .filter(|_| menu.is_none())
        {
            let detail = if bytes_mode {
                let tail_seconds = spark_end.and_then(|end| plot_ui::partial_tail_bin(grid, end));
                let eff_step = tail_seconds
                    .filter(|&(idx, _)| idx == bin)
                    .map_or(grid.step, |(_, elapsed)| {
                        elapsed.clamp((grid.step * 0.25).max(0.05), grid.step.max(0.05))
                    })
                    .max(1e-9);
                let rate_u64 = |bins: &[[usize; 7]]| {
                    let bytes = bins
                        .get(bin)
                        .map_or(0, |counts| counts.iter().sum::<usize>())
                        as f64;
                    (bytes / eff_step).clamp(0.0, u64::MAX as f64).round() as u64
                };
                let total_rate = rate_u64(&node.spark_bytes);
                if focus {
                    let matched_rate = rate_u64(&node.spark_matched_bytes);
                    if lang.is_en() {
                        format!(
                            "Bucket matched {} / {}/s · Window matched {} / {}",
                            format_bytes(matched_rate),
                            format_bytes(total_rate),
                            format_bytes(node.matched_bytes),
                            format_bytes(node.bytes),
                        )
                    } else {
                        format!(
                            "此时段命中 {} / {}/秒 · 窗口命中 {} / {}",
                            format_bytes(matched_rate),
                            format_bytes(total_rate),
                            format_bytes(node.matched_bytes),
                            format_bytes(node.bytes),
                        )
                    }
                } else if lang.is_en() {
                    format!(
                        "Bucket {}/s · Window total {}",
                        format_bytes(total_rate),
                        format_bytes(node.bytes),
                    )
                } else {
                    format!(
                        "此时段 {}/秒 · 窗口总量 {}",
                        format_bytes(total_rate),
                        format_bytes(node.bytes),
                    )
                }
            } else {
                let cur_total = node
                    .spark_total
                    .get(bin)
                    .map_or(0, |counts| counts.iter().sum::<usize>());
                let cur_matched = node
                    .spark_matched
                    .get(bin)
                    .map_or(0, |counts| counts.iter().sum::<usize>());
                let peak = node
                    .spark_total
                    .iter()
                    .map(|counts| counts.iter().sum::<usize>())
                    .max()
                    .unwrap_or(0);
                if focus {
                    if lang.is_en() {
                        format!(
                            "Bucket matched {cur_matched} / {cur_total} frames · Peak {peak} frames"
                        )
                    } else {
                        format!("此时段命中 {cur_matched} / {cur_total} 帧 · 窗口峰值 {peak} 帧")
                    }
                } else if lang.is_en() {
                    format!("Bucket {cur_total} frames · Peak {peak} frames")
                } else {
                    format!("此时段 {cur_total} 帧 · 窗口峰值 {peak} 帧")
                }
            };
            paint_tooltip(
                &response,
                pointer,
                node.display_title(lang).to_owned(),
                Some(detail),
            );
        }
    }
    let menu_was_open = menu.is_some();
    if let Some(mut actions) = menu_actions {
        // Keep the target selected when opening the menu, even if the graph reranks.
        menu.show(&response, |ui| {
            let lang = crate::i18n::current(ui.ctx());
            if interactive {
                let inspect = ui.add(theme::controls::menu_item(crate::i18n::t(
                    lang,
                    "View Packets",
                    "定位代表帧",
                )));
                if actions.focus_first && !ui.is_sizing_pass() {
                    inspect.request_focus();
                    actions.focus_first = false;
                }
                if inspect.clicked() {
                    action = Some(actions.inspect.clone());
                    ui.close_menu();
                }
                if let Some(next) = &actions.neighbours {
                    if ui
                        .add(theme::controls::menu_item(crate::i18n::t(
                            lang,
                            "Show Related Only",
                            "只看相关通信",
                        )))
                        .clicked()
                    {
                        action = Some(next.clone());
                        ui.close_menu();
                    }
                }
                if let Some(exclude) = &actions.exclude {
                    let response = ui.add_enabled(
                        graph.exclude_disabled_reason.is_none(),
                        theme::controls::menu_item(exclude_node_label(lang)),
                    );
                    let response = if let Some(reason) = graph.exclude_disabled_reason {
                        response.on_disabled_hover_text(reason)
                    } else {
                        response
                    };
                    if response.clicked() {
                        action = Some(exclude.clone());
                        ui.close_menu();
                    }
                }
            }
            if let Some(pin) = &actions.pin {
                if ui
                    .add(theme::controls::menu_item(crate::i18n::t(
                        lang,
                        "Pin Track",
                        "钉选为时间轴对比轨道",
                    )))
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Pin as a timeline comparison track and optional status bar monitor",
                        "同时固定为时间轴对比轨道与状态栏独立盯盘项（均可独立开关）",
                    ))
                    .clicked()
                {
                    action = Some(pin.clone());
                    ui.close_menu();
                }
            }
        });
        if menu.is_some() {
            ui.data_mut(|data| data.insert_temp(menu_id, actions));
        } else {
            if actions.keyboard
                && (action.is_some() || ui.input(|i| i.key_pressed(egui::Key::Escape)))
            {
                response.request_focus();
            }
            ui.data_mut(|data| data.remove::<CanvasMenu>(menu_id));
        }
    }
    let menu_is_open = menu.is_some();
    menu.store(ui.ctx(), menu_id);
    // Keep the identity from the mouse-down, even when a new sample has
    // changed card ranks during the gesture. Apply once, on release.
    if drag_finished && matches!(selection_update, Some(Some(_))) {
        if let Some((_,_,condition))=spark_drag {
            action=Some(condition);
        }
    }
    let double_click = interactive
        .then(|| {
            clicked_target.filter(|target| {
                response.double_clicked_by(Primary) && !matches!(target, Target::Edge(_))
            })
        })
        .flatten();
    let click = clicked_target.filter(|_| double_click.is_none() && response.clicked_by(Primary));
    let popup_open = popup_was_open || ui.memory(|m| m.any_popup_open());
    let blank_click = interactive
        && graph.has_active_filter
        && action.is_none()
        && !menu_was_open
        && !menu_is_open
        && !popup_open
        && !dragging
        && !spark_drag_active
        && response.clicked_by(Primary)
        && clicked_target.is_none()
        && pointer.is_some_and(|p| response.interact_rect.contains(p) && spark_at(p).is_none());
    let escape_clear = interactive
        && allow_escape(ui.ctx())
        && graph.has_active_filter
        && action.is_none()
        && !menu_was_open
        && !menu_is_open
        && !popup_open
        && (!ui.ctx().wants_keyboard_input() || response.has_focus())
        && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    AlignedTopologyOutput {
        action: action
            .or_else(|| double_click.map(|target| target.inspect(graph)))
            .or_else(|| click.map(|target| target.action_with_lang(graph, false, lang)))
            .or_else(|| {
                (blank_click || escape_clear).then_some(TopologyInteractiveAction::ClearSelection)
            }),
        hover_frac: local_hover_frac,
        selection_update,
    }
}

fn paint_tooltip(response: &egui::Response, pointer: Pos2, title: String, details: Option<String>) {
    let ctx = &response.ctx;
    let screen = ctx.screen_rect().shrink(4.0);
    let p = ctx.layer_painter(egui::LayerId::new(
        egui::Order::Tooltip,
        response.id.with("tooltip"),
    ));
    let wrap = (screen.width() - 16.0).clamp(1.0, 360.0);
    let title = p.layout(title, FontId::proportional(13.0), theme::INK, wrap);
    let details =
        details.map(|details| p.layout(details, FontId::proportional(12.0), theme::MUTED, wrap));
    let mut size = title.size() + vec2(16.0, 10.0);
    if let Some(details) = &details {
        size.x = size.x.max(details.size().x + 16.0);
        size.y += details.size().y + 3.0;
    }
    let x = (pointer.x + 12.0)
        .min(screen.right() - size.x)
        .max(screen.left());
    let y = if pointer.y + 12.0 + size.y <= screen.bottom() {
        pointer.y + 12.0
    } else {
        (pointer.y - 12.0 - size.y).max(screen.top())
    };
    let rect = Rect::from_min_size(pos2(x, y), size);
    p.rect(
        rect,
        6,
        theme::CARD_BG,
        Stroke::new(1.0_f32, theme::HAIRLINE),
        StrokeKind::Inside,
    );
    let text = rect.min + vec2(8.0, 5.0);
    if let Some(details) = details {
        p.galley(
            text + vec2(0.0, title.size().y + 3.0),
            details,
            theme::MUTED,
        );
    }
    p.galley(text, title, theme::INK);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet<'a>(process: Option<&'a str>, remote_ip: &'a str, bytes: u64) -> TopologyPacket<'a> {
        TopologyPacket {
            index: 17,
            process,
            local_ip: "10.0.0.2",
            remote_ip,
            remote_host: None,
            protocol: "TCP",
            bytes,
            rtt_ms: None,
            is_error: false,
            direction: Some(protocol_analyzer_core::PacketDirection::Outbound),            is_warn: false,
        }
    }

    #[test]
    fn edge_drill_pins_a_pair_and_uses_its_own_evidence_not_two_busy_nodes() {
        let a=packet(None,"192.0.2.1",99);
        let b=TopologyPacket{local_ip:"10.0.0.3",..packet(None,"192.0.2.1",105)};
        let c=packet(None,"192.0.2.2",95);
        let graph=TopologyGraph::build_focus_context_timed(
            [(a,Some(0.25),true,true),(b,Some(0.75),true,true),(c,Some(0.75),true,true)].into_iter(),
            (0.,1.),ChartStyle::Line as u8,None,false,&HashSet::new(),&HashSet::new(),false,&[]);
        let i=graph.edges.iter().position(|e|e.bytes==99).unwrap();
        let bits=&graph.edge_activity[i];
        assert!(lens::has(bits,graph.spark_grid.unwrap().bin_index(0.25).unwrap()));
        assert!(!lens::has(bits,graph.spark_grid.unwrap().bin_index(0.75).unwrap()));
        let pair="10.0.0.2 ↔ 192.0.2.1";
        assert!(matches!(Target::Edge(i).action(&graph,false),
            TopologyInteractiveAction::InspectPair {process:None,remote_ip,..}if remote_ip==pair));
        assert!(matches!(Target::Edge(i).action(&graph,true),
            TopologyInteractiveAction::PinTrack {process:None,remote_ip:Some(ip),..}if ip==pair));
    }

    #[test]
    fn topology_sparkline_retains_per_bin_bytes_for_rate_view() {
        let rows = [(0.25, 80), (0.50, 120), (0.75, 30)];
        let graph = TopologyGraph::build_focus_context_timed(
            rows.into_iter().map(|(time, bytes)| {
                (
                    packet(Some("app"), "192.0.2.1", bytes),
                    Some(time),
                    true,
                    true,
                )
            }),
            (0.0, 1.0),
            ChartStyle::Line as u8,
            None,
            false,
            &HashSet::new(),
            &HashSet::new(),
            false,
            &[],
        );
        let node = graph
            .left_nodes
            .iter()
            .find(|node| node.is_process)
            .unwrap();
        assert_eq!(node.spark_bytes.iter().flatten().sum::<usize>(), 230);
        assert_eq!(node.spark_bytes.len(), node.spark_total.len());
        assert_eq!(node.spark_matched_bytes, node.spark_bytes);
    }

    #[test]
    fn compact_topology_preserves_ranking_groups_and_padded_sparklines() {
        let rows: Vec<_> = (1..=20)
            .map(|i| {
                let local = format!("10.0.0.{i}");
                let remote = format!("203.0.113.{i}");
                (local, remote)
            })
            .collect();
        let input = || {
            rows.iter()
                .enumerate()
                .map(|(i, (local, remote))| {
                    let process = (i == 2 || i == 17).then_some("capture");
                    let time = Some(if i == 0 { 0.99 } else { 1.0 + i as f64 * 0.02 });
                    let matched = i == 0 || i == 17;
                    let in_scope = i != 0;
                    (
                        TopologyPacket {
                            local_ip: local,
                            remote_host: Some("resolved.example"),
                            index: i,
                            ..packet(process, remote, if i == 17 { 1 } else { 100 })
                        },
                        time,
                        matched,
                        in_scope,
                    )
                })
                .chain(std::iter::once((
                    packet(None, &rows[1].1, 900),
                    Some(0.99),
                    true,
                    false,
                )))
        };
        let selected_hosts = HashSet::from([rows[17].1.clone()]);
        let selected_processes = HashSet::from(["capture".to_owned()]);
        let legacy = TopologyGraph::build_focus_context_timed(
            input(),
            (0.99, 2.0),
            0,
            None,
            true,
            &selected_processes,
            &selected_hosts,
            true,
            &[],
        );
        let compact = TopologyGraph::from_compact_packets(
            input().map(|(packet, time, matched, in_scope)| {
                let packet = TopologyPacketCompact {
                    index: packet.index,
                    process: packet.process,
                    local_ip: packet.local_ip.parse().unwrap(),
                    remote_ip: packet.remote_ip.parse().unwrap(),
                    remote_host: None,
                    protocol: packet.protocol,
                    bytes: packet.bytes,
                    rtt_ms: packet.rtt_ms,
                    is_error: packet.is_error,
                    direction: Some(protocol_analyzer_core::PacketDirection::Outbound),                    is_warn: packet.is_warn,
                };
                (packet, time, matched, in_scope)
            }),
            (0.99, 2.0),
            0,
            None,
            true,
            &selected_processes,
            &selected_hosts,
            true,
            &[],
            |_| Some("resolved.example"),
        );
        // The padding row's host label does not participate in ranking or name selection.
        assert_eq!(compact, legacy);
        assert_eq!(compact.right_nodes[0].key, rows[17].1);
        assert!(compact.right_nodes[0].selected);
        assert_eq!(compact.matched_frames_total, 1);
        assert_eq!(compact.total_frames, 19);
        let unknown = compact
            .left_nodes
            .iter()
            .find(|node| node.is_unattributed)
            .unwrap();
        assert_eq!(unknown.frames, 17);
        assert_eq!(unknown.spark_total.iter().flatten().sum::<usize>(), 19);
    }

    #[test]
    fn high_cardinality_topology_only_allocates_sparklines_for_canvas_cards() {
        let ip = |prefix: u32, id: usize| IpAddr::V4((prefix | id as u32).into());
        let rows = (0..5000).map(|id| {
            (
                TopologyPacketCompact {
                    index: id,
                    process: None,
                    local_ip: ip(0x0a00_0000, id),
                    remote_ip: ip(0xcb00_0000, id),
                    remote_host: None,
                    protocol: "TCP",
                    bytes: 100,
                    rtt_ms: None,
                    is_error: false,
                    direction: Some(protocol_analyzer_core::PacketDirection::Outbound),                    is_warn: false,
                },
                Some(0.5),
                true,
                true,
            )
        });
        let calls = std::cell::Cell::new(0);
        let selected = ip(0xcb00_0000, 4999).to_string();
        let graph = TopologyGraph::from_compact_packets(
            rows,
            (0.0, 1.0),
            0,
            None,
            false,
            &HashSet::new(),
            &HashSet::from([selected.clone()]),
            false,
            &[],
            |_| {
                calls.set(calls.get() + 1);
                Some("retained.example")
            },
        );
        assert_eq!((graph.omitted_left, graph.omitted_right), (4990, 4988));
        assert_eq!(calls.get(), 5000);
        assert_eq!(graph.overflow_nodes.len(), 9978);
        assert_eq!(graph.right_nodes[0].key, selected);
        let retained_bytes: usize = graph
            .left_nodes
            .iter()
            .chain(&graph.right_nodes)
            .map(|node| {
                assert_eq!(node.spark_total.iter().flatten().sum::<usize>(), 1);
                (node.spark_total.capacity() + node.spark_matched.capacity())
                    * std::mem::size_of::<[usize; 7]>()
            })
            .sum();
        assert_eq!(
            retained_bytes,
            22 * 2 * graph.spark_grid.unwrap().bins * std::mem::size_of::<[usize; 7]>()
        );
    }

    #[test]
    fn empty_topology_copy_follows_the_filter_state() {
        let context = egui::Context::default();
        for (filter, expected) in [
            (true, "没有符合当前筛选条件的通信记录"),
            (
                false,
                "这段时间内没有可显示的通信记录",
            ),
        ] {
            let graph = TopologyGraph {
                has_active_filter: filter,
                ..Default::default()
            };
            let output = context.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(300.0, 180.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        show_topology(ui, &graph);
                    });
                },
            );
            assert!(output.shapes.iter().any(|shape| matches!(&shape.shape,
                egui::Shape::Text(text) if text.galley.text() == expected && !text.galley.elided
            )));
        }
    }

    #[test]
    fn aggregates_packets_and_promotes_resolved_hostnames() {
        let ip = "203.0.113.2";
        let packets = (0..4).map(|i| TopologyPacket {
            protocol: if i == 2 { "UDP" } else { "TCP" },
            rtt_ms: [Some(12.0), Some(28.0), None, None][i],
            remote_host: (i == 1).then_some("example.test"),
            is_error: i == 0,
            is_warn: i == 1,
            ..packet((i < 3).then_some("curl"), ip, [700, 300, 900, 2][i])
        });
        let graph = TopologyGraph::build(packets);
        assert!(!graph.has_active_filter);
        assert_eq!(graph.matched_frames_total, graph.total_frames);
        let edge = &graph.edges[0];
        assert_eq!(
            (edge.matched_frames, edge.matched_bytes),
            (edge.frames, edge.bytes)
        );
        assert_eq!(
            (edge.frames, edge.bytes, edge.errors, edge.warnings),
            (3, 1900, 1, 1)
        );
        assert_eq!(edge.dominant_proto, "TCP");
        assert_eq!(edge.avg_rtt_ms, Some(20.0));
        assert_eq!(edge.filter_remote_ip, ip);
        let remote = &graph.right_nodes[0];
        assert_eq!(remote.title, "example.test");
        assert_eq!(remote.subtitle.as_deref(), Some(ip));
        assert_eq!((remote.key.as_str(), remote.frames), (ip, 4));
        assert_eq!(graph.left_nodes[1].key, UNATTRIBUTED_NODE_KEY);
    }

    #[test]
    fn groups_unattributed_traffic_only_when_the_window_has_a_process() {
        let remote = "192.0.2.1";
        let unattributed = || {
            ["198.51.100.42", "ff02::1"]
                .into_iter()
                .enumerate()
                .map(|(i, local_ip)| TopologyPacket {
                    index: 12 - i,
                    local_ip,
                    protocol: "ARP",
                    ..packet(None, remote, 10)
                })
        };
        let offline = TopologyGraph::build(unattributed());
        assert_eq!(offline.left_nodes.len(), 2);
        for (node, ip) in offline.left_nodes.iter().zip(["198.51.100.42", "ff02::1"]) {
            assert_eq!(node.key, ip);
            assert!(!node.is_process && !node.is_unattributed);
        }

        let graph = TopologyGraph::build(
            unattributed().chain([packet(Some("curl"), remote, 100), packet(None, remote, 30)]),
        );
        assert_eq!(graph.left_nodes.len(), 2);
        assert_eq!(graph.left_nodes[0].key, "curl");
        let group = &graph.left_nodes[1];
        assert_eq!(group.key, UNATTRIBUTED_NODE_KEY);
        assert_eq!(group.title, "未归属流量");
        assert_eq!(group.subtitle.as_deref(), Some("系统 / ARP / 组播"));
        assert!(!group.is_process && group.is_unattributed);
        assert_eq!((group.frames, group.bytes), (3, 50));
        let edge = &graph.edges[1];
        assert_eq!((edge.left, edge.right, edge.frames), (1, 0, 3));
        assert_eq!(edge.dominant_proto, "ARP");
        assert_eq!(edge.sample_frame, 12);
    }

    #[test]
    fn cards_and_overflow_distinguish_the_reserved_process_name() {
        let ip = "192.0.2.1";
        let same_key = || {
            [
                packet(Some(UNATTRIBUTED_NODE_KEY), ip, 2),
                packet(None, ip, 1),
            ]
        };
        let graph = TopologyGraph::build(same_key().into_iter());
        let expected = [
            TopologyInteractiveAction::ExcludeProcess(UNATTRIBUTED_NODE_KEY.into()),
            TopologyInteractiveAction::ExcludeUnattributed,
        ];
        assert_eq!(
            graph
                .left_nodes
                .iter()
                .map(TopologyNode::exclude_action)
                .collect::<Vec<_>>(),
            expected
        );

        let names: Vec<_> = (0..10).map(|i| format!("process-{i}")).collect();
        let graph = TopologyGraph::build(
            names
                .iter()
                .map(|name| packet(Some(name), ip, 100))
                .chain(same_key()),
        );
        assert_eq!(
            graph
                .overflow_nodes
                .iter()
                .map(OverflowNode::exclude_action)
                .collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn timed_histograms_share_window_bins_and_matched_domains_rank_first() {
        let remote = "192.0.2.1";
        let context = "192.0.2.2";
        let zero_bytes = "192.0.2.3";
        let graph = TopologyGraph::build_focus_context_timed(
            [
                (packet(None, context, 2000), Some(100.0), false, true),
                (
                    TopologyPacket {
                        local_ip: "ff02::1",
                        ..packet(None, context, 3000)
                    },
                    Some(101.0),
                    false,
                    true,
                ),
                (packet(Some("curl"), remote, 200), Some(100.0), true, true),
                (
                    TopologyPacket {
                        protocol: "UDP",
                        ..packet(Some("curl"), remote, 800)
                    },
                    Some(124.0),
                    false,
                    true,
                ),
                (packet(Some("curl"), remote, 100), Some(148.0), true, true),
                (packet(Some("curl"), zero_bytes, 0), Some(124.0), true, true),
                (packet(Some("curl"), remote, 0), None, true, true),
                (packet(Some("curl"), remote, 0), Some(99.0), true, true),
                (packet(Some("curl"), remote, 0), Some(149.0), true, true),
                (packet(Some("curl"), remote, 0), Some(f64::NAN), true, true),
            ]
            .into_iter(),
            (100.0, 148.0),
            ChartStyle::Line as u8,
            None,
            true,
            &HashSet::from(["curl".into()]),
            &HashSet::from([context.into()]),
            true,
            &[],
        );
        assert_eq!(graph.view_range, Some((100.0, 148.0)));
        let [first, second, last] = graph.right_nodes.as_slice() else {
            panic!("expected three domains")
        };
        assert_eq!(
            (first.key.as_str(), second.key.as_str(), last.key.as_str()),
            (remote, zero_bytes, context)
        );
        assert!(last.selected);
        let grid = graph.spark_grid.unwrap();
        let tcp = protocol_bucket("TCP");
        let udp = protocol_bucket("UDP");
        let b100 = grid.bin_index(100.0).unwrap();
        let b101 = grid.bin_index(101.0).unwrap();
        let b124 = grid.bin_index(124.0).unwrap();
        let b148 = grid.bin_index(148.0).unwrap();
        let mut total = vec![[0; 7]; grid.bins];
        total[b100][tcp] = 1;
        total[b124][udp] = 1;
        total[b148][tcp] = 1;
        let mut matched = total.clone();
        matched[b124][udp] = 0;
        assert_eq!(first.spark_total, total);
        assert_eq!(first.spark_matched, matched);
        total[b124][tcp] += 1;
        matched[b124][tcp] += 1;
        assert_eq!(graph.left_nodes[0].spark_total, total);
        assert_eq!(graph.left_nodes[0].spark_matched, matched);
        let group = &graph.left_nodes[1];
        assert!(group.is_unattributed && group.selected);
        assert_eq!(group.spark_total, last.spark_total);
        assert_eq!(
            (group.spark_total[b100][tcp], group.spark_total[b101][tcp]),
            (1, 1)
        );
        assert_eq!(group.spark_matched, vec![[0; 7]; grid.bins]);
        assert_eq!((graph.total_frames, graph.matched_frames_total), (10, 7));
    }

    #[test]
    fn caps_each_side_and_the_visible_edges() {
        let names: Vec<_> = (0..13).map(|i| format!("process-{i}")).collect();
        let ips: Vec<_> = (0..15).map(|i| format!("192.0.2.{i}")).collect();
        let packets = names.iter().enumerate().flat_map(|(i, name)| {
            ips.iter()
                .enumerate()
                .map(move |(j, ip)| packet(Some(name), ip, (15 * i + j) as u64))
        });
        let graph = TopologyGraph::build(packets);
        assert_eq!((graph.left_nodes.len(), graph.omitted_left), (10, 3));
        assert_eq!((graph.right_nodes.len(), graph.omitted_right), (12, 3));
        assert_eq!(graph.total_frames, 195);
        assert_eq!(graph.edges.len(), 32);
        assert_eq!((graph.edges[0].bytes, graph.edges[31].bytes), (194, 157));
    }

    #[test]
    fn paints_in_a_headless_context() {
        let full = TopologyGraph::build(std::iter::once(packet(Some("curl"), "192.0.2.1", 100)));
        for graph in [TopologyGraph::default(), full] {
            let output = egui::Context::default().run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    assert_eq!(show_topology(ui, &graph), None);
                });
            });
            assert!(!output.shapes.is_empty());
        }
    }

    fn focus_graph() -> TopologyGraph {
        focus_graph_in((0.0, 12.0))
    }

    fn focus_graph_in(view: (f64, f64)) -> TopologyGraph {
        let remote = "192.0.2.1";
        let focus = [
            (
                TopologyPacket {
                    index: 3,
                    protocol: "UDP",
                    ..packet(Some("curl"), remote, 900)
                },
                false,
            ),
            (packet(Some("curl"), remote, 100), true),
            (
                TopologyPacket {
                    index: 23,
                    ..packet(Some("curl"), "192.0.2.3", 50)
                },
                true,
            ),
        ];
        let context = [
            "Zigbee", "ARP", "ICMPv6", "ICMP", "HTTP", "QUIC", "TLS", "DNS", "Alpha",
        ]
        .into_iter()
        .map(|protocol| {
            (
                TopologyPacket {
                    protocol,
                    ..packet(None, "192.0.2.2", 500)
                },
                false,
            )
        });
        TopologyGraph::build_focus_context_timed(
            focus
                .into_iter()
                .chain(context)
                .enumerate()
                .map(|(i, (packet, matched))| (packet, Some(i as f64), matched, true)),
            view,
            ChartStyle::Line as u8,
            None,
            true,
            &HashSet::from(["curl".into()]),
            &HashSet::from([remote.into()]),
            true,
            &["TCP".into()],
        )
    }

    #[test]
    fn sparkline_bins_stay_aligned_when_the_view_pans_within_a_grid_step() {
        let before = focus_graph_in((0.01, 12.01));
        let after = focus_graph_in((0.02, 12.02));
        assert_ne!(before.view_range, after.view_range);
        assert_eq!(before.spark_grid.unwrap(), after.spark_grid.unwrap());
        assert_eq!(before.left_nodes, after.left_nodes);
        assert_eq!(before.right_nodes, after.right_nodes);
    }

    #[test]
    fn focus_context_preserves_totals_and_unmatched_protocols() {
        let graph = focus_graph();
        assert!(graph.has_active_filter);
        assert_eq!((graph.matched_frames_total, graph.total_frames), (2, 12));
        assert_eq!(graph.active_protocols, ["TCP"]);
        assert_eq!(
            graph.available_protocols,
            [
                "TCP", "UDP", "DNS", "TLS", "QUIC", "HTTP", "ICMP", "ICMPv6", "ARP", "Alpha",
                "Zigbee"
            ]
        );

        let curl = &graph.left_nodes[0];
        assert_eq!(curl.key, "curl");
        assert!(curl.is_process && curl.selected);
        assert_eq!(
            (
                curl.frames,
                curl.bytes,
                curl.matched_frames,
                curl.matched_bytes
            ),
            (3, 1050, 2, 150)
        );
        let local = &graph.left_nodes[1];
        assert!(local.is_unattributed && local.selected);
        assert_eq!(
            (local.frames, local.matched_frames, local.matched_bytes),
            (9, 0, 0)
        );
        let remote = &graph.right_nodes[0];
        assert_eq!(remote.key, "192.0.2.1");
        assert!(remote.selected);
        assert_eq!(
            (remote.frames, remote.matched_frames, remote.matched_bytes),
            (2, 1, 100)
        );
        assert!(graph.right_nodes[1..].iter().all(|node| !node.selected));

        let edge = &graph.edges[0];
        assert_eq!(
            (
                edge.frames,
                edge.bytes,
                edge.matched_frames,
                edge.matched_bytes,
                edge.sample_frame
            ),
            (2, 1000, 1, 100, 17)
        );
        let context = &graph.edges[2];
        assert_eq!(
            (context.bytes, context.matched_frames, context.matched_bytes),
            (4500, 0, 0)
        );
    }

    struct View<'a> {
        ctx: egui::Context,
        graph: &'a TopologyGraph,
        width: f32,
    }

    impl<'a> View<'a> {
        fn new(graph: &'a TopologyGraph, width: f32) -> Self {
            Self {
                ctx: egui::Context::default(),
                graph,
                width,
            }
        }

        fn frame(
            &self,
            time: f64,
            events: Vec<egui::Event>,
        ) -> (egui::FullOutput, Option<TopologyInteractiveAction>) {
            let (output, (action, _)) = self.aligned_frame(time, events, None);
            (output, action)
        }

        fn aligned_frame(
            &self,
            time: f64,
            events: Vec<egui::Event>,
            external: Option<f32>,
        ) -> (
            egui::FullOutput,
            (Option<TopologyInteractiveAction>, Option<f32>),
        ) {
            let (output, result) = self.synced_frame(time, events, external);
            (output, (result.action, result.hover_frac))
        }

        fn synced_frame(
            &self,
            time: f64,
            events: Vec<egui::Event>,
            external: Option<f32>,
        ) -> (egui::FullOutput, AlignedTopologyOutput) {
            let mut result = AlignedTopologyOutput::default();
            let output = self.ctx.run(
                egui::RawInput {
                    time: Some(time),
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(self.width, 520.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        result = show_topology_synced(ui, self.graph, external)
                    });
                },
            );
            (output, result)
        }

        fn view_menu_frame(
            &self,
            time: f64,
            events: Vec<egui::Event>,
            can_compare: bool,
        ) -> (egui::FullOutput, Option<TopologyInteractiveAction>) {
            let mut action = None;
            let output = self.ctx.run(
                egui::RawInput {
                    time: Some(time),
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(self.width, 520.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        set_popup_was_open(ctx, ctx.memory(|m| m.any_popup_open()));
                        ui.horizontal(|ui| {
                            theme::control_row(ui);
                            action = show_view_menu(
                                ui,
                                Some(self.graph),
                                self.graph.has_active_filter,
                                can_compare,
                            )
                            .action;
                        });
                        if let Some(canvas_action) = show_topology_synced(ui, self.graph, None).action
                        {
                            action = Some(canvas_action);
                        }
                    });
                },
            );
            (output, action)
        }

        fn click_with_view_menu(
            &self,
            time: f64,
            pos: Pos2,
            button: egui::PointerButton,
            can_compare: bool,
        ) -> Option<TopologyInteractiveAction> {
            let event = |pressed| egui::Event::PointerButton {
                pos,
                button,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            self.view_menu_frame(
                time,
                vec![egui::Event::PointerMoved(pos), event(true)],
                can_compare,
            );
            self.view_menu_frame(time + 0.02, vec![event(false)], can_compare)
                .1
        }

        fn click(
            &self,
            time: f64,
            pos: Pos2,
            button: egui::PointerButton,
        ) -> Option<TopologyInteractiveAction> {
            let event = |pressed| egui::Event::PointerButton {
                pos,
                button,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            assert_eq!(
                self.frame(time, vec![egui::Event::PointerMoved(pos), event(true)])
                    .1,
                None
            );
            self.frame(time + 0.01, vec![event(false)]).1
        }
    }

    fn label_center(output: &egui::FullOutput, label: &str) -> Pos2 {
        output
            .shapes
            .iter()
            .find_map(|shape| {
                if let egui::Shape::Text(text) = &shape.shape {
                    let pos = text.visual_bounding_rect().center();
                    if text.galley.text() == label && shape.clip_rect.contains(pos) {
                        return Some(pos);
                    }
                }
                None
            })
            .unwrap_or_else(|| {
                let visible: Vec<_> = output
                    .shapes
                    .iter()
                    .filter_map(|shape| {
                        if let egui::Shape::Text(text) = &shape.shape {
                            Some((
                                text.galley.text().to_owned(),
                                text.visual_bounding_rect().center(),
                                shape.clip_rect,
                            ))
                        } else {
                            None
                        }
                    })
                    .collect();
                panic!("missing visible label {label:?}; text shapes = {visible:#?}")
            })
    }

    fn spark_areas(output: &egui::FullOutput, fill: Color32) -> Vec<Rect> {
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Mesh(mesh)
                    if mesh.vertices.iter().any(|vertex| vertex.color == fill) =>
                {
                    Some(shape.clip_rect)
                }
                _ => None,
            })
            .collect()
    }

    fn spark_backgrounds(output: &egui::FullOutput) -> Vec<Rect> {
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect) if rect.fill == super::super::TIMELINE_BG => {
                    Some(rect.rect)
                }
                _ => None,
            })
            .collect()
    }

    fn selection_bands(output: &egui::FullOutput) -> Vec<Rect> {
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Rect(band)
                    if band.fill == theme::with_alpha(super::super::TIME_SELECTION, 56) =>
                {
                    Some(band.rect)
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn shared_selection_paints_on_every_visible_sparkline() {
        let mut graph = focus_graph();
        assert_eq!(graph.selection, None);
        graph.selection = Some((9.0, -2.0));
        let (output, _) = View::new(&graph, 960.0).frame(0.1, vec![]);
        let areas = spark_backgrounds(&output);
        let bands = selection_bands(&output);
        assert_eq!(
            bands.len(),
            graph.left_nodes.len() + graph.right_nodes.len()
        );
        assert_eq!(bands.len(), areas.len());
        for (band, area) in bands.iter().zip(areas) {
            assert_eq!(band.min, area.min);
            assert_eq!(band.bottom(), area.bottom());
            assert!((band.right() - (area.left() + 0.75 * area.width())).abs() < 0.001);
        }
        let boundaries: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::LineSegment { points, stroke }
                    if stroke.color == super::super::TIME_SELECTION =>
                {
                    Some(*points)
                }
                _ => None,
            })
            .collect();
        assert_eq!(boundaries.len(), bands.len());
        for (points, band) in boundaries.into_iter().zip(bands) {
            assert_eq!(points, [band.right_top(), band.right_bottom()]);
        }
    }

    #[test]
    fn sparkline_drag_previews_and_commits_selection_and_click_clears_it() {
        let mut graph = focus_graph();
        graph.selection = Some((1.0, 2.0));
        let view = View::new(&graph, 960.0);
        let (output, _) = view.frame(0.1, vec![]);
        let areas = spark_backgrounds(&output);
        for (i, (area, start_frac, end_frac, release_frac)) in [
            (areas[0], 0.25, 0.75, 1.2),
            (areas[graph.left_nodes.len()], 0.75, 0.25, -0.2),
        ]
        .into_iter()
        .enumerate()
        {
            let time = 1.0 + i as f64;
            let at = |frac| pos2(area.left() + frac * area.width(), area.center().y);
            let start = at(start_frac);
            let end = at(end_frac);
            let release = at(release_frac);
            let button = |pos, pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            let (_, pressed) = view.synced_frame(
                time,
                vec![egui::Event::PointerMoved(start), button(start, true)],
                None,
            );
            assert_eq!(pressed.selection_update, None);
            let (output, live) =
                view.synced_frame(time + 0.05, vec![egui::Event::PointerMoved(end)], Some(0.5));
            let (t0, t1) = live.selection_update.flatten().expect("live selection");
            assert!((t0 - 3.0).abs() < 1e-5 && (t1 - 9.0).abs() < 1e-5);
            assert_eq!(live.action, None);
            assert_eq!(live.hover_frac, None);
            assert_eq!(
                output.platform_output.cursor_icon,
                egui::CursorIcon::Crosshair
            );
            let bands = selection_bands(&output);
            assert_eq!(bands.len(), areas.len());
            for (band, area) in bands.iter().zip(&areas) {
                assert!((band.left() - (area.left() + 0.25 * area.width())).abs() < 0.001);
                assert!((band.right() - (area.left() + 0.75 * area.width())).abs() < 0.001);
            }

            let (_, released) = view.synced_frame(
                time + 0.1,
                vec![egui::Event::PointerMoved(release), button(release, false)],
                None,
            );
            let (t0, t1) = released
                .selection_update
                .flatten()
                .expect("final selection");
            let (expected_start, expected_end) = if i == 0 { (3.0, 12.0) } else { (0.0, 9.0) };
            assert!((t0 - expected_start).abs() < 1e-5 && (t1 - expected_end).abs() < 1e-5);

            view.synced_frame(
                time + 0.2,
                vec![egui::Event::PointerMoved(end), button(end, true)],
                None,
            );
            let (output, clicked) = view.synced_frame(time + 0.21, vec![button(end, false)], None);
            assert_eq!(clicked.selection_update, Some(None));
            assert_eq!(clicked.action, None);
            assert!(selection_bands(&output).is_empty());
        }
    }

    #[test]
    fn sparkline_drag_clamps_to_live_bounds_and_ignores_empty_future() {
        let mut graph = focus_graph();
        let (output, _) = View::new(&graph, 960.0).frame(0.1, vec![]);
        let area = spark_backgrounds(&output)[0];
        graph.live_bounds = Some((3.0, 9.0));

        for (start_frac, end_frac, expected) in [
            (0.5, 1.1, Some(Some((6.0, 9.0)))),
            (0.9, 0.5, Some(Some((6.0, 9.0)))),
            (0.5, 0.0, Some(Some((3.0, 6.0)))),
            (0.8, 0.95, None),
        ] {
            let view = View::new(&graph, 960.0);
            view.frame(0.1, vec![]);
            let at = |frac| pos2(area.left() + frac * area.width(), area.center().y);
            let (start, end) = (at(start_frac), at(end_frac));
            let button = |pos, pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            view.synced_frame(
                1.0,
                vec![egui::Event::PointerMoved(start), button(start, true)],
                None,
            );
            let (_, dragging) = view.synced_frame(1.05, vec![egui::Event::PointerMoved(end)], None);
            let (_, released) = view.synced_frame(1.1, vec![button(end, false)], None);
            assert_eq!(dragging.selection_update, expected);
            assert_eq!(released.selection_update, expected);
        }
    }

    #[test]
    fn trend_lanes_fit_the_default_laptop_and_give_way_to_labels_at_minimum_width() {
        let graph = focus_graph();
        // The default central panel uses 8 points on each side of the canvas.
        for width in [620.0, 683.0, 684.0, 760.0, 872.0, 895.0, 896.0, 960.0, 1660.0] {
            let (output, _) = View::new(&graph, width).frame(0.1, vec![]);
            let total = spark_backgrounds(&output);
            let matched = spark_areas(
                &output,
                theme::with_alpha(super::super::bucket_color(protocol_bucket("TCP")), 44),
            );
            let curve = output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::CubicBezier(curve) => Some(curve),
                    _ => None,
                })
                .expect("visible curve in both layouts");
            let app = label_center(&output, "curl");
            let host = label_center(&output, "192.0.2.1");
            assert!(app.x < curve.points[0].x && curve.points[3].x < host.x);
            if width < TREND_CANVAS + 16.0 {
                assert!(total.is_empty() && matched.is_empty());
                assert!(app.x < 70.0);
                continue;
            }
            assert_eq!((total.len(), matched.len()), (5, 3));
            let min_spark = if width >= WIDE_CANVAS + 16.0 { 110.0 } else { 74.0 };
            assert!(
                total
                    .iter()
                    .all(|rect| (min_spark..=180.01).contains(&rect.width()))
            );
            assert!(total[0].right() < app.x);
            assert!(total[2].left() > host.x);
            assert!(curve.points[3].x - curve.points[0].x >= 180.0);
            assert!((total[0].left() - 20.0).abs() < 0.1);
            assert!((width - total[2].right() - 20.0).abs() < 0.1);
            assert!((total[0].bottom() - total[2].bottom()).abs() < 0.1);
        }
    }

    #[test]
    fn sparkline_protocol_layers_clip_to_observed_bounds_for_every_style() {
        let mut graph = focus_graph();
        let range = graph.view_range.unwrap();
        let (first, last) = (0.4, 7.35);
        for style in [ChartStyle::Bars, ChartStyle::Line, ChartStyle::Smooth] {
            graph.spark_style = style as u8;
            let tcp = theme::with_alpha(super::super::bucket_color(protocol_bucket("TCP")), 240);
            let slate = theme::with_alpha(plot_ui::CONTEXT_SLATE, 92);
            let arp = theme::with_alpha(super::super::bucket_color(protocol_bucket("ARP")), 240);
            let (output, _) = View::new(&graph, 960.0).frame(0.1, vec![]);
            graph.live_bounds = Some((first, last));
            let (clipped, _) = View::new(&graph, 960.0).frame(0.1, vec![]);
            for (color, count) in [(slate, 3), (tcp, 3), (arp.gamma_multiply(0.52), 2)] {
                let areas = spark_areas(&output, color);
                assert_eq!(areas.len(), count);
                let expected: Vec<_> = areas
                    .into_iter()
                    .map(|rect| {
                        let ppp = output.pixels_per_point;
                        Rect::from_min_max(
                            pos2(
                                plot_ui::latest_pixel_edge(rect, range, first, ppp),
                                rect.top(),
                            ),
                            pos2(
                                plot_ui::latest_pixel_edge(rect, range, last, ppp),
                                rect.bottom(),
                            ),
                        )
                    })
                    .collect();
                assert_eq!(spark_areas(&clipped, color), expected);
            }
            graph.live_bounds = None;
        }
    }

    #[test]
    fn sparkline_hover_synchronizes_crosshairs_and_returns_only_local_fraction() {
        let graph = focus_graph();
        let view = View::new(&graph, 960.0);
        let (output, result) = view.aligned_frame(0.1, vec![], Some(0.25));
        assert_eq!(result, (None, None));
        let areas = spark_backgrounds(&output);
        let assert_crosshairs = |output: &egui::FullOutput, frac| {
            let crosshairs: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::LineSegment { points, stroke }
                        if stroke.color == theme::with_alpha(theme::ACCENT_STRONG, 175) =>
                    {
                        Some(points)
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(crosshairs.len(), areas.len());
            for (points, area) in crosshairs.into_iter().zip(&areas) {
                let ppp = output.pixels_per_point;
                let x =
                    super::super::pixel_floor(egui::lerp(area.x_range(), frac), ppp) + 0.5 / ppp;
                assert_eq!([points[0].x, points[1].x], [x, x]);
                assert_eq!(points[1].y, area.bottom());
            }
        };
        assert_crosshairs(&output, 0.25);

        let area = areas[0];
        let cursor = pos2(egui::lerp(area.x_range(), 0.75), area.center().y);
        let (output, (action, frac)) =
            view.aligned_frame(0.2, vec![egui::Event::PointerMoved(cursor)], Some(0.25));
        assert_eq!(action, None);
        assert!((frac.expect("local sparkline hover") - 0.75).abs() < 0.001);
        assert_crosshairs(&output, 0.75);
        label_center(&output, "此时段命中 0 / 0 帧 · 窗口峰值 1 帧");
    }

    #[test]
    fn overflow_popover_finds_and_toggles_a_low_ranked_ipv6_host() {
        let processes: Vec<_> = (0..15).map(|i| format!("process-{i}")).collect();
        let ips: Vec<IpAddr> = (0..15)
            .map(|i| format!("2001:db8::{:x}", i + 1).parse().unwrap())
            .collect();
        let graph = TopologyGraph::from_compact_packets(
            processes.iter().enumerate().map(|(i, name)| {
                (
                    TopologyPacketCompact {
                        index: i,
                        process: Some(name),
                        local_ip: "192.0.2.5".parse().unwrap(),
                        remote_ip: ips[i],
                        remote_host: (i == 14).then_some("last-host.example"),
                        protocol: "TCP",
                        bytes: 15 - i as u64,
                        rtt_ms: None,
                        is_error: false,
                        direction: Some(protocol_analyzer_core::PacketDirection::Outbound),                        is_warn: false,
                    },
                    Some(0.5),
                    true,
                    true,
                )
            }),
            (0.0, 1.0),
            0,
            None,
            false,
            &HashSet::new(),
            &HashSet::new(),
            false,
            &[],
            |_| None,
        );
        assert_eq!((graph.left_nodes.len(), graph.right_nodes.len()), (10, 12));
        assert_eq!((graph.omitted_left, graph.omitted_right), (5, 3));
        assert_eq!(graph.overflow_nodes.len(), 8);
        assert_eq!(graph.overflow_nodes[0].key, "process-10");
        let last = graph.overflow_nodes.last().unwrap();
        assert_eq!(last.kind, OverflowNodeKind::RemoteHost);
        assert_eq!(last.secondary_label.as_deref(), Some("2001:db8::f"));
        assert_eq!(
            (
                last.matched_frames,
                last.total_frames,
                last.bytes,
                last.sample_frame
            ),
            (1, 1, 1, 14)
        );
        assert!(last.matches("last-host", None));

        let view = View::new(&graph, 800.0);
        let (output, _) = view.view_menu_frame(0.1, vec![], false);
        assert_eq!(
            view.click_with_view_menu(
                0.2,
                label_center(&output, "视图 · 应用"),
                egui::PointerButton::Primary,
                false,
            ),
            None
        );
        let (opened, _) = view.view_menu_frame(0.3, vec![], false);
        assert!(
            !opened.shapes.iter().any(|s| matches!(
                &s.shape,
                egui::Shape::Text(t) if t.galley.text() == "last-host.example"
            )),
            "overflow rows must start collapsed until More Nodes disclosure is expanded"
        );
        let more_disclosure = label_center(&opened, "更多节点 (8)");
        assert_eq!(
            view.click_with_view_menu(0.32, more_disclosure, egui::PointerButton::Primary, false),
            None
        );
        let _ = view.view_menu_frame(0.36, vec![], false);
        let (searched, action) = view.view_menu_frame(
            0.4,
            vec![egui::Event::Text(
                "2001:0db8:0000:0000:0000:0000:0000:000f".into(),
            )],
            false,
        );
        assert_eq!(action, None);
        label_center(&searched, "对端");
        let row = label_center(&searched, "last-host.example");
        assert_eq!(
            view.click_with_view_menu(0.5, row, egui::PointerButton::Primary, false),
            Some(TopologyInteractiveAction::ToggleHost("2001:db8::f".into()))
        );
    }

    fn key(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    #[test]
    fn remote_label_refresh_invalidates_overflow_search_and_preserves_edges() {
        let ips: Vec<_> = (1..=13).map(|i| format!("192.0.2.{i}")).collect();
        let mut graph = TopologyGraph::build(
            ips.iter()
                .enumerate()
                .map(|(i, ip)| packet(Some("curl"), ip, (13 - i) as u64)),
        );
        let mut state = TopologyUiState {
            query: "  New.Example ".into(),
            ..Default::default()
        };
        assert!(state.update_overflow_rows(crate::i18n::Language::ZhCn, &graph));
        assert!(state.overflow_rows.is_empty());
        state.query = "new.example".into();
        assert!(!state.update_overflow_rows(crate::i18n::Language::ZhCn, &graph));

        let edges = graph.edges.clone();
        assert!(graph.refresh_remote_labels(|ip| match ip {
            "192.0.2.1" => Some("card.example".into()),
            "192.0.2.13" => Some("new.example".into()),
            _ => None,
        }));
        assert_eq!(graph.edges, edges);
        assert_eq!(graph.right_nodes[0].title, "card.example");
        assert_eq!(graph.right_nodes[0].subtitle.as_deref(), Some("192.0.2.1"));
        assert!(state.update_overflow_rows(crate::i18n::Language::ZhCn, &graph));
        assert!(matches!(
            state.overflow_rows.as_slice(),
            [OverflowRow::Heading("对端"), OverflowRow::Node(0)]
        ));
        assert!(!graph.refresh_remote_labels(|_| None));
        assert!(!state.update_overflow_rows(crate::i18n::Language::ZhCn, &graph));
    }

    #[test]
    fn overflow_escape_allows_ime_cancellation_and_empty_graph_clears_popup() {
        let ips: Vec<_> = (1..=13).map(|i| format!("192.0.2.{i}")).collect();
        let graph = TopologyGraph::build(
            ips.iter()
                .enumerate()
                .map(|(i, ip)| packet(Some("curl"), ip, (13 - i) as u64)),
        );
        let empty = TopologyGraph::default();
        let mut view = View::new(&graph, 180.0);
        let (output, _) = view.view_menu_frame(0.1, vec![], false);
        let anchor = label_center(&output, "视图 · 应用");
        view.click_with_view_menu(0.2, anchor, egui::PointerButton::Primary, false);
        let (opened, _) = view.view_menu_frame(0.25, vec![], false);
        let more_nodes = label_center(&opened, "更多节点 (1)");
        view.click_with_view_menu(0.28, more_nodes, egui::PointerButton::Primary, false);
        let (output, _) = view.view_menu_frame(0.32, vec![], false);
        assert!(label_center(&output, "192.0.2.13").y < label_center(&output, "定位代表帧").y);
        let escape = || key(egui::Key::Escape, egui::Modifiers::NONE);
        view.view_menu_frame(
            0.4,
            vec![
                egui::Event::Ime(egui::ImeEvent::Enabled),
                egui::Event::Ime(egui::ImeEvent::Preedit("zhui".into())),
            ],
            false,
        );
        view.view_menu_frame(
            0.5,
            vec![
                escape(),
                egui::Event::Ime(egui::ImeEvent::Preedit(String::new())),
                egui::Event::Ime(egui::ImeEvent::Disabled),
            ],
            false,
        );
        assert!(view.ctx.memory(|memory| memory.any_popup_open()));
        view.view_menu_frame(0.6, vec![escape()], false);
        assert!(!view.ctx.memory(|memory| memory.any_popup_open()));
        view.click_with_view_menu(0.7, anchor, egui::PointerButton::Primary, false);
        assert!(view.ctx.memory(|memory| memory.any_popup_open()));
        view.graph = &empty;
        let (after_empty, _) = view.view_menu_frame(0.8, vec![], false);
        assert!(!after_empty.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Text(t) if t.galley.text() == "192.0.2.13" || t.galley.text().starts_with("更多节点")
        )));
    }

    #[test]
    fn overflow_focus_follows_a_node_that_moves_out_of_the_previous_page() {
        let ips: Vec<_> = (1..=30).map(|i| format!("192.0.2.{i}")).collect();
        let build = |rerank| {
            TopologyGraph::build(ips.iter().enumerate().map(|(i, ip)| {
                let bytes = if rerank && i == 12 {
                    0
                } else {
                    (30 - i) as u64
                };
                packet(Some("curl"), ip, bytes)
            }))
        };
        let original = build(false);
        let reranked = build(true);
        let mut view = View::new(&original, 800.0);
        let (output, _) = view.view_menu_frame(0.1, vec![], false);
        view.click_with_view_menu(
            0.2,
            label_center(&output, "视图 · 应用"),
            egui::PointerButton::Primary,
            false,
        );
        let (opened, _) = view.view_menu_frame(0.3, vec![], false);
        let more_nodes = label_center(&opened, "更多节点 (18)");
        view.click_with_view_menu(0.32, more_nodes, egui::PointerButton::Primary, false);
        let _ = view.view_menu_frame(0.36, vec![], false);
        let (output, _) =
            view.view_menu_frame(0.4, vec![key(egui::Key::Tab, egui::Modifiers::NONE)], false);
        let focused = view.ctx.memory(|memory| memory.focused()).unwrap();
        let row = view.ctx.read_response(focused).unwrap().rect;
        assert!(row.height() < 30.0 && row.contains(label_center(&output, "192.0.2.13")));
        view.graph = &reranked;
        let (output, _) = view.view_menu_frame(0.5, vec![], false);
        label_center(&output, "192.0.2.13");
        assert_eq!(view.ctx.memory(|memory| memory.focused()), Some(focused));
        assert_eq!(
            view.view_menu_frame(
                0.6,
                vec![key(egui::Key::Enter, egui::Modifiers::NONE)],
                false,
            )
            .1,
            Some(TopologyInteractiveAction::ToggleHost("192.0.2.13".into()))
        );
    }

    #[test]
    fn canvas_tab_arrows_enter_and_context_menu_use_the_active_node() {
        use egui::{Key, Modifiers};
        let graph = focus_graph();
        let view = View::new(&graph, 800.0);
        view.frame(0.1, vec![]);
        let mut time = 0.2;
        let mut send = |key_code, mods| {
            let answer = view.frame(time, vec![key(key_code, mods)]);
            time += 0.1;
            answer
        };
        let focused = (0..20).any(|_| {
            let (output, _) = send(Key::Tab, Modifiers::NONE);
            output.shapes.iter().any(|shape| matches!(
                &shape.shape,
                egui::Shape::Rect(rect) if rect.stroke == Stroke::new(2.0_f32, theme::ACCENT_STRONG)
            ))
        });
        assert!(focused, "Tab should reach the canvas");
        send(Key::ArrowDown, Modifiers::NONE);
        send(Key::ArrowRight, Modifiers::NONE);
        let host = &graph.right_nodes[1];
        assert_eq!(
            send(Key::Enter, Modifiers::NONE).1,
            Some(TopologyInteractiveAction::ToggleHost(host.key.clone()))
        );
        send(Key::F10, Modifiers::SHIFT);
        send(Key::ArrowUp, Modifiers::NONE); // allow the menu to finish its sizing pass
        assert_eq!(
            send(Key::Enter, Modifiers::NONE).1,
            Some(TopologyInteractiveAction::InspectNode {
                is_process: false,
                key: host.key.clone(),
                sample_frame: host.sample_frame,
            })
        );
        send(Key::ArrowLeft, Modifiers::NONE);
        send(Key::ArrowUp, Modifiers::NONE);
        assert_eq!(
            send(Key::Enter, Modifiers::NONE).1,
            Some(TopologyInteractiveAction::ToggleProcess("curl".into()))
        );
    }

    #[test]
    fn view_popover_hosts_mode_sort_compare_and_collapsible_overflow_without_protocol_pills() {
        let mut graph = focus_graph();
        graph.omitted_left = 2;
        graph.omitted_right = 3;
        for width in [800.0, 512.0] {
            let ctx = egui::Context::default();
            let run_frame = |time: f64, events: Vec<egui::Event>, can_compare: bool| {
                let mut outcome = ViewMenuOutcome::default();
                let output = ctx.run(
                    egui::RawInput {
                        time: Some(time),
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(width, 520.0))),
                        events,
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            ui.horizontal(|ui| {
                                theme::control_row(ui);
                                outcome = show_view_menu(
                                    ui,
                                    Some(&graph),
                                    graph.has_active_filter,
                                    can_compare,
                                );
                            });
                            let _ = show_topology_synced(ui, &graph, None);
                        });
                    },
                );
                (output, outcome)
            };
            let click_at = |time: f64, pos: Pos2, can_compare: bool| {
                let btn = |pressed| egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                let _ = run_frame(time, vec![egui::Event::PointerMoved(pos), btn(true)], can_compare);
                run_frame(time + 0.02, vec![btn(false)], can_compare).1
            };

            let (out, _) = run_frame(0.1, vec![], true);
            let trigger = label_center(&out, "视图 · 应用");
            assert_eq!(click_at(0.2, trigger, true), ViewMenuOutcome::default());
            let _ = run_frame(0.3, vec![], true);
            let (open, _) = run_frame(0.4, vec![], true);

            // Group By and Sort By are always rendered; duplicate protocol pills are gone.
            label_center(&open, "分组维度");
            label_center(&open, "排序方式");
            let ip_tab = label_center(&open, "按 IP");
            let more_disc = label_center(&open, "更多节点 (5)");
            let compare_btn = label_center(&open, "时段对比…");
            assert!(ip_tab.y > trigger.y && more_disc.y > trigger.y && compare_btn.y > trigger.y);
            assert!(
                !open.shapes.iter().any(|s| matches!(
                    &s.shape,
                    egui::Shape::Text(t) if matches!(t.galley.text(), "协议筛选" | "全部" | "TCP" | "UDP")
                )),
                "duplicate protocol filter pills must not appear inside 视图 popover"
            );

            // Switching mode updates trigger label immediately to "视图 · IP".
            let _ = click_at(0.5, ip_tab, true);
            let (after_ip, _) = run_frame(0.55, vec![], true);
            label_center(&after_ip, "视图 · IP");

            // Clicking "时段对比…" sets open_compare = true and closes the popup.
            let compare_pos = label_center(&after_ip, "时段对比…");
            let compare_outcome = click_at(0.6, compare_pos, true);
            assert!(compare_outcome.open_compare);
            assert_eq!(compare_outcome.action, None);
            assert!(!ctx.memory(|m| m.any_popup_open()));
        }
    }

    #[test]
    fn focus_paints_context_below_matched_curves_and_marks_selected_cards() {
        let graph = focus_graph();
        let (output, _) = View::new(&graph, 512.0).frame(0.1, vec![]);
        let curves: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::CubicBezier(curve) => Some(&curve.stroke),
                _ => None,
            })
            .collect();
        let alpha = |stroke: &egui::epaint::PathStroke| match stroke.color {
            egui::epaint::ColorMode::Solid(color) => color.a(),
            _ => panic!("expected a solid curve stroke"),
        };
        assert_eq!(curves.len(), 3);
        assert_eq!(alpha(curves[0]), 56);
        assert!(curves[1..].iter().all(|curve| alpha(curve) >= 240));
        assert!(curves[1].width < curves[2].width);
        let selected = output.shapes.iter().filter(|shape| {
            matches!(&shape.shape, egui::Shape::Rect(rect)
                if rect.fill == theme::SELECTION && rect.stroke == Stroke::new(1.5_f32, theme::ACCENT))
        }).count();
        assert_eq!(selected, 3);
    }

    #[test]
    fn dense_view_gives_each_reachable_card_a_real_edge_and_expands_only_that_neighbourhood(){
        let names:Vec<_>=(0..4).map(|i|format!("app-{i}")).collect();
        let ips:Vec<_>=(1..=4).map(|i|format!("192.0.2.{i}")).collect();
        let mut graph=TopologyGraph::build(names.iter().enumerate().flat_map(|(i,n)|ips.iter().enumerate()
            .map(move |(j,ip)|packet(Some(n),ip,(100-i*8-j) as u64))));
        graph.plan_links(7);
        assert_eq!(graph.edges.len(),16);
        let main:Vec<_>=graph.edges.iter().enumerate().filter(|(i,_)|graph.prominent(*i)).map(|(_,e)|e).collect();
        assert_eq!(main.len(),7);
        for row in 0..4 {
            assert!(main.iter().any(|e|e.left==row));
            assert!(main.iter().any(|e|e.right==row));
        }
        let curves=|out:&egui::FullOutput|out.shapes.iter().filter_map(|s|match &s.shape{
            egui::Shape::CubicBezier(b)=>Some(b.clone()),_=>None
        }).collect::<Vec<_>>();
        let view=View::new(&graph,960.);
        let (out,_)=view.frame(0.1,vec![]);
        let base=curves(&out);
        assert_eq!(base.len(),7);
        let app=label_center(&out,"app-3");
        let (lit,_)=view.frame(0.2,vec![egui::Event::PointerMoved(app)]);
        let neighbourhood=curves(&lit);
        assert_eq!(neighbourhood.len(),10);
        let thin=neighbourhood.iter().find(|c|!base.iter().any(|main|main.points==c.points)).unwrap();
        let at=thin.sample(0.33);
        let (kept,_)=view.frame(0.3,vec![egui::Event::PointerMoved(at)]);
        assert!(curves(&kept).iter().any(|c|c.points==thin.points));
        let (out,_)=view.frame(0.4,vec![egui::Event::PointerGone]);
        assert_eq!(curves(&out).len(),7);
        let (no_ghost,_)=view.frame(0.5,vec![egui::Event::PointerMoved(at)]);
        assert!(!curves(&no_ghost).iter().any(|c|c.points==thin.points));
    }

    #[test]
    fn hovering_left_node_paints_connected_edges_above_dimmed_edges() {
        let graph = focus_graph();
        let view = View::new(&graph, 960.0);
        let (output, _) = view.frame(0.1, vec![]);
        let curves = |output: &egui::FullOutput| {
            output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::CubicBezier(curve) => match curve.stroke.color {
                        egui::epaint::ColorMode::Solid(color) => {
                            Some((curve.points, curve.stroke.width, color.a()))
                        }
                        _ => panic!("expected a solid curve stroke"),
                    },
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let baseline = curves(&output);
        let unrelated = label_center(&output, "192.0.2.3");
        let local = label_center(&output, "未归属流量");
        let _ = view.frame(0.2, vec![egui::Event::PointerMoved(local)]);
        let (hovered, _) = view.frame(0.4, vec![egui::Event::PointerMoved(local)]);
        let lit = curves(&hovered);
        assert_eq!(
            lit.iter().map(|curve| curve.2).collect::<Vec<_>>(),
            [72, 72, 248]
        );
        assert_eq!(lit[2].0, baseline[0].0);
        assert!((lit[2].1 - baseline[0].1 - 0.8).abs() < 0.001);
        assert!(hovered.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Rect(card)
                if card.rect.contains(unrelated) && card.fill == theme::with_alpha(theme::PANEL, 72)
                    && card.stroke.color == theme::HAIRLINE.lerp_to_gamma(theme::CANVAS, 0.36))
        }));

        let curl = label_center(&output, "curl");
        let (hovered, _) = view.frame(0.5, vec![egui::Event::PointerMoved(curl)]);
        assert_eq!(curves(&hovered)[0].2, 18);
    }

    #[test]
    fn hovering_unmatched_host_restores_card_edge_and_protocol_sparklines() {
        let graph = focus_graph();
        assert!(graph.has_active_filter);
        let view = View::new(&graph, 960.0);
        let (idle, _) = view.frame(0.1, vec![]);
        let host = label_center(&idle, "192.0.2.2");
        let local = label_center(&idle, "未归属流量");
        let arp = theme::with_alpha(super::super::bucket_color(protocol_bucket("ARP")), 240);
        let candidate_sparklines = spark_areas(&idle, arp.gamma_multiply(0.52));
        assert_eq!(candidate_sparklines.len(), 2);
        assert!(spark_areas(&idle, arp).is_empty());

        let (hovered, action) = view.frame(0.2, vec![egui::Event::PointerMoved(host)]);
        assert_eq!(action, None);
        assert_eq!(spark_areas(&hovered, arp), candidate_sparklines);
        let card = |point, width: f32| {
            hovered
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Rect(card)
                        if card.rect.contains(point)
                            && card.fill == theme::SELECTION
                            && card.stroke == Stroke::new(width, theme::ACCENT) =>
                    {
                        Some(card.rect)
                    }
                    _ => None,
                })
                .expect("hovered or selected card at full contrast")
        };
        let (local_card, host_card) = (card(local, 1.5), card(host, 1.2));
        assert!(hovered.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Rect(bar)
                if host_card.contains_rect(bar.rect)
                    && bar.fill == theme::with_alpha(theme::ACCENT, 120)
                    && (bar.rect.width() - (host_card.width() - 18.0)).abs() < 0.001)
        }));
        let edge = hovered
            .shapes
            .iter()
            .rev()
            .find_map(|shape| match &shape.shape {
                egui::Shape::CubicBezier(edge) => Some(edge),
                _ => None,
            })
            .expect("highlighted edge above the other edges");
        assert_eq!(edge.points[0], local_card.right_center());
        assert_eq!(edge.points[3], host_card.left_center());
        assert!(
            matches!(edge.stroke.color, egui::epaint::ColorMode::Solid(color) if color.a() >= 240)
        );
        assert!(hovered.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Text(text)
                if text.galley.text().ends_with("\n点击加入筛选"))
        }));
    }

    #[test]
    fn focus_node_clicks_emit_toggles_on_release_without_delay() {
        use TopologyInteractiveAction::*;
        let graph = focus_graph();
        let view = View::new(&graph, 512.0);
        let (output, _) = view.frame(0.1, vec![]);
        for (i, (label, toggle)) in [
            ("curl", ToggleProcess("curl".into())),
            ("192.0.2.1", ToggleHost("192.0.2.1".into())),
            ("未归属流量", ToggleProcess(UNATTRIBUTED_NODE_KEY.into())),
        ]
        .into_iter()
        .enumerate()
        {
            let pos = label_center(&output, label);
            let time = 1.0 + i as f64 * 2.0;
            assert_eq!(
                view.click(time, pos, egui::PointerButton::Primary),
                Some(toggle.clone())
            );
            assert_eq!(
                view.click(time + 0.6, pos, egui::PointerButton::Primary),
                Some(toggle)
            );
            assert_eq!(view.frame(time + 1.0, vec![]).1, None);
        }
    }

    #[test]
    fn exclusion_is_available_from_the_canvas_and_overflow_and_can_be_disabled() {
        let ips: Vec<_> = (1..=13).map(|i| format!("192.0.2.{i}")).collect();
        let mut graph = TopologyGraph::build(
            ips.iter()
                .enumerate()
                .map(|(i, ip)| packet(Some("curl"), ip, (13 - i) as u64)),
        );
        for enabled in [true, false] {
            graph.exclude_disabled_reason =
                (!enabled).then_some("当前远端按视窗读取暂不支持排除节点");
            let view = View::new(&graph, 800.0);
            let (output, _) = view.view_menu_frame(0.1, vec![], false);
            let process = label_center(&output, "curl");
            let view_btn = label_center(&output, "视图 · 应用");
            view.click_with_view_menu(0.2, process, egui::PointerButton::Secondary, false);
            let (menu, _) = view.view_menu_frame(0.3, vec![], false);
            let exclude = label_center(&menu, EXCLUDE_NODE_LABEL);
            assert_eq!(
                view.click_with_view_menu(0.4, exclude, egui::PointerButton::Primary, false),
                enabled.then(|| TopologyInteractiveAction::ExcludeProcess("curl".into()))
            );
            view.view_menu_frame(0.5, vec![key(egui::Key::Escape, egui::Modifiers::NONE)], false);
            view.click_with_view_menu(0.6, view_btn, egui::PointerButton::Primary, false);
            let (opened, _) = view.view_menu_frame(0.65, vec![], false);
            let more_nodes = label_center(&opened, "更多节点 (1)");
            view.click_with_view_menu(0.68, more_nodes, egui::PointerButton::Primary, false);
            let (popup, _) = view.view_menu_frame(0.74, vec![], false);
            let exclude = label_center(&popup, EXCLUDE_NODE_LABEL);
            assert_eq!(
                view.click_with_view_menu(0.8, exclude, egui::PointerButton::Primary, false),
                enabled.then(|| TopologyInteractiveAction::ExcludeHost("192.0.2.13".into()))
            );
        }
    }

    #[test]
    fn context_menu_inspects_a_selected_node_without_standalone_toolbar_button() {
        let graph = focus_graph();
        let view = View::new(&graph, 512.0);
        let (output, _) = view.frame(0.1, vec![]);
        assert!(!output.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Text(t) if t.galley.text() == "定位代表帧"
        )));
        let node = label_center(&output, "curl");
        assert_eq!(view.click(0.2, node, egui::PointerButton::Secondary), None);
        let (menu_out, _) = view.frame(0.3, vec![]);
        let inspect = label_center(&menu_out, "定位代表帧");
        assert_eq!(
            view.click(0.4, inspect, egui::PointerButton::Primary),
            Some(TopologyInteractiveAction::InspectNode {
                is_process: true,
                key: "curl".into(),
                sample_frame: 17,
            })
        );
    }

    #[test]
    fn focus_curve_click_inspects_pair_and_context_menu_pins_it() {
        use TopologyInteractiveAction::*;
        let graph = focus_graph();
        let view = View::new(&graph, 800.0);
        let (output, _) = view.frame(0.1, vec![]);
        let pos = output
            .shapes
            .iter()
            .rev()
            .find_map(|shape| match &shape.shape {
                egui::Shape::CubicBezier(curve) => Some(curve.sample(0.5)),
                _ => None,
            })
            .expect("strongest visible edge");
        assert_eq!(
            view.click(1.0, pos, egui::PointerButton::Primary),
            Some(InspectPair {
                process: Some("curl".into()),
                remote_ip: "192.0.2.1".into(),
                sample_frame: 17
            })
        );
        assert_eq!(view.click(2.0, pos, egui::PointerButton::Secondary), None);
        let (output, _) = view.frame(2.2, vec![]);
        let pin = label_center(&output, "钉选为时间轴对比轨道");
        assert_eq!(
            view.click(2.4, pin, egui::PointerButton::Primary),
            Some(PinTrack {
                label: "curl ↔ 192.0.2.1".into(),
                process: Some("curl".into()),
                remote_ip: Some("192.0.2.1".into())
            })
        );
    }

    #[test]
    fn spark_visual_cache_prunes_hidden_nodes_and_decays_by_elapsed_time() {
        let mut cache = SparkVisualCache::default();
        let t0 = std::time::Instant::now();
        assert_eq!(cache.update_ceiling(true, true, "a", false, 100.0, t0), 100.0);
        assert_eq!(cache.update_ceiling(false, false, "b", true, 200.0, t0), 200.0);
        cache.buckets[SparkVisualCache::bucket_index(true, true)].orders[0]
            .insert("a".into(), (1.0, [0, 1, 2, 3, 4, 5, 6]));
        cache.buckets[SparkVisualCache::bucket_index(false, false)].orders[1]
            .insert("b".into(), (1.0, [0, 1, 2, 3, 4, 5, 6]));

        // Frame-rate-independent decay: 1/60 s drops from 100 -> 90; 0 s stays at 90.
        let t1 = t0 + std::time::Duration::from_secs_f64(1.0 / 60.0);
        let after_one_60hz = cache.update_ceiling(true, true, "a", false, 0.0, t1);
        assert!((after_one_60hz - 90.0).abs() < 0.05, "got {after_one_60hz}");
        let same_instant = cache.update_ceiling(true, true, "a", false, 0.0, t1);
        assert!((same_instant - after_one_60hz).abs() < 1e-9);

        // Pruning retains only currently visible keys.
        let mut visible = HashSet::new();
        visible.insert((true, true, "a"));
        cache.prune(&visible);
        let total_peaks: usize = cache
            .buckets
            .iter()
            .flat_map(|b| b.peaks.iter())
            .map(HashMap::len)
            .sum();
        let total_orders: usize = cache
            .buckets
            .iter()
            .flat_map(|b| b.orders.iter())
            .map(HashMap::len)
            .sum();
        assert_eq!(total_peaks, 1);
        assert_eq!(total_orders, 1);
        assert!(cache.buckets[SparkVisualCache::bucket_index(true, true)].peaks[0].contains_key("a"));
        assert!(!cache.buckets[SparkVisualCache::bucket_index(false, false)].peaks[1].contains_key("b"));
    }

    fn ipv4_tcp_frame(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut frame = vec![0u8; 54];
        frame[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&40u16.to_be_bytes());
        frame[18..20].copy_from_slice(&1u16.to_be_bytes());
        frame[20..22].copy_from_slice(&[0x40, 0x00]);
        frame[22] = 64;
        frame[23] = 6; // TCP
        frame[26..30].copy_from_slice(&src);
        frame[30..34].copy_from_slice(&dst);
        let mut sum: u32 = 0;
        for chunk in frame[14..34].chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        frame[24..26].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        frame[34..36].copy_from_slice(&src_port.to_be_bytes());
        frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
        frame[41] = 1;
        frame[46] = 0x50;
        frame[47] = 0x02;
        frame[48..50].copy_from_slice(&[0xff, 0xff]);
        frame
    }

    fn ipv4_icmp_frame(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut frame = vec![0u8; 42];
        frame[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&28u16.to_be_bytes());
        frame[18..20].copy_from_slice(&2u16.to_be_bytes());
        frame[20..22].copy_from_slice(&[0x40, 0x00]);
        frame[22] = 64;
        frame[23] = 1; // ICMP
        frame[26..30].copy_from_slice(&src);
        frame[30..34].copy_from_slice(&dst);
        let mut sum: u32 = 0;
        for chunk in frame[14..34].chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        frame[24..26].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        frame[34..42].copy_from_slice(&[8, 0, 0xf7, 0xff, 0, 0, 0, 0]);
        frame
    }

    #[test]
    fn resident_ip_and_port_modes_group_cleanly_and_emit_expected_actions() {
        use protocol_analyzer_core::{Observation, PacketDirection, SourceMetadata};

        let mut session = crate::source::Session::new_live(SourceMetadata {
            backend: "topology-mode-test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        let frames = [
            ipv4_tcp_frame([10, 0, 0, 2], [203, 0, 113, 10], 54321, 443),
            ipv4_tcp_frame([203, 0, 113, 10], [10, 0, 0, 2], 443, 54321),
            ipv4_icmp_frame([10, 0, 0, 2], [203, 0, 113, 10]),
        ];
        session
            .append_live(
                frames
                    .into_iter()
                    .enumerate()
                    .map(|(i, data)| Observation {
                        timestamp_ticks: Some(i as u64 + 1),
                        ticks_per_second: Some(10),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: data.len() as u32,
                        data,
                    })
                    .collect(),
            )
            .unwrap();

        let local_ip: IpAddr = "10.0.0.2".parse().unwrap();
        let remote_ip: IpAddr = "203.0.113.10".parse().unwrap();
        let make_rows = || {
            vec![
                (
                    TopologyPacketCompact {
                        direction: Some(PacketDirection::Outbound),
                        index: 0,
                        process: Some("curl"),
                        local_ip,
                        remote_ip,
                        remote_host: None,
                        protocol: "TCP",
                        bytes: 54,
                        rtt_ms: None,
                        is_error: false,
                        is_warn: false,
                    },
                    Some(0.1),
                    true,
                    true,
                ),
                (
                    TopologyPacketCompact {
                        direction: Some(PacketDirection::Inbound),
                        index: 1,
                        process: Some("curl"),
                        local_ip: remote_ip,
                        remote_ip: local_ip,
                        remote_host: None,
                        protocol: "TCP",
                        bytes: 54,
                        rtt_ms: None,
                        is_error: false,
                        is_warn: false,
                    },
                    Some(0.2),
                    true,
                    true,
                ),
                (
                    TopologyPacketCompact {
                        direction: None,
                        index: 2,
                        process: Some("ping"),
                        local_ip,
                        remote_ip,
                        remote_host: None,
                        protocol: "ICMP",
                        bytes: 42,
                        rtt_ms: None,
                        is_error: false,
                        is_warn: false,
                    },
                    Some(0.3),
                    true,
                    true,
                ),
            ]
        };

        let rect = Rect::from_min_size(Pos2::ZERO, vec2(800.0, 400.0));

        // 1. Mode::Ip keeps local IP separate from process attribution and avoids Endpoint::Pair.
        let ip_layout = indexed::Layout::adaptive_with_mode(rect, Rank::Bytes, TopologyMode::Ip);
        let ip_graph = TopologyGraph::from_workbench(
            make_rows().into_iter(),
            (0.0, 1.0),
            ChartStyle::Line as u8,
            None,
            false,
            &HashSet::new(),
            &HashSet::new(),
            false,
            &[],
            |_| None,
            ip_layout,
            &session,
        );
        assert_eq!(ip_graph.display_mode, TopologyMode::Ip);
        assert_eq!(endpoint_headings(&ip_graph), ("本端 IP", "对端 IP"));
        assert_eq!(ip_graph.left_nodes.len(), 1);
        assert_eq!(ip_graph.left_nodes[0].key, "10.0.0.2");
        assert!(!ip_graph.left_nodes[0].is_process);
        assert!(!ip_graph.left_nodes[0].is_unattributed);
        assert_eq!(ip_graph.right_nodes.len(), 1);
        assert_eq!(ip_graph.right_nodes[0].key, "203.0.113.10");
        assert_eq!(ip_graph.total_frames, 3);
        assert_eq!(
            Target::Left(0).action(&ip_graph, false),
            TopologyInteractiveAction::ToggleHost("10.0.0.2".into())
        );

        // 2. Mode::Port groups by oriented transport ports, counts portless ICMP as unpaired,
        //    formats well-known port labels, marks selected ports, and emits TogglePort / ExcludePort.
        let port_layout =
            indexed::Layout::adaptive_with_mode(rect, Rank::Bytes, TopologyMode::Port);
        let mut port_graph = TopologyGraph::from_workbench(
            make_rows().into_iter(),
            (0.0, 1.0),
            ChartStyle::Line as u8,
            None,
            false,
            &HashSet::new(),
            &HashSet::new(),
            false,
            &[],
            |_| None,
            port_layout,
            &session,
        );
        assert_eq!(port_graph.display_mode, TopologyMode::Port);
        assert_eq!(endpoint_headings(&port_graph), ("源端口", "目的端口"));
        assert_eq!(port_graph.unpaired, 1);
        assert_eq!(port_graph.total_frames, 2);
        assert_eq!(port_graph.left_nodes.len(), 1);
        assert_eq!(port_graph.left_nodes[0].key, "54321");
        assert_eq!(port_graph.left_nodes[0].title, ":54321");
        assert_eq!(port_graph.right_nodes.len(), 1);
        assert_eq!(port_graph.right_nodes[0].key, "443");
        assert_eq!(port_graph.right_nodes[0].title, ":443 (HTTPS)");

        port_graph.mark_selected_ports(&HashSet::from([443]));
        assert!(port_graph.right_nodes[0].selected);
        assert!(!port_graph.left_nodes[0].selected);

        let view = View::new(&port_graph, 960.0);
        let (out, _) = view.frame(0.1, vec![]);
        let https_pos = label_center(&out, ":443 (HTTPS)");
        assert_eq!(
            view.click(0.2, https_pos, egui::PointerButton::Primary),
            Some(TopologyInteractiveAction::TogglePort(443))
        );
        assert_eq!(
            Target::Right(0).exclude(&port_graph),
            Some(TopologyInteractiveAction::ExcludePort(443))
        );

        // 3. Narrow-width `视图 ▾` fallback switches PageOptions.mode and resets page to 0.
        indexed::activate(
            &view.ctx,
            &indexed::PageOptions {
                rank: Rank::Bytes,
                mode: TopologyMode::Application,
                page: 3,
                search: String::new(),
                related_only: false,
            },
        );
        let (out, _) = view.view_menu_frame(0.3, vec![], false);
        let view_trigger = label_center(&out, "视图 · 应用");
        view.click_with_view_menu(0.32, view_trigger, egui::PointerButton::Primary, false);
        view.view_menu_frame(0.34, vec![], false);
        let (open, _) = view.view_menu_frame(0.36, vec![], false);
        let port_tab = label_center(&open, "按端口");
        view.click_with_view_menu(0.4, port_tab, egui::PointerButton::Primary, false);
        let updated = indexed::options(&view.ctx);
        assert_eq!(updated.mode, TopologyMode::Port);
        assert_eq!(updated.page, 0);

        // 4. Mode::Port inspect emits InspectPort on both nodes and edges (never TogglePort).
        assert_eq!(
            Target::Right(0).inspect(&port_graph),
            TopologyInteractiveAction::InspectPort {
                port: 443,
                sample_frame: port_graph.right_nodes[0].sample_frame,
            }
        );
        assert_eq!(
            Target::Edge(0).inspect(&port_graph),
            TopologyInteractiveAction::InspectPort {
                port: 443,
                sample_frame: port_graph.edges[0].sample_frame,
            }
        );

        // 5. Dragging the sparkline of an already-selected port card emits ScopePort (idempotent).
        let (out, _) = view.frame(0.5, vec![]);
        let areas = spark_backgrounds(&out);
        let right_spark = areas[port_graph.left_nodes.len()];
        let start = pos2(right_spark.left() + 0.2 * right_spark.width(), right_spark.center().y);
        let end = pos2(right_spark.left() + 0.8 * right_spark.width(), right_spark.center().y);
        let btn = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        view.synced_frame(0.6, vec![egui::Event::PointerMoved(start), btn(start, true)], None);
        view.synced_frame(0.65, vec![egui::Event::PointerMoved(end)], None);
        let (_, released) = view.synced_frame(0.7, vec![btn(end, false)], None);
        assert_eq!(released.action, Some(TopologyInteractiveAction::ScopePort(443)));

        // 6. Narrow canvas widths keep mode switch reachable inside `视图 ▾` so users are never trapped.
        for narrow_width in [420.0, 240.0] {
            let narrow_view = View::new(&port_graph, narrow_width);
            indexed::activate(
                &narrow_view.ctx,
                &indexed::PageOptions {
                    rank: Rank::Bytes,
                    mode: TopologyMode::Port,
                    page: 2,
                    search: String::new(),
                    related_only: false,
                },
            );
            let (out, _) = narrow_view.view_menu_frame(0.1, vec![], false);
            let trigger = label_center(&out, "视图 · 端口");
            assert_eq!(
                narrow_view.click_with_view_menu(0.2, trigger, egui::PointerButton::Primary, false),
                None
            );
            narrow_view.view_menu_frame(0.3, vec![], false);
            let (open, _) = narrow_view.view_menu_frame(0.4, vec![], false);
            let app_item = label_center(&open, "按应用");
            assert!(app_item.y > trigger.y);
            narrow_view.click_with_view_menu(0.5, app_item, egui::PointerButton::Primary, false);
            let switched = indexed::options(&narrow_view.ctx);
            assert_eq!(switched.mode, TopologyMode::Application);
            assert_eq!(switched.page, 0);
        }

        // 7. Port mode supports pinning on nodes, edges, and context menu.
        assert_eq!(
            Target::Right(0).action(&port_graph, true),
            TopologyInteractiveAction::PinPort(443)
        );
        assert_eq!(
            Target::Left(0).action(&port_graph, true),
            TopologyInteractiveAction::PinPort(54321)
        );
        assert_eq!(
            Target::Edge(0).action(&port_graph, true),
            TopologyInteractiveAction::PinPort(443)
        );
        let pin_view = View::new(&port_graph, 960.0);
        let (out, _) = pin_view.frame(0.1, vec![]);
        let https_pos = label_center(&out, ":443 (HTTPS)");
        assert_eq!(
            pin_view.click(0.2, https_pos, egui::PointerButton::Secondary),
            None
        );
        let (menu_out, _) = pin_view.frame(0.3, vec![]);
        let pin_item = label_center(&menu_out, "钉选为时间轴对比轨道");
        assert_eq!(
            pin_view.click(0.4, pin_item, egui::PointerButton::Primary),
            Some(TopologyInteractiveAction::PinPort(443))
        );
    }

    #[test]
    fn topology_canvas_omits_duplicate_action_bar_and_keeps_blank_click_and_escape_clear() {
        use TopologyInteractiveAction::*;

        // Unfiltered graph omits any action bar and ignores blank-click / Esc.
        let plain = TopologyGraph::build([packet(Some("curl"), "192.0.2.1", 1000)].into_iter());
        assert!(!plain.has_active_filter);
        let plain_view = View::new(&plain, 800.0);
        let (plain_out, _) = plain_view.frame(0.1, vec![]);
        assert!(!plain_out.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Text(t)
                if matches!(t.galley.text(), "钉选监控" | "清除选中" | "清空" | "排除所选" | "查看报文 →")
        )));
        let plain_left = label_center(&plain_out, "curl");
        let plain_right = label_center(&plain_out, "192.0.2.1");
        let plain_blank = pos2((plain_left.x + plain_right.x) * 0.5, plain_left.y + 18.0);
        assert_eq!(
            plain_view.click(0.2, plain_blank, egui::PointerButton::Primary),
            None
        );
        assert_eq!(
            plain_view.frame(0.3, vec![key(egui::Key::Escape, egui::Modifiers::NONE)]).1,
            None
        );

        // Filtered graph also renders NO duplicate action bar inside the canvas,
        // while still supporting Esc and blank-canvas click to clear selection.
        let graph = focus_graph();
        assert!(graph.has_active_filter);
        let view = View::new(&graph, 800.0);
        let (out, _) = view.frame(0.1, vec![]);
        assert!(!out.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Text(t)
                if matches!(t.galley.text(), "钉选监控" | "清除选中" | "清空" | "排除所选" | "查看报文 →")
        )));

        // Pressing Escape with no menu open clears selection.
        assert_eq!(
            view.frame(0.5, vec![key(egui::Key::Escape, egui::Modifiers::NONE)]).1,
            Some(ClearSelection)
        );

        // Pressing Escape while a context menu is open dismisses the menu without clearing.
        let (out, _) = view.frame(0.6, vec![]);
        let curl_pos = label_center(&out, "curl");
        view.click(0.7, curl_pos, egui::PointerButton::Secondary);
        let (menu_out, _) = view.frame(0.8, vec![]);
        label_center(&menu_out, "钉选为时间轴对比轨道");
        assert_eq!(
            view.frame(0.9, vec![key(egui::Key::Escape, egui::Modifiers::NONE)]).1,
            None
        );

        // Clicking empty canvas space clears active selection.
        let (out, _) = view.frame(1.0, vec![]);
        let left_pos = label_center(&out, "curl");
        let right_pos = label_center(&out, "192.0.2.1");
        let bottom_blank = pos2((left_pos.x + right_pos.x) * 0.5, left_pos.y + ROW_HEIGHT * 2.5);
        assert_eq!(
            view.click(1.1, bottom_blank, egui::PointerButton::Primary),
            Some(ClearSelection)
        );
    }

    #[test]
    fn topology_p1_1_popup_and_text_focus_escape_guards_remain_intact() {
        use TopologyInteractiveAction::*;

        let graph = focus_graph();
        let view = View::new(&graph, 860.0);

        // P1-1: Pressing Escape while a popup was open at the start of show_panel
        // must not emit ClearSelection even if the popup closes during the frame.
        let popup_id = egui::Id::new("p1-1-test-toolbar-popup");
        view.ctx.memory_mut(|m| m.open_popup(popup_id));
        assert_eq!(
            view.frame(0.3, vec![key(egui::Key::Escape, egui::Modifiers::NONE)]).1,
            None,
            "Escape with an open popup must not clear topology selection"
        );

        // P1-1: Blank-canvas click while a popup was open must not emit ClearSelection.
        let (out, _) = view.frame(0.4, vec![]);
        let left_pos = label_center(&out, "curl");
        let right_pos = label_center(&out, "192.0.2.1");
        let blank = pos2((left_pos.x + right_pos.x) * 0.5, left_pos.y + ROW_HEIGHT * 2.5);
        view.ctx.memory_mut(|m| m.open_popup(popup_id));
        let mut blank_action = None;
        let _ = view.ctx.run(
            egui::RawInput {
                time: Some(0.5),
                screen_rect: Some(egui::Rect::from_min_size(Pos2::ZERO, vec2(860.0, 520.0))),
                events: vec![
                    egui::Event::PointerMoved(blank),
                    egui::Event::PointerButton {
                        pos: blank,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    blank_action = show_topology_synced(ui, &graph, None).action;
                });
            },
        );
        // Simulate popup closing on release before show_canvas runs:
        view.ctx.memory_mut(|m| m.open_popup(popup_id));
        let _ = view.ctx.run(
            egui::RawInput {
                time: Some(0.55),
                screen_rect: Some(egui::Rect::from_min_size(Pos2::ZERO, vec2(860.0, 520.0))),
                events: vec![egui::Event::PointerButton {
                    pos: blank,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                }],
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    blank_action = show_topology_synced(ui, &graph, None).action;
                });
            },
        );
        assert_eq!(
            blank_action, None,
            "blank-canvas click dismissing a popup must not emit ClearSelection"
        );
        view.ctx.memory_mut(|m| m.close_popup());

        // P1-1: set_allow_escape(false) (e.g., workspace_text_had_focus) suppresses Escape clear.
        set_allow_escape(&view.ctx, false);
        assert_eq!(
            view.frame(0.7, vec![key(egui::Key::Escape, egui::Modifiers::NONE)]).1,
            None,
            "Escape when workspace text had focus must not emit ClearSelection"
        );
        set_allow_escape(&view.ctx, true);
        assert_eq!(
            view.frame(0.8, vec![key(egui::Key::Escape, egui::Modifiers::NONE)]).1,
            Some(ClearSelection)
        );
    }

    #[test]
    fn build_131_view_menu_keeps_overflow_search_when_graph_stale_or_none() {
        let ips: Vec<_> = (1..=13).map(|i| format!("192.0.2.{i}")).collect();
        let mut stale_graph = TopologyGraph::build(
            ips.iter()
                .enumerate()
                .map(|(i, ip)| packet(Some("curl"), ip, (13 - i) as u64)),
        );
        stale_graph.available_protocols = vec!["TCP".into(), "UDP".into()];
        stale_graph.page = Some(indexed::Page {
            number: 0,
            pages: 2,
            left_overflow: 0,
            search: String::new(),
        });
        let mut zero_overflow = TopologyGraph::default();
        zero_overflow.available_protocols = vec!["TCP".into(), "UDP".into()];
        zero_overflow.page = Some(indexed::Page {
            number: 0,
            pages: 1,
            left_overflow: 0,
            search: "192.0.2.13".into(),
        });

        let ctx = egui::Context::default();
        let run_menu = |time: f64, graph: Option<&TopologyGraph>, events: Vec<egui::Event>| {
            let mut oid = None;
            let output = ctx.run(
                egui::RawInput {
                    time: Some(time),
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(820.0, 520.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            theme::control_row(ui);
                            oid = Some(ui.make_persistent_id("topology-view-menu").with("overflow"));
                            let _ = show_view_menu(ui, graph, false, false);
                        });
                    });
                },
            );
            (output, oid.expect("overflow id"))
        };

        let (initial, oid) = run_menu(0.1, Some(&stale_graph), vec![]);
        let trigger = label_center(&initial, "视图 · 应用");
        let _ = run_menu(
            0.2,
            Some(&stale_graph),
            vec![
                egui::Event::PointerMoved(trigger),
                egui::Event::PointerButton {
                    pos: trigger,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        let _ = run_menu(
            0.25,
            Some(&stale_graph),
            vec![egui::Event::PointerButton {
                pos: trigger,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        let (opened, _) = run_menu(0.28, Some(&stale_graph), vec![]);
        let more_disc = label_center(&opened, "更多节点 (1)");
        let _ = run_menu(
            0.3,
            Some(&stale_graph),
            vec![
                egui::Event::PointerMoved(more_disc),
                egui::Event::PointerButton {
                    pos: more_disc,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        let _ = run_menu(
            0.32,
            Some(&stale_graph),
            vec![egui::Event::PointerButton {
                pos: more_disc,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        // Expanded frame focuses search box; next frame types the query.
        let _ = run_menu(0.34, Some(&stale_graph), vec![]);
        let _ = run_menu(
            0.36,
            Some(&stale_graph),
            vec![egui::Event::Text("192.0.2.13".into())],
        );
        let stored_query = || {
            ctx.data(|d| {
                d.get_temp::<TopologyUiState>(oid)
                    .map(|s| s.query)
                    .unwrap_or_default()
            })
        };
        assert_eq!(stored_query(), "192.0.2.13");
        assert_eq!(indexed::options(&ctx).search, "192.0.2.13");

        // Passing graph = None must NOT wipe overflow search state.
        let _ = run_menu(0.4, None, vec![]);
        assert_eq!(
            stored_query(),
            "192.0.2.13",
            "graph = None must never wipe overflow search query"
        );

        // Passing stale SWR graph keeps query and spinner intact.
        let (stale_out, _) = run_menu(0.45, Some(&stale_graph), vec![]);
        assert_eq!(stored_query(), "192.0.2.13");
        assert_eq!(indexed::options(&ctx).search, "192.0.2.13");
        label_center(&stale_out, "查找通信对象…");

        // Passing a 0-overflow graph while options.search is active must NOT wipe query.
        let _ = run_menu(0.5, Some(&zero_overflow), vec![]);
        assert_eq!(
            stored_query(),
            "192.0.2.13",
            "zero-overflow graph must not wipe active search query"
        );
    }

    #[test]
    fn view_menu_bilingual_labels_and_override_dot_reflect_rank_related_and_overflow_only() {
        let graph = focus_graph();
        let ctx = egui::Context::default();
        let run = |time: f64| {
            ctx.run(
                egui::RawInput {
                    time: Some(time),
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(820.0, 520.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            theme::control_row(ui);
                            let _ = show_view_menu(ui, Some(&graph), true, true);
                        });
                    });
                },
            )
        };
        let has_accent_dot = |out: &egui::FullOutput| {
            out.shapes.iter().any(|s| matches!(
                &s.shape,
                egui::Shape::Circle(c) if c.fill == theme::ACCENT && (c.radius - 2.5).abs() < 0.1
            ))
        };

        // Mode change alone is reflected in the button label ("视图 · IP" / "View · IP") without an override dot.
        super::super::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        indexed::activate(
            &ctx,
            &indexed::PageOptions {
                rank: Rank::Bytes,
                mode: TopologyMode::Ip,
                page: 0,
                search: String::new(),
                related_only: false,
            },
        );
        let zh_ip = run(0.1);
        label_center(&zh_ip, "视图 · IP");
        assert!(!has_accent_dot(&zh_ip));

        super::super::presentation::change(&ctx, |s| s.language = crate::i18n::Language::En);
        let en_ip = run(0.2);
        label_center(&en_ip, "View · IP");
        assert!(!has_accent_dot(&en_ip));

        // Non-default sort rank or related_only lights up the override indicator dot.
        indexed::activate(
            &ctx,
            &indexed::PageOptions {
                rank: Rank::Packets,
                mode: TopologyMode::Port,
                page: 0,
                search: String::new(),
                related_only: false,
            },
        );
        let en_port_ranked = run(0.3);
        label_center(&en_port_ranked, "View · Port");
        assert!(has_accent_dot(&en_port_ranked));
    }

    #[test]
    fn build_131_outside_click_on_topology_canvas_dismisses_view_menu_without_clearing_filters() {
        use TopologyInteractiveAction::*;

        let graph = focus_graph();
        let view = View::new(&graph, 860.0);
        let (initial, _) = view.view_menu_frame(0.1, vec![], false);
        let menu_anchor = label_center(&initial, "视图 · 应用");
        let left_pos = label_center(&initial, "curl");
        let right_pos = label_center(&initial, "192.0.2.1");
        let blank_canvas = pos2((left_pos.x + right_pos.x) * 0.5, left_pos.y + ROW_HEIGHT * 2.5);

        // Open `视图 · 应用 ▾` popup.
        assert_eq!(
            view.click_with_view_menu(0.2, menu_anchor, egui::PointerButton::Primary, false),
            None
        );
        let _ = view.view_menu_frame(0.3, vec![], false);
        assert!(view.ctx.memory(|m| m.any_popup_open()));

        // Clicking blank topology canvas outside `视图 · 应用 ▾` must close the popup ONLY (no ClearSelection).
        assert_eq!(
            view.click_with_view_menu(0.4, blank_canvas, egui::PointerButton::Primary, false),
            None,
            "outside click dismissing 视图 ▾ onto blank topology canvas must not clear active filters"
        );
        assert!(
            !view.ctx.memory(|m| m.any_popup_open()),
            "outside click must dismiss 视图 ▾"
        );

        // A subsequent blank canvas click with no popup open clears filters normally.
        assert_eq!(
            view.click_with_view_menu(0.6, blank_canvas, egui::PointerButton::Primary, false),
            Some(ClearSelection)
        );
    }

    #[test]
    fn build_132_spark_data_end_clips_unpopulated_throttle_gap() {
        let mut graph = focus_graph();
        let range = graph.view_range.unwrap();
        graph.spark_style = ChartStyle::Smooth as u8;
        // Live capture advanced to 8.0s while throttled sparkline bins only cover through 6.0s.
        graph.live_bounds = Some((0.0, 8.0));
        graph.spark_data_end = Some(6.0);
        let (output, _) = View::new(&graph, 960.0).frame(0.1, vec![]);
        let tcp = theme::with_alpha(super::super::bucket_color(protocol_bucket("TCP")), 240);
        let clipped_areas = spark_areas(&output, tcp);
        let full_boxes = spark_backgrounds(&output);
        assert!(!clipped_areas.is_empty(), "sparklines must render");
        let ppp = output.pixels_per_point;
        for clip in clipped_areas {
            let full = full_boxes
                .iter()
                .copied()
                .find(|bg| bg.contains_rect(clip))
                .expect("clipped sparkline must lie inside its full sparkline box");
            let expected_right = plot_ui::latest_pixel_edge(full, range, 6.0, ppp);
            assert!(
                (clip.right() - expected_right).abs() <= 1.0 / ppp + 0.01,
                "sparkline mesh clip right ({}) must stop at spark_data_end ({expected_right})",
                clip.right()
            );
        }
    }

    #[test]
    fn build_133_double_clicking_node_card_emits_inspect_action() {
        use TopologyInteractiveAction::*;
        let graph = focus_graph();
        let view = View::new(&graph, 512.0);
        let (output, _) = view.frame(0.1, vec![]);
        for (i, (label, toggle, expected_inspect)) in [
            (
                "curl",
                ToggleProcess("curl".into()),
                InspectNode {
                    is_process: true,
                    key: "curl".into(),
                    sample_frame: graph.left_nodes[0].sample_frame,
                },
            ),
            (
                "192.0.2.1",
                ToggleHost("192.0.2.1".into()),
                InspectNode {
                    is_process: false,
                    key: "192.0.2.1".into(),
                    sample_frame: graph.right_nodes[0].sample_frame,
                },
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let pos = label_center(&output, label);
            let time = 1.0 + i as f64 * 2.0;
            assert_eq!(
                view.click(time, pos, egui::PointerButton::Primary),
                Some(toggle),
                "first click must immediately toggle filter"
            );
            assert_eq!(
                view.click(time + 0.1, pos, egui::PointerButton::Primary),
                Some(expected_inspect),
                "second click of double-click must inspect node instead of toggling filter off"
            );
        }

        // Port mode double-click emits InspectPort.
        let mut port_graph = TopologyGraph::build_focus_context_timed(
            [(
                TopologyPacket {
                    local_ip: "54321",
                    remote_ip: "443",
                    ..packet(None, "443", 512)
                },
                Some(0.5),
                true,
                true,
            )]
            .into_iter(),
            (0.0, 1.0),
            ChartStyle::Line as u8,
            None,
            false,
            &HashSet::new(),
            &HashSet::new(),
            false,
            &[],
        );
        port_graph.set_display_mode(TopologyMode::Port);
        let port_view = View::new(&port_graph, 640.0);
        let (port_out, _) = port_view.frame(0.1, vec![]);
        let https_pos = label_center(&port_out, ":443 (HTTPS)");
        assert_eq!(
            port_view.click(1.0, https_pos, egui::PointerButton::Primary),
            Some(TogglePort(443))
        );
        assert_eq!(
            port_view.click(1.1, https_pos, egui::PointerButton::Primary),
            Some(InspectPort {
                port: 443,
                sample_frame: port_graph.right_nodes[0].sample_frame,
            })
        );
    }

    #[test]
    fn build_133_sparkline_cache_hits_on_repaints_and_separates_left_right_columns() {
        // Loopback traffic puts identical key "127.0.0.1" on both left and right columns.
        let graph = TopologyGraph::build_focus_context_timed(
            [
                (
                    TopologyPacket {
                        local_ip: "127.0.0.1",
                        remote_ip: "127.0.0.1",
                        protocol: "TCP",
                        ..packet(None, "127.0.0.1", 1_024)
                    },
                    Some(0.25),
                    true,
                    true,
                ),
                (
                    TopologyPacket {
                        local_ip: "127.0.0.1",
                        remote_ip: "10.0.0.9",
                        protocol: "UDP",
                        ..packet(None, "10.0.0.9", 4_096)
                    },
                    Some(0.5),
                    true,
                    true,
                ),
            ]
            .into_iter(),
            (0.0, 1.0),
            ChartStyle::Line as u8,
            None,
            false,
            &HashSet::new(),
            &HashSet::new(),
            false,
            &[],
        );
        assert_eq!(graph.left_nodes[0].key, "127.0.0.1");
        assert!(graph.right_nodes.iter().any(|n| n.key == "127.0.0.1"));

        let mut cache = SparkVisualCache::default();
        let now = std::time::Instant::now();
        let left_peak = cache.update_ceiling(true, false, "127.0.0.1", false, 50.0, now);
        let right_peak = cache.update_ceiling(false, false, "127.0.0.1", false, 5.0, now);
        assert_eq!(left_peak, 50.0);
        assert_eq!(right_peak, 5.0);
        // Updating right column must not clobber left column's cached EMA peak.
        let left_again = cache.update_ceiling(true, false, "127.0.0.1", false, 50.0, now);
        assert_eq!(left_again, 50.0);
        assert_eq!(cache.buckets[SparkVisualCache::bucket_index(true, false)].peaks[0].len(), 1);
        assert_eq!(cache.buckets[SparkVisualCache::bucket_index(false, false)].peaks[0].len(), 1);

        // Directly verify SparkVisualCache builds once and hits on subsequent crosshair and scroll paints.
        let ctx = egui::Context::default();
        let mut direct_cache = SparkVisualCache::default();
        let rect = Rect::from_min_size(pos2(12.0, 40.0), vec2(120.0, 30.0));
        let scrolled = Rect::from_min_size(pos2(12.0, 120.0), vec2(120.0, 30.0));
        for (time, r, xhair) in [
            (0.1, rect, None),
            (0.2, rect, Some(0.4)),
            (0.3, scrolled, Some(0.7)),
        ] {
            let _ = ctx.run(
                egui::RawInput {
                    time: Some(time),
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(400.0, 300.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let p = ui.painter();
                        paint_sparkline(
                            p,
                            r,
                            &graph.left_nodes[0],
                            true,
                            &graph,
                            true,
                            0.0,
                            xhair,
                            None,
                            false,
                            &mut direct_cache,
                        );
                        paint_sparkline(
                            p,
                            r.translate(vec2(150.0, 0.0)),
                            graph
                                .right_nodes
                                .iter()
                                .find(|n| n.key == "127.0.0.1")
                                .unwrap(),
                            false,
                            &graph,
                            true,
                            0.0,
                            xhair,
                            None,
                            false,
                            &mut direct_cache,
                        );
                    });
                },
            );
        }
        assert_eq!(
            direct_cache.builds, 2,
            "each column's 127.0.0.1 sparkline builds once"
        );
        assert_eq!(
            direct_cache.hits, 4,
            "subsequent crosshair and scroll repaints must hit the cached mesh"
        );
    }

    #[test]
    fn build_133_timeline_crosshair_draws_non_prominent_active_edge() {
        let mut graph = TopologyGraph::build_focus_context_timed(
            [
                (
                    TopologyPacket {
                        local_ip: "10.0.0.1",
                        remote_ip: "192.0.2.1",
                        ..packet(Some("app-a"), "192.0.2.1", 500)
                    },
                    Some(0.2),
                    true,
                    true,
                ),
                (
                    TopologyPacket {
                        local_ip: "10.0.0.2",
                        remote_ip: "192.0.2.2",
                        ..packet(Some("app-b"), "192.0.2.2", 400)
                    },
                    Some(0.2),
                    true,
                    true,
                ),
                (
                    TopologyPacket {
                        local_ip: "10.0.0.1",
                        remote_ip: "192.0.2.2",
                        ..packet(Some("app-a"), "192.0.2.2", 100)
                    },
                    Some(0.8),
                    true,
                    true,
                ),
            ]
            .into_iter(),
            (0.0, 1.0),
            ChartStyle::Line as u8,
            None,
            false,
            &HashSet::new(),
            &HashSet::new(),
            false,
            &[],
        );
        // Budget of 2 marks the third cross-edge (active only at t=0.8) as non-prominent.
        graph.plan_links(2);
        assert!(
            graph.edges.len() == 3 && !graph.prominent(2),
            "third edge must be hidden by default link budget"
        );

        let bezier_count = |output: &egui::FullOutput| {
            output
                .shapes
                .iter()
                .filter(|shape| matches!(&shape.shape, egui::Shape::CubicBezier(_)))
                .count()
        };
        let view = View::new(&graph, 960.0);
        let (baseline, _) = view.aligned_frame(0.1, vec![], None);
        assert_eq!(bezier_count(&baseline), 2);

        // Hovering timeline at t=0.8 highlights edge 2 and must draw it alongside the prominent links.
        let (crosshair_out, _) = view.aligned_frame(0.2, vec![], Some(0.8));
        assert_eq!(
            bezier_count(&crosshair_out),
            3,
            "non-prominent edge active at timeline crosshair must be drawn"
        );
    }

    #[test]
    fn build_133_sparkline_tooltip_rejects_clipped_tail_and_unifies_filtered_bytes() {
        let mut graph = focus_graph();
        // Live capture ends at 6.0s inside (0.0, 12.0) view_range.
        graph.live_bounds = Some((0.0, 8.0));
        graph.spark_data_end = Some(6.0);
        // Put extra bytes in a bin outside node.bytes to verify window total uses node.bytes.
        graph.left_nodes[0].bytes = 2_048;
        graph.left_nodes[0].matched_bytes = 1_024;
        let view = View::new(&graph, 960.0);
        let (initial, _) = view.aligned_frame(0.1, vec![], None);
        let area = spark_backgrounds(&initial)[0];

        // Hovering at 0.75 (= 9.0s > effective_spark_end 6.0s) must NOT show a tooltip.
        let clipped_pos = pos2(egui::lerp(area.x_range(), 0.75), area.center().y);
        let (clipped_out, _) = view.aligned_frame(
            0.2,
            vec![egui::Event::PointerMoved(clipped_pos)],
            None,
        );
        assert!(
            !clipped_out.shapes.iter().any(|shape| matches!(
                &shape.shape,
                egui::Shape::Text(text) if text.galley.text().contains("此时段")
            )),
            "hovering past effective_spark_end must not display fake 0-frame tooltip"
        );

        // Switch timeline metric to BytesPerSecond and hover inside populated range (0.25 = 3.0s).
        super::super::timeline_ui::set_timeline_metric(
            &view.ctx,
            super::super::timeline_ui::TimelineMetric::BytesPerSecond,
        );
        let active_pos = pos2(egui::lerp(area.x_range(), 0.25), area.center().y);
        let (bytes_out, _) = view.aligned_frame(
            0.3,
            vec![egui::Event::PointerMoved(active_pos)],
            None,
        );
        let tooltip = bytes_out
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text().contains("此时段") => {
                    Some(text.galley.text().to_owned())
                }
                _ => None,
            })
            .expect("bytes-mode sparkline tooltip inside populated range");
        assert!(
            tooltip.contains("/秒") && !tooltip.contains("/s"),
            "tooltip must use /秒 consistently: {tooltip}"
        );
        assert!(
            tooltip.contains("此时段命中") && tooltip.contains("1 KiB / 2 KiB"),
            "filtered bytes tooltip must include matched and total node.bytes in unified binary units: {tooltip}"
        );
    }
}
