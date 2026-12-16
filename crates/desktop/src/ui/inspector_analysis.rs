use super::*;
use protocol_analyzer_core::link_evidence::{inspect_icmp_echo,inspect_arp_ipv4,frame_vlan_ids};
use crate::packet_list::display_frame_number;
use protocol_analyzer_core::{
    inspect_frame_layers, inspect_tcp_header, inspect_transport_layers_with_payload,
    l7::{format_qclass, format_qtype, inspect_l7, inspect_l7_summary, rcode_name, L7Protocol},
    verify_frame_checksums, ChecksumStatus, DnsKey, DnsStatus, DnsTracker, ProtocolKind,
    TransportFlowKey,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

const FRAME_LIMIT: usize = 4096;
const BYTE_LIMIT: usize = 4 * 1024 * 1024;
const FRAME_BYTES: usize = 128 * 1024;
const EVIDENCE_LIMIT: usize = 64;
const FLOW_STREAM_FRAME_LIMIT: usize = 512;
const LIVE_REFRESH_COOLDOWN: Duration = Duration::from_millis(300);
const LIVE_REFRESH_COOLDOWN_MAX: Duration = Duration::from_millis(1500);
const UPDATING_BADGE_DELAY: Duration = Duration::from_millis(450);

fn fits_raw_budget(len: usize, scanned: usize) -> bool {
    len <= FRAME_BYTES && len <= BYTE_LIMIT.saturating_sub(scanned)
}

const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_ACK: u8 = 0x10;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::analyzer) enum AnalysisMode {
    #[default]
    Packets,
    Connections,
    Topology,
    Processes,
    Transactions,
    Diagnostics,
}

impl AnalysisMode {
    pub(in crate::analyzer) fn label_localized(self, lang: crate::i18n::Language) -> &'static str {
        match self {
            Self::Packets => crate::i18n::t(lang, "Packets", "报文"),
            Self::Connections => crate::i18n::t(lang, "Connections", "连接"),
            Self::Topology => crate::i18n::t(lang, "Topology", "关系拓扑"),
            Self::Processes => crate::i18n::t(lang, "Processes", "进程"),
            Self::Transactions => crate::i18n::t(lang, "Transactions", "事务"),
            Self::Diagnostics => crate::i18n::t(lang, "Anomalies", "诊断"),
        }
    }

    pub(in crate::analyzer) fn label(self) -> &'static str {
        self.label_localized(crate::i18n::Language::ZhCn)
    }
}

#[derive(Clone, Default)]
pub(in crate::analyzer) struct AnalysisPage {
    pub(in crate::analyzer) rows: Arc<[AnalysisRow]>,
    pub(in crate::analyzer) examined: usize,
    pub(in crate::analyzer) total: usize,
    pub(in crate::analyzer) pending: bool,
    pub(in crate::analyzer) limited: bool,
    pub(in crate::analyzer) through: Option<usize>,
    checksum_sampled: Option<usize>,
    show_updating: bool,
    hover_frozen: bool,
}

#[derive(Clone, PartialEq)]
struct Scope {
    generation: u64,
    query: FrameQuery,
    range: (f64, f64),
    selected_range: bool,
    revision: source::DataRevision,
    replay: Option<IndexedReplay>,
}

impl Scope {
    fn new(generation: u64, request: &PacketListRequest) -> Self {
        Self {
            generation,
            query: request.query.clone(),
            range: request.range,
            selected_range: request.selection,
            revision: request.revision,
            replay: request.replay,
        }
    }
}

#[derive(Clone)]
pub(in crate::analyzer) struct AnalysisRow {
    pub(in crate::analyzer) primary: String,
    pub(in crate::analyzer) secondary: String,
    pub(in crate::analyzer) evidence_count: usize,
    payload: Arc<AnalysisObject>,
    presentation: RowPresentation,
}

impl AnalysisRow {
    pub(in crate::analyzer) fn is_flow(&self) -> bool {
        matches!(self.payload.id, ObjectId::Flow(_))
    }

    fn with_presentation(mut self, presentation: RowPresentation) -> Self {
        self.presentation = presentation;
        self
    }

    fn inspector_secondary(&self, offset: u64) -> String {
        self.inspector_secondary_localized(crate::i18n::Language::ZhCn, offset)
    }

    fn inspector_secondary_localized(&self, lang: crate::i18n::Language, offset: u64) -> String {
        match (&self.payload.id, &self.presentation) {
            (ObjectId::Transaction(_, "HTTP", _), _) => {
                let frames = self
                    .payload
                    .evidence
                    .iter()
                    .map(|&(id, label)| format!("{label} #{}", display_frame_number(id, offset)))
                    .collect::<Vec<_>>()
                    .join(" · ");
                format!("{frames} · {}", self.secondary)
            }
            (ObjectId::Transaction(id, "TLS", _), RowPresentation::Transaction { status, .. })
                if offset != 0 =>
            {
                if lang.is_en() {
                    format!("Packet #{} · {status}", display_frame_number(*id, offset))
                } else {
                    format!("报文 #{} · {status}", display_frame_number(*id, offset))
                }
            }
            (ObjectId::Diagnostic(id, ..), RowPresentation::Diagnostic { context, .. }) => {
                diagnostic_frame_label_localized(
                    lang,
                    display_frame_number(*id, offset),
                    context.as_deref(),
                )
            }
            (
                ObjectId::Transaction(id, _, _),
                RowPresentation::Transaction { object, status, .. },
            ) if offset != 0 => {
                if lang.is_en() {
                    format!(
                        "Packet #{} · {object} · {status}",
                        display_frame_number(*id, offset)
                    )
                } else {
                    format!(
                        "报文 #{} · {object} · {status}",
                        display_frame_number(*id, offset)
                    )
                }
            }
            _ => self.secondary.clone(),
        }
    }
}

#[derive(Clone)]
enum RowPresentation {
    Basic,
    Connection {
        host_or_sni: Option<String>,
        l7_protocol: Option<L7Protocol>,
        bytes: [u64; 3],
        rtt_ms: Option<f64>,
        anomalies: [usize; 3],
    },
    Transaction {
        protocol: &'static str,
        object: String,
        status: String,
        rcode: Option<u8>,
        rtt_ns: Option<i128>,
    },
    Diagnostic {
        severity: DiagnosticSeverity,
        context: Option<String>,
    },
}

#[derive(Clone, Copy)]
enum DiagnosticSeverity {
    Anomaly,
    CaptureQuality,
    InsufficientEvidence,
}

impl DiagnosticSeverity {
    fn badge_localized(self, lang: crate::i18n::Language) -> (&'static str, Color32) {
        match self {
            Self::Anomaly => (crate::i18n::t(lang, "Error", "异常"), theme::ERROR),
            Self::CaptureQuality => (
                crate::i18n::t(lang, "Capture Quality", "捕获质量"),
                theme::ALERT,
            ),
            Self::InsufficientEvidence => (
                crate::i18n::t(lang, "Limited Evidence", "证据不足"),
                theme::MUTED,
            ),
        }
    }
}

#[derive(PartialEq, Eq, Hash)]
enum ObjectId {
    Flow(TransportFlowKey),
    Process(Option<source::AppKey>),
    Transaction(usize, &'static str, usize),
    Diagnostic(usize, &'static str, usize),
}

struct AnalysisObject {
    id: ObjectId,
    mode: AnalysisMode,
    scope: Arc<Scope>,
    detail: String,
    evidence: Vec<(usize, &'static str)>,
    stream_frames: Vec<usize>,
}

#[derive(Default)]
struct Group {
    count: usize,
    evidence: Vec<(usize, &'static str)>,
    last_process_id: Option<usize>,
    process_roles: u8,
}

impl Group {
    fn note(&mut self, id: usize, kind: &'static str) {
        self.count += 1;
        if self.evidence.len() < EVIDENCE_LIMIT {
            self.evidence.push((id, kind));
        }
    }

    fn note_process(&mut self, id: usize, effective: bool) {
        self.process_roles |= if effective { 2 } else { 1 };
        if self.last_process_id == Some(id) {
            if let Some(last) = self.evidence.last_mut().filter(|row| row.0 == id) {
                last.1 = "捕获及有效进程归属";
            }
        } else {
            self.note(
                id,
                if effective {
                    "有效进程归属"
                } else {
                    "捕获进程归属"
                },
            );
            self.last_process_id = Some(id);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SynAttemptKey {
    initiator_forward: bool,
    isn: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandshakeOutcome {
    Pending,
    SynAckReceived {
        syn_ack_ts: Option<i128>,
        syn_ack_seq: u32,
        syn_ack_count: usize,
    },
    Established,
    Refused {
        rst_frame: usize,
    },
}

#[derive(Clone, Copy, Debug)]
struct HandshakeAttempt {
    first_syn_frame: usize,
    first_syn_ts: Option<i128>,
    syn_count: usize,
    outcome: HandshakeOutcome,
}

#[derive(Default)]
struct Connection {
    forward: usize,
    reverse: usize,
    same_endpoint: usize,
    forward_bytes: u64,
    reverse_bytes: u64,
    same_endpoint_bytes: u64,
    handshake_attempts: BTreeMap<SynAttemptKey, HandshakeAttempt>,
    syn_rtt_ns: Option<i128>,
    ack_rtt_ns: Option<i128>,
    seen_tcp_payloads_fwd: BTreeSet<(u32, usize)>,
    seen_tcp_payloads_rev: BTreeSet<(u32, usize)>,
    retransmits: usize,
    rst_count: usize,
    zero_window_count: usize,
    host_or_sni: Option<String>,
    l7_protocol: Option<L7Protocol>,
    stream_frames: Vec<usize>,
    group: Group,
}

impl Connection {
    fn total_bytes(&self) -> u64 {
        self.forward_bytes + self.reverse_bytes + self.same_endpoint_bytes
    }

    fn handshake_rtt_ms(&self) -> Option<f64> {
        let (syn_ns, ack_ns) = (self.syn_rtt_ns?, self.ack_rtt_ns?);
        Some(syn_ns.saturating_add(ack_ns) as f64 / 1_000_000.0)
    }

    fn has_unanswered_syn(&self) -> bool {
        self.handshake_attempts
            .values()
            .any(|attempt| matches!(attempt.outcome, HandshakeOutcome::Pending))
    }

    fn has_refused_syn(&self) -> bool {
        self.handshake_attempts
            .values()
            .any(|attempt| matches!(attempt.outcome, HandshakeOutcome::Refused { .. }))
    }
}

struct DnsEvent {
    key: DnsKey,
    focus: usize,
    status: Option<DnsStatus>,
    rcode: Option<u8>,
    rtt_ns: Option<i128>,
    answers: Vec<String>,
    evidence: Vec<(usize, &'static str)>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct IcmpEchoKey {
    section: u32,
    interface: u32,
    vlans: Vec<u16>,
    is_v6: bool,
    client: IpAddr,
    server: IpAddr,
    id: u16,
    seq: u16,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ArpScopeKey {
    section: u32,
    interface: u32,
    vlans: Vec<u16>,
    ip: Ipv4Addr,
}

struct IcmpEchoEvent {
    key: IcmpEchoKey,
    focus: usize,
    rtt_ns: Option<i128>,
    status: &'static str,
    evidence: Vec<(usize, &'static str)>,
}

use protocol_analyzer_core::http::{HttpConnection, HttpPayload, HttpSink, HttpResponse, L7TransactionEvent, HTTP_FIRST_BYTE_LABEL};
#[cfg(test)] use protocol_analyzer_core::http::HTTP_PENDING_LIMIT;

struct DesktopHttp<'a>(&'a mut Vec<TransactionEvent>);
impl HttpSink for DesktopHttp<'_>{
    fn next_id(&self)->usize{self.0.len()}
    fn push(&mut self,event:L7TransactionEvent){self.0.push(TransactionEvent::L7(event))}
    fn respond(&mut self,index:usize,reply:HttpResponse<'_>){
        if let TransactionEvent::L7(event)=&mut self.0[index]{event.respond(reply)}
    }
}
enum TransactionEvent {
    Dns(DnsEvent),
    Icmp(IcmpEchoEvent),
    L7(L7TransactionEvent),
}

impl TransactionEvent {
    fn focus(&self) -> usize {
        match self {
            Self::Dns(e) => e.focus,
            Self::Icmp(e) => e.focus,
            Self::L7(e) => e.focus,
        }
    }
}

struct Diagnostic {
    id: usize,
    label: &'static str,
    severity: DiagnosticSeverity,
    detail: String,
    evidence: Vec<(usize, &'static str)>,
}

struct Scan {
    candidates: Vec<usize>,
    examined: usize,
    bytes: usize,
    inspected_raw: usize,
    skipped_raw: usize,
    skipped_raw_budget: usize,
    connections: BTreeMap<TransportFlowKey, Connection>,
    processes: BTreeMap<Option<source::AppKey>, Group>,
    dns: DnsTracker,
    pending_icmp: BTreeMap<IcmpEchoKey, (usize, Option<i128>)>,
    arp_claims: BTreeMap<ArpScopeKey, BTreeMap<[u8; 6], usize>>,
    arp_conflicts_reported: BTreeSet<(ArpScopeKey, [u8; 6])>,
    transactions: Vec<TransactionEvent>,
    http: BTreeMap<(TransportFlowKey, Vec<u16>), HttpConnection>,
    checksum_sampled: usize,
    diagnostics: Vec<Diagnostic>,
}

impl Scan {
    fn new(mut ids: Vec<usize>) -> Self {
        // DNS tracking uses the same arrival order as the CLI, even when
        // the workbench lists by timestamp or newest first.
        ids.sort_unstable();
        Self {
            candidates: ids,
            examined: 0,
            bytes: 0,
            inspected_raw: 0,
            skipped_raw: 0,
            skipped_raw_budget: 0,
            connections: BTreeMap::new(),
            processes: BTreeMap::new(),
            dns: DnsTracker::new(FRAME_LIMIT),
            pending_icmp: BTreeMap::new(),
            arp_claims: BTreeMap::new(),
            arp_conflicts_reported: BTreeSet::new(),
            transactions: Vec::new(),
            http: BTreeMap::new(),
            checksum_sampled: 0,
            diagnostics: Vec::new(),
        }
    }

    fn push_diagnostic(
        &mut self,
        id: usize,
        label: &'static str,
        severity: DiagnosticSeverity,
        detail: String,
    ) {
        self.diagnostics.push(Diagnostic {
            id,
            label,
            severity,
            detail,
            evidence: vec![(id, "捕获记录")],
        });
    }

    fn advance(&mut self, session: &Session, hydration: &RemoteHydrationCache) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_millis(3);
        for _ in 0..64 {
            let Some(&id) = self.candidates.get(self.examined) else {
                return true;
            };
            if std::time::Instant::now() >= deadline {
                return false;
            }
            self.examined += 1;
            self.observe(session, hydration, id);
        }
        self.examined == self.candidates.len()
    }

    fn observe(&mut self, session: &Session, hydration: &RemoteHydrationCache, id: usize) {
        let Some(packet) = session.packets.get(id) else {
            return;
        };
        let hydrated = hydration.full_packets.get(&id);
        let captured = hydrated
            .map(Vec::len)
            .or_else(|| hydration.captured_len_for_truncation(id, session.captured_len(id)));
        self.observe_frame(
            id,
            packet,
            session.attribution(id).unwrap_or_default(),
            captured,
            session
                .packet_linktype(id)
                .zip(session.packet_interface(id)),
            || match hydrated {
                Some(bytes) => Ok(Cow::Borrowed(bytes.as_slice())),
                None => session.raw(id).map(Cow::Owned),
            },
            || session.try_packet_timestamp_ns(id),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_frame<'a>(
        &mut self,
        id: usize,
        packet: &source::Packet,
        attribution: protocol_analyzer_core::pktap::ProcessAttribution,
        captured: Option<usize>,
        format: Option<(u32, u32)>,
        read_raw: impl FnOnce() -> Result<Cow<'a, [u8]>, String>,
        read_timestamp: impl FnOnce() -> Result<Option<i128>, String>,
    ) {
        let mut known = false;
        for (effective, identity) in [
            (false, attribution.process),
            (true, attribution.effective_process),
        ] {
            if let Some(identity) =
                identity.filter(|identity| identity.pid.is_some() || identity.name.is_some())
            {
                known = true;
                let key = source::AppKey {
                    effective: false,
                    pid: identity.pid,
                    name: identity.name,
                };
                self.processes
                    .entry(Some(key))
                    .or_default()
                    .note_process(id, effective);
            }
        }
        if !known {
            self.processes.entry(None).or_default().note(id, "归属未知");
        }
        if let Some(len) = captured.filter(|&len| len < packet.original_len as usize) {
            self.push_diagnostic(
                id,
                "捕获截断",
                DiagnosticSeverity::CaptureQuality,
                format!(
                    "已捕获 {len} 字节，记录原始长度为 {} 字节。",
                    packet.original_len
                ),
            );
        }
        if packet.protocol.starts_with("Malformed") {
            self.push_diagnostic(
                id,
                "协议部分解析",
                DiagnosticSeverity::CaptureQuality,
                packet.info.to_string(),
            );
        }
        let Some(len) = captured.filter(|&len| len > 0) else {
            self.skipped_raw += 1;
            return;
        };
        if !fits_raw_budget(len, self.bytes) {
            self.skipped_raw += 1;
            self.skipped_raw_budget += 1;
            return;
        }
        self.bytes += len;
        let raw = read_raw();
        let Ok(raw) = raw else {
            self.skipped_raw += 1;
            self.push_diagnostic(
                id,
                "原始报文读取失败",
                DiagnosticSeverity::InsufficientEvidence,
                "无法读取这条记录的捕获字节。".into(),
            );
            return;
        };
        let Some((linktype, interface)) = format else {
            self.skipped_raw += 1;
            return;
        };
        self.inspected_raw += 1;
        let layers = inspect_frame_layers(linktype, &raw, &[]);
        let vlans = frame_vlan_ids(&raw, &layers);

        // 1. RFC 1071 Checksum verification
        let checksums = verify_frame_checksums(linktype, &raw);
        let verified = |status| {
            matches!(
                status,
                ChecksumStatus::Valid | ChecksumStatus::Invalid { .. }
            )
        };
        self.checksum_sampled += usize::from(
            checksums.ipv4.is_some_and(verified)
                || checksums
                    .transport
                    .is_some_and(|(_, status)| verified(status)),
        );
        if checksums.has_invalid() {
            let mut parts = Vec::new();
            if let Some(ChecksumStatus::Invalid { expected }) = checksums.ipv4 {
                parts.push(format!("IPv4 首部校验和不匹配（期望 0x{expected:04X}）"));
            }
            if let Some((proto, ChecksumStatus::Invalid { expected })) = checksums.transport {
                let name = match proto {
                    ProtocolKind::Tcp => "TCP",
                    ProtocolKind::Udp => "UDP",
                    ProtocolKind::Icmpv4 => "ICMP",
                    ProtocolKind::Icmpv6 => "ICMPv6",
                    _ => "传输层",
                };
                parts.push(format!("{name} 校验和不匹配（期望 0x{expected:04X}）"));
            }
            self.push_diagnostic(
                id,
                "校验和异常",
                DiagnosticSeverity::CaptureQuality,
                format!(
                    "{}。说明：本机抓取的出站帧常因网卡硬件 offload 尚未填充真实校验和，不一定是线路损坏。",
                    parts.join("；")
                ),
            );
        }

        // 2. ARP IP-MAC conflict detection (scoped by section, interface, and VLANs)
        if packet.protocol == "ARP" {
            if let Some((sender_mac, sender_ip)) = inspect_arp_ipv4(&raw, &layers) {
                let scope_key = ArpScopeKey {
                    section: packet.section,
                    interface,
                    vlans,
                    ip: sender_ip,
                };
                let claims = self.arp_claims.entry(scope_key.clone()).or_default();
                let first_existing = claims
                    .iter()
                    .find(|(&mac, _)| mac != sender_mac)
                    .map(|(&mac, &first_id)| (mac, first_id));
                claims.entry(sender_mac).or_insert(id);
                if let Some((other_mac, other_id)) = first_existing {
                    if self
                        .arp_conflicts_reported
                        .insert((scope_key.clone(), sender_mac))
                    {
                        let vlan_note = format_vlan_scope(&scope_key.vlans);
                        self.diagnostics.push(Diagnostic {
                            id,
                            label: "ARP IP-MAC 冲突",
                            severity: DiagnosticSeverity::Anomaly,
                            detail: format!(
                                "采集段 {} · 接口 {}{} 中 IPv4 {} 被多个 MAC 声明：{} 与 {}。可能存在 IP 冲突或 ARP 欺骗。",
                                packet.section,
                                interface,
                                vlan_note,
                                sender_ip,
                                format_mac_addr(&other_mac),
                                format_mac_addr(&sender_mac),
                            ),
                            evidence: vec![(id, "冲突声明"), (other_id, "先前声明")],
                        });
                    }
                }
            }
            return;
        }

        let timestamp = match read_timestamp() {
            Ok(value) => value,
            Err(error) => {
                self.push_diagnostic(
                    id,
                    "时间读取失败",
                    DiagnosticSeverity::InsufficientEvidence,
                    error,
                );
                return;
            }
        };

        // 3. ICMPv4 / ICMPv6 Echo pairing (scoped by section, interface, and VLANs)
        if matches!(packet.protocol.as_str(), "ICMP" | "ICMPv6") {
            if let Some(echo) = inspect_icmp_echo(&raw, &layers) {
                if !echo.is_reply {
                    let key = IcmpEchoKey {
                        section: packet.section,
                        interface,
                        vlans,
                        is_v6: echo.is_v6,
                        client: echo.src,
                        server: echo.dst,
                        id: echo.id,
                        seq: echo.seq,
                    };
                    if self.pending_icmp.len() < FRAME_LIMIT {
                        self.pending_icmp.insert(key, (id, timestamp));
                    }
                } else {
                    let key = IcmpEchoKey {
                        section: packet.section,
                        interface,
                        vlans,
                        is_v6: echo.is_v6,
                        client: echo.dst,
                        server: echo.src,
                        id: echo.id,
                        seq: echo.seq,
                    };
                    if let Some((req_id, req_ts)) = self.pending_icmp.remove(&key) {
                        let rtt_ns = timestamp
                            .zip(req_ts)
                            .and_then(|(rep, req)| (rep >= req).then_some(rep - req));
                        self.transactions
                            .push(TransactionEvent::Icmp(IcmpEchoEvent {
                                key,
                                focus: id,
                                rtt_ns,
                                status: "已应答",
                                evidence: vec![(req_id, "Echo 请求"), (id, "Echo 应答")],
                            }));
                    } else {
                        self.transactions
                            .push(TransactionEvent::Icmp(IcmpEchoEvent {
                                key,
                                focus: id,
                                rtt_ns: None,
                                status: "无对应请求",
                                evidence: vec![(id, "Echo 应答")],
                            }));
                    }
                }
            }
            return;
        }

        if !matches!(packet.protocol.as_str(), "TCP" | "UDP") {
            return;
        }

        let tcp_hdr = if packet.protocol == "TCP" {
            inspect_tcp_header(linktype, &raw)
        } else {
            None
        };
        let complete_transport = inspect_transport_layers_with_payload(&raw, &layers);
        let transport = complete_transport
            .map(|(transport, _)| transport)
            .or_else(|| {
                // Preserve a recognizable truncated TCP frame as HTTP evidence without
                // admitting it to analysis that requires a complete transport packet.
                let tcp = tcp_hdr.filter(|_| len < packet.original_len as usize)?;
                let summary = protocol_analyzer_core::decode_summary_only(linktype, &raw);
                Some(protocol_analyzer_core::ObservedTransport {
                    vlan: protocol_analyzer_core::VlanStack::before_ip(&raw,&layers)?,
                    source: SocketAddr::new(summary.source_ip?.parse().ok()?, tcp.src_port),
                    destination: SocketAddr::new(
                        summary.destination_ip?.parse().ok()?,
                        tcp.dst_port,
                    ),
                    data: protocol_analyzer_core::TransportData::Tcp { flags: tcp.flags },
                })
            });
        let Some(transport) = transport else {
            return;
        };
        let key = transport.flow_key(packet.section, interface);
        let packet_bytes = u64::from(packet.original_len);
        let is_forward = transport.source == key.a;
        let same_endpoint = transport.source == transport.destination;

        // Inspect L7 summary once per TCP/UDP packet with non-empty payload.
        let transport_payload =
            extract_transport_payload(&raw, &layers).filter(|tp| !tp.payload.is_empty());
        let l7 = transport_payload
            .and_then(|tp| inspect_l7_summary(tp.is_tcp, tp.src_port, tp.dst_port, tp.payload));

        if let Some(tcp) = tcp_hdr.filter(|_| !same_endpoint) {
            let connection = self.http.entry((key, vlans)).or_default();
            connection.observe(&mut DesktopHttp(&mut self.transactions),tcp,!is_forward,
                transport_payload.map(|t|HttpPayload{src_port:t.src_port,dst_port:t.dst_port,payload:t.payload,payload_offset:t.payload_offset}),
                l7.as_ref().is_some_and(|summary|summary.protocol==L7Protocol::Http),complete_transport.is_some(),id,timestamp,transport);
        }

        let Some((_, dns_payload)) = complete_transport else {
            return;
        };

        let mut tcp_retransmit = false;
        let mut tcp_zero_window = false;
        let mut tcp_rst = false;

        {
            let flow = self.connections.entry(key).or_default();
            let direction = if same_endpoint {
                flow.same_endpoint += 1;
                flow.same_endpoint_bytes += packet_bytes;
                "同一端点"
            } else if is_forward {
                flow.forward += 1;
                flow.forward_bytes += packet_bytes;
                "A → B"
            } else {
                flow.reverse += 1;
                flow.reverse_bytes += packet_bytes;
                "B → A"
            };
            flow.group.note(id, direction);
            if flow.stream_frames.len() < FLOW_STREAM_FRAME_LIMIT {
                flow.stream_frames.push(id);
            }

            if let Some(l7_layer) = &l7 {
                if flow.l7_protocol.is_none() {
                    flow.l7_protocol = Some(l7_layer.protocol);
                }
                // DNS questions and DHCP host options do not name a peer of this flow.
                if flow.host_or_sni.is_none()
                    && matches!(
                        l7_layer.protocol,
                        L7Protocol::Http | L7Protocol::Tls | L7Protocol::Quic
                    )
                {
                    flow.host_or_sni = l7_layer.host_or_sni.clone();
                }
            }

            if let Some(tcp) = tcp_hdr {
                let flags = tcp.flags;
                let is_syn = (flags & TCP_FLAG_SYN) != 0;
                let is_ack = (flags & TCP_FLAG_ACK) != 0;
                let is_rst = (flags & TCP_FLAG_RST) != 0;
                let is_fin = (flags & TCP_FLAG_FIN) != 0;

                if is_syn && !is_ack && !is_rst {
                    let attempt_key = SynAttemptKey {
                        initiator_forward: is_forward,
                        isn: tcp.seq,
                    };
                    if let Some(existing) = flow.handshake_attempts.get_mut(&attempt_key) {
                        existing.syn_count = existing.syn_count.saturating_add(1);
                    } else if flow.handshake_attempts.len() < 64 {
                        flow.handshake_attempts.insert(
                            attempt_key,
                            HandshakeAttempt {
                                first_syn_frame: id,
                                first_syn_ts: timestamp,
                                syn_count: 1,
                                outcome: HandshakeOutcome::Pending,
                            },
                        );
                    }
                } else if is_syn && is_ack && !is_rst {
                    let attempt_key = SynAttemptKey {
                        initiator_forward: !is_forward,
                        isn: tcp.ack.wrapping_sub(1),
                    };
                    if let Some(attempt) = flow.handshake_attempts.get_mut(&attempt_key) {
                        match &mut attempt.outcome {
                            HandshakeOutcome::Pending => {
                                attempt.outcome = HandshakeOutcome::SynAckReceived {
                                    syn_ack_ts: timestamp,
                                    syn_ack_seq: tcp.seq,
                                    syn_ack_count: 1,
                                };
                            }
                            HandshakeOutcome::SynAckReceived { syn_ack_count, .. } => {
                                *syn_ack_count = syn_ack_count.saturating_add(1);
                            }
                            HandshakeOutcome::Established | HandshakeOutcome::Refused { .. } => {}
                        }
                    }
                } else if is_ack && !is_syn && !is_rst {
                    let attempt_key = SynAttemptKey {
                        initiator_forward: is_forward,
                        isn: tcp.seq.wrapping_sub(1),
                    };
                    if let Some(attempt) = flow.handshake_attempts.get_mut(&attempt_key) {
                        if let HandshakeOutcome::SynAckReceived {
                            syn_ack_ts,
                            syn_ack_seq,
                            syn_ack_count,
                        } = attempt.outcome
                        {
                            if tcp.ack == syn_ack_seq.wrapping_add(1) {
                                if attempt.syn_count == 1
                                    && syn_ack_count == 1
                                    && flow.syn_rtt_ns.is_none()
                                    && flow.ack_rtt_ns.is_none()
                                {
                                    if let (Some(syn_ts), Some(sa_ts), Some(ack_ts)) =
                                        (attempt.first_syn_ts, syn_ack_ts, timestamp)
                                    {
                                        if sa_ts >= syn_ts && ack_ts >= sa_ts {
                                            flow.syn_rtt_ns = Some(sa_ts - syn_ts);
                                            flow.ack_rtt_ns = Some(ack_ts - sa_ts);
                                        }
                                    }
                                }
                                attempt.outcome = HandshakeOutcome::Established;
                            }
                        }
                    }
                } else if is_rst {
                    if is_ack {
                        let attempt_key = SynAttemptKey {
                            initiator_forward: !is_forward,
                            isn: tcp.ack.wrapping_sub(1),
                        };
                        if let Some(attempt) = flow.handshake_attempts.get_mut(&attempt_key) {
                            if matches!(attempt.outcome, HandshakeOutcome::Pending) {
                                attempt.outcome = HandshakeOutcome::Refused { rst_frame: id };
                            }
                        }
                    } else {
                        let mut matching_keys = flow
                            .handshake_attempts
                            .iter()
                            .filter(|(k, a)| {
                                k.initiator_forward == !is_forward
                                    && matches!(a.outcome, HandshakeOutcome::Pending)
                            })
                            .map(|(&k, _)| k);
                        if let (Some(only_key), None) = (matching_keys.next(), matching_keys.next())
                        {
                            if let Some(attempt) = flow.handshake_attempts.get_mut(&only_key) {
                                attempt.outcome = HandshakeOutcome::Refused { rst_frame: id };
                            }
                        }
                    }
                }

                if tcp.payload_len > 0 {
                    let seen = if is_forward {
                        &mut flow.seen_tcp_payloads_fwd
                    } else {
                        &mut flow.seen_tcp_payloads_rev
                    };
                    if seen.len() < 4096 && !seen.insert((tcp.seq, tcp.payload_len)) {
                        flow.retransmits += 1;
                        tcp_retransmit = true;
                    }
                }

                if tcp.window == 0 && !is_rst && !is_fin {
                    flow.zero_window_count += 1;
                    tcp_zero_window = true;
                }

                if is_rst {
                    flow.rst_count += 1;
                    tcp_rst = true;
                }
            }
        }

        if let Some(tcp) = tcp_hdr {
            if tcp_retransmit {
                self.push_diagnostic(
                    id,
                    "TCP 重传",
                    DiagnosticSeverity::Anomaly,
                    format!(
                        "{} → {} 重复发送非空载荷段（seq={}，载荷 {} B）。",
                        transport.source, transport.destination, tcp.seq, tcp.payload_len
                    ),
                );
            }
            if tcp_zero_window {
                self.push_diagnostic(
                    id,
                    "TCP 零窗口",
                    DiagnosticSeverity::Anomaly,
                    format!(
                        "{} → {} 通告接收窗口为 0（Zero Window，seq={}，ack={}），接收端缓冲区可能已满。",
                        transport.source, transport.destination, tcp.seq, tcp.ack
                    ),
                );
            }
            if tcp_rst {
                self.push_diagnostic(
                    id,
                    "TCP 连接重置 (RST)",
                    DiagnosticSeverity::Anomaly,
                    format!(
                        "{} → {} 发送 RST 标志强制中止连接（seq={}，ack={}）。",
                        transport.source, transport.destination, tcp.seq, tcp.ack
                    ),
                );
            }
        }

        // 4. L7 Transactions & Diagnostics (TLS Handshake / Fatal Alert & HTTP/1.x)
        if let Some(l7_summary) = &l7 {
            match l7_summary.protocol {
                L7Protocol::Tls => {
                    let is_handshake_or_alert = l7_summary.summary.contains("ClientHello")
                        || l7_summary.summary.contains("ServerHello")
                        || l7_summary.summary.contains("HelloRetryRequest")
                        || l7_summary.summary.contains("Alert");
                    let detailed = if is_handshake_or_alert {
                        transport_payload.and_then(|tp| {
                            inspect_l7(
                                tp.is_tcp,
                                tp.src_port,
                                tp.dst_port,
                                tp.payload,
                                tp.payload_offset,
                            )
                        })
                    } else {
                        None
                    };
                    if is_handshake_or_alert {
                        let primary = match &l7_summary.host_or_sni {
                            Some(sni) => format!("TLS · {sni}"),
                            None => format!("TLS · {}", l7_summary.summary),
                        };
                        let message = l7_summary.summary.trim_end_matches(" (truncated)");
                        let truncated = message != l7_summary.summary
                            || transport_payload.is_some_and(|tp| {
                                tp.payload.get(3..5).is_some_and(|length| {
                                    usize::from(u16::from_be_bytes([length[0], length[1]])) + 5
                                        > tp.payload.len()
                                })
                            });
                        let mut detail_lines = vec![
                            format!("{} → {}", transport.source, transport.destination),
                            message.to_owned(),
                        ];
                        let mut version = None;
                        let mut version_label = "记录层版本";
                        if let Some(l7_layer) = &detailed {
                            for field in &l7_layer.fields {
                                match field.name.as_str() {
                                    "服务端选择 (Selected Version)" => {
                                        version = Some(field.value.as_str());
                                        version_label = "协商版本";
                                    }
                                    "记录层版本 (Record Version)" if version.is_none() => {
                                        version = Some(field.value.as_str())
                                    }
                                    "TLS SNI"
                                    | "TLS ALPN"
                                    | "TLS Selected Cipher Suite"
                                    | "客户端提供 (Supported Versions)"
                                    | "TLS Alert Level"
                                    | "TLS Alert Description" => {
                                        detail_lines
                                            .push(format!("{}  {}", field.name, field.value));
                                    }
                                    _ => {}
                                }
                            }
                        }
                        let mut hints = vec![message.to_owned()];
                        if let Some(version) = version {
                            hints.push(format!("{version_label} {version}"));
                        }
                        if truncated {
                            hints.push("记录或握手内容不完整".into());
                        }
                        detail_lines.extend(hints.iter().skip(1).cloned());
                        self.transactions
                            .push(TransactionEvent::L7(L7TransactionEvent {
                                focus: id,
                                offset: 0,
                                kind: "TLS",
                                object: l7_summary
                                    .host_or_sni
                                    .clone()
                                    .unwrap_or_else(|| message.to_owned()),
                                primary,
                                status: hints.join(" · "),
                                rtt_ns: None,
                                secondary_summary: hints.join(" · "),
                                detail: detail_lines.join("\n"),
                                evidence: vec![(id, "TLS 握手/告警")],
                            }));
                    }
                    let is_fatal_alert = l7_summary.summary.contains("Alert Fatal")
                        || detailed.as_ref().is_some_and(|l7_layer| {
                            l7_layer.fields.iter().any(|f| {
                                f.name == "TLS Alert Level" && f.value.starts_with("Fatal")
                            })
                        });
                    if is_fatal_alert {
                        self.push_diagnostic(
                            id,
                            "TLS 致命告警",
                            DiagnosticSeverity::Anomaly,
                            format!(
                                "{} → {} 触发 {}。",
                                transport.source, transport.destination, l7_summary.summary
                            ),
                        );
                    }
                }
                _ => {}
            }
        }

        // 5. DNS transaction tracking
        for result in self.dns.observe_packet(
            transport,
            dns_payload,
            id,
            packet.section,
            interface,
            timestamp,
        ) {
            let mut evidence = vec![(result.response, "响应")];
            evidence.extend(result.requests.into_iter().map(|frame| (frame, "请求候选")));
            self.transactions.push(TransactionEvent::Dns(DnsEvent {
                key: result.key,
                focus: result.response,
                status: Some(result.status),
                rcode: Some(result.rcode),
                rtt_ns: result.rtt_ns,
                answers: result.answers,
                evidence,
            }));
        }
    }

    fn finish(
        mut self,
        scope: &Arc<Scope>,
        timestamp_at: impl Fn(usize) -> Result<Option<i128>, String>,
    ) -> Pages {
        for (key, id) in self.dns.pending_requests() {
            self.transactions.push(TransactionEvent::Dns(DnsEvent {
                key: key.clone(),
                focus: id,
                status: None,
                rcode: None,
                rtt_ns: None,
                answers: Vec::new(),
                evidence: vec![(id, "请求")],
            }));
        }
        for (key, (req_id, _)) in std::mem::take(&mut self.pending_icmp) {
            self.transactions
                .push(TransactionEvent::Icmp(IcmpEchoEvent {
                    key,
                    focus: req_id,
                    rtt_ns: None,
                    status: "无应答",
                    evidence: vec![(req_id, "Echo 请求")],
                }));
        }

        // Emit handshake diagnostics per tracked SYN attempt: classify RST-refused
        // handshakes separately from genuinely unanswered SYNs.
        for (key, flow) in &self.connections {
            for (&attempt_key, attempt) in &flow.handshake_attempts {
                let (initiator, responder) = if attempt_key.initiator_forward {
                    (key.a, key.b)
                } else {
                    (key.b, key.a)
                };
                match attempt.outcome {
                    HandshakeOutcome::Pending => {
                        self.diagnostics.push(Diagnostic {
                            id: attempt.first_syn_frame,
                            label: "TCP 未响应 SYN",
                            severity: DiagnosticSeverity::InsufficientEvidence,
                            detail: format!(
                                "{} → {}（接口 {}，ISN {}）发送了 SYN，但在已检查报文中未观察到 SYN-ACK 或 RST 应答。",
                                initiator, responder, key.interface, attempt_key.isn
                            ),
                            evidence: vec![(attempt.first_syn_frame, "SYN 请求")],
                        });
                    }
                    HandshakeOutcome::Refused { rst_frame } => {
                        self.diagnostics.push(Diagnostic {
                            id: rst_frame,
                            label: "TCP 握手被拒绝 (SYN→RST)",
                            severity: DiagnosticSeverity::Anomaly,
                            detail: format!(
                                "{} → {}（接口 {}，ISN {}）发送的 SYN 收到对端 RST 拒绝。",
                                initiator, responder, key.interface, attempt_key.isn,
                            ),
                            evidence: vec![
                                (attempt.first_syn_frame, "SYN 请求"),
                                (rst_frame, "RST 拒绝"),
                            ],
                        });
                    }
                    HandshakeOutcome::SynAckReceived { .. } | HandshakeOutcome::Established => {}
                }
            }
        }

        let connections = self
            .connections
            .into_iter()
            .map(|(key, flow)| {
                let rtt_ms = flow.handshake_rtt_ms();
                let mut secondary = format!("{} · 接口 {}", key.protocol.label(), key.interface);
                if let Some(stack)=key.vlan.filter(|v|!v.is_empty()){
                    secondary.push_str(&format!(" · VLAN {stack}"));
                }
                if let Some(host) = &flow.host_or_sni {
                    secondary.push_str(&format!(" · {host}"));
                }
                secondary.push_str(&format!(
                    " · A → B {} · B → A {}",
                    inspector_stream::format_byte_size(flow.forward_bytes),
                    inspector_stream::format_byte_size(flow.reverse_bytes)
                ));
                if let Some(rtt_ms) = rtt_ms {
                    secondary.push_str(&format!(" · 三次握手 {rtt_ms:.2} ms"));
                }
                if flow.retransmits > 0 {
                    secondary.push_str(&format!(" · 重传 {}", flow.retransmits));
                }
                if flow.rst_count > 0 {
                    secondary.push_str(&format!(" · RST {}", flow.rst_count));
                }

                let mut detail = format!(
                    "A  {}\nB  {}\nA → B  {}   B → A  {}   同一端点  {}\n流量  A → B {} · B → A {}（共 {}）",
                    key.a,
                    key.b,
                    flow.forward,
                    flow.reverse,
                    flow.same_endpoint,
                    inspector_stream::format_byte_size(flow.forward_bytes),
                    inspector_stream::format_byte_size(flow.reverse_bytes),
                    inspector_stream::format_byte_size(flow.total_bytes()),
                );
                if let Some(host) = &flow.host_or_sni {
                    detail.push_str(&format!("\n主机 / 域名  {host}"));
                }
                if flow.syn_rtt_ns.is_some() || flow.ack_rtt_ns.is_some() {
                    let mut rtt_parts = Vec::new();
                    if let Some(ns) = flow.syn_rtt_ns {
                        rtt_parts.push(format!("SYN→SYN-ACK {:.2} ms", ns as f64 / 1_000_000.0));
                    }
                    if let Some(ns) = flow.ack_rtt_ns {
                        rtt_parts.push(format!("SYN-ACK→ACK {:.2} ms", ns as f64 / 1_000_000.0));
                    }
                    detail.push_str(&format!("\nTCP 握手各阶段耗时  {}", rtt_parts.join(" · ")));
                }
                if flow.retransmits > 0 || flow.rst_count > 0 || flow.zero_window_count > 0 {
                    detail.push_str(&format!(
                        "\nTCP 异常  重传 {} · RST {} · 零窗口 {}",
                        flow.retransmits, flow.rst_count, flow.zero_window_count
                    ));
                }
                if key.protocol.label() == "TCP" {
                    detail.push_str("\n端口复用可能包含多次 TCP 连接。");
                }
                row_with_stream(
                    scope,
                    AnalysisMode::Connections,
                    ObjectId::Flow(key),
                    format!("{} ↔ {}", key.a, key.b),
                    secondary,
                    detail,
                    flow.group.count,
                    flow.group.evidence,
                    flow.stream_frames,
                )
                .with_presentation(RowPresentation::Connection {
                    host_or_sni: flow.host_or_sni,
                    l7_protocol: flow.l7_protocol,
                    bytes: [flow.forward_bytes, flow.reverse_bytes, flow.same_endpoint_bytes],
                    rtt_ms,
                    anomalies: [flow.retransmits, flow.rst_count, flow.zero_window_count],
                })
            })
            .collect();

        let unknown = self.processes.remove_entry(&None);
        let processes = self
            .processes
            .into_iter()
            .chain(unknown)
            .map(|(key, group)| {
                let (title, kind) = key.as_ref().map_or_else(
                    || ("归属未知".to_owned(), "捕获记录没有进程标识"),
                    |key| {
                        (
                            app_key_name(key),
                            match group.process_roles {
                                1 => "捕获记录的进程",
                                2 => "捕获记录的有效进程",
                                _ => "捕获记录的进程及有效进程",
                            },
                        )
                    },
                );
                row(
                    scope,
                    AnalysisMode::Processes,
                    ObjectId::Process(key),
                    title,
                    kind.into(),
                    kind.into(),
                    group.count,
                    group.evidence,
                )
            })
            .collect();

        self.transactions.sort_by_key(TransactionEvent::focus);
        self.diagnostics.sort_by_key(|d| d.id);
        let mut diagnostics: Vec<_> = self
            .diagnostics
            .into_iter()
            .map(|event| {
                let count = event.evidence.len().max(1);
                row(
                    scope,
                    AnalysisMode::Diagnostics,
                    ObjectId::Diagnostic(event.id, event.label, 0),
                    event.label.into(),
                    format!("报文 #{}", event.id + 1),
                    event.detail,
                    count,
                    event.evidence,
                )
                .with_presentation(RowPresentation::Diagnostic {
                    severity: event.severity,
                    context: None,
                })
            })
            .collect();

        let mut dns_ordinals = BTreeMap::<usize, usize>::new();
        let transactions = self
            .transactions
            .into_iter()
            .map(|event| match event {
                TransactionEvent::Dns(event) => {
                    let ordinal = dns_ordinals.entry(event.focus).or_default();
                    let message_index = *ordinal;
                    *ordinal += 1;
                    let status = dns_label(event.status);
                    let question = if event.key.name.is_empty() {
                        "."
                    } else {
                        event.key.name.as_str()
                    };
                    let title = format!("DNS · {question}");
                    let qtype_s = format_qtype(event.key.qtype);
                    let qclass_s = format_qclass(event.key.qclass);
                    let timestamp = timestamp_at(event.focus);
                    let frame = event.focus + 1;
                    let display_clock = |digits, date| match &timestamp {
                        Ok(value) => crate::capture_clock::format_local(*value, digits, date)
                            .unwrap_or_else(|| "时间未知".into()),
                        Err(_) => "时间读取失败".into(),
                    };
                    let clock = display_clock(0, false);
                    let exact_clock = display_clock(9, true);

                    let mut secondary = format!("{clock} · #{frame} · {qtype_s}");
                    if let Some(rcode) = event.rcode {
                        secondary.push_str(&format!(" · {}", rcode_name(rcode)));
                    }
                    if let Some(rtt_ns) = event.rtt_ns {
                        secondary.push_str(&format!(" · {:.2} ms", rtt_ns as f64 / 1_000_000.0));
                    }
                    if !event.answers.is_empty() {
                        let shown_ans = event.answers.iter().take(2).cloned().collect::<Vec<_>>().join(", ");
                        let extra = if event.answers.len() > 2 {
                            format!(" (+{})", event.answers.len() - 2)
                        } else {
                            String::new()
                        };
                        secondary.push_str(&format!(" · → {shown_ans}{extra}"));
                    }
                    secondary.push_str(&format!(" · {status}"));

                    let mut detail = format!(
                        "{} → {} · {}\n捕获时间 {exact_clock}\n事务 ID 0x{:04X} · 类型 {qtype_s} ({}) · 类别 {qclass_s} ({})",
                        event.key.client,
                        event.key.server,
                        event.key.transport,
                        event.key.id,
                        event.key.qtype,
                        event.key.qclass,
                    );
                    if let Some(rcode) = event.rcode {
                        detail.push_str(&format!("\n响应码 {} ({rcode})", rcode_name(rcode)));
                        if let Some(rtt_ns) = event.rtt_ns {
                            detail.push_str(&format!(" · RTT {:.2} ms", rtt_ns as f64 / 1_000_000.0));
                        }
                    }
                    if !event.answers.is_empty() {
                        detail.push_str(&format!("\n解析结果  {}", event.answers.join(", ")));
                    }
                    detail.push_str(&format!(
                        "\n采集段 {} · 接口 {} · 10 秒候选窗口\n{status}。结果限于已检查报文。",
                        event.key.section, event.key.interface
                    ));

                    let count = event.evidence.len();
                    if event.status != Some(DnsStatus::Unique) {
                        diagnostics.push(row(
                            scope,
                            AnalysisMode::Diagnostics,
                            ObjectId::Diagnostic(event.focus, status, message_index),
                            status.into(),
                            format!("{clock} · #{frame} · {title}"),
                            detail.clone(),
                            count,
                            event.evidence.clone(),
                        ).with_presentation(RowPresentation::Diagnostic {
                            severity: DiagnosticSeverity::InsufficientEvidence,
                            context: Some(format!("{clock} · {title}")),
                        }));
                    }
                    if let Some(rcode) = event.rcode.filter(|&r| r != 0) {
                        let rc = rcode_name(rcode);
                        diagnostics.push(row(
                            scope,
                            AnalysisMode::Diagnostics,
                            ObjectId::Diagnostic(event.focus, "DNS 错误响应", message_index),
                            format!("DNS 错误 ({rc})"),
                            format!("{clock} · #{frame} · {question} ({qtype_s})"),
                            detail.clone(),
                            count,
                            event.evidence.clone(),
                        ).with_presentation(RowPresentation::Diagnostic {
                            severity: DiagnosticSeverity::Anomaly,
                            context: Some(format!("{clock} · {question} ({qtype_s})")),
                        }));
                    }
                    let object = format!("{question} · {qtype_s}");
                    row(
                        scope,
                        AnalysisMode::Transactions,
                        ObjectId::Transaction(event.focus, "DNS", message_index),
                        title,
                        secondary,
                        detail,
                        count,
                        event.evidence,
                    )
                    .with_presentation(RowPresentation::Transaction {
                        protocol: "DNS",
                        object,
                        status: status.into(),
                        rcode: event.rcode,
                        rtt_ns: event.rtt_ns,
                    })
                }
                TransactionEvent::Icmp(event) => {
                    let proto = if event.key.is_v6 { "ICMPv6" } else { "ICMP" };
                    let title = format!(
                        "{proto} Ping · {} ↔ {} · seq={}",
                        event.key.client, event.key.server, event.key.seq
                    );
                    let timestamp = timestamp_at(event.focus);
                    let frame = event.focus + 1;
                    let display_clock = |digits, date| match &timestamp {
                        Ok(value) => crate::capture_clock::format_local(*value, digits, date)
                            .unwrap_or_else(|| "时间未知".into()),
                        Err(_) => "时间读取失败".into(),
                    };
                    let clock = display_clock(0, false);
                    let exact_clock = display_clock(9, true);
                    let rtt_text = match event.rtt_ns {
                        Some(ns) => format!("RTT {:.2} ms", ns as f64 / 1_000_000.0),
                        None => event.status.to_owned(),
                    };
                    let secondary = format!(
                        "{clock} · #{frame} · id=0x{:04X} · {rtt_text}",
                        event.key.id
                    );
                    let vlan_note = format_vlan_scope(&event.key.vlans);
                    let detail = format!(
                        "{} ↔ {}\n捕获时间 {exact_clock}\n协议 {proto} Echo · ID 0x{:04X} ({}) · Seq {}\n状态 {rtt_text}\n采集段 {} · 接口 {}{}。结果限于已检查报文。",
                        event.key.client,
                        event.key.server,
                        event.key.id,
                        event.key.id,
                        event.key.seq,
                        event.key.section,
                        event.key.interface,
                        vlan_note,
                    );
                    let count = event.evidence.len();
                    let object = format!("{} ↔ {} · seq={}", event.key.client, event.key.server, event.key.seq);
                    row(
                        scope,
                        AnalysisMode::Transactions,
                        ObjectId::Transaction(event.focus, proto, 0),
                        title,
                        secondary,
                        detail,
                        count,
                        event.evidence,
                    )
                    .with_presentation(RowPresentation::Transaction {
                        protocol: proto,
                        object,
                        status: if event.status == "无应答" { "本范围未见应答" } else { event.status }.into(),
                        rcode: None,
                        rtt_ns: event.rtt_ns,
                    })
                }
                TransactionEvent::L7(event) => {
                    let timestamp = timestamp_at(event.focus);
                    let frame = event.focus + 1;
                    let display_clock = |digits, date| match &timestamp {
                        Ok(value) => crate::capture_clock::format_local(*value, digits, date)
                            .unwrap_or_else(|| "时间未知".into()),
                        Err(_) => "时间读取失败".into(),
                    };
                    let clock = display_clock(0, false);
                    let exact_clock = display_clock(9, true);
                    let secondary = if event.kind == "HTTP" {
                        format!("{clock} · {}", event.secondary_summary)
                    } else {
                        format!("{clock} · #{frame} · {}", event.secondary_summary)
                    };
                    let detail = format!(
                        "捕获时间 {exact_clock}\n{}",
                        event.detail
                    );
                    let count = event.evidence.len();
                    row(
                        scope,
                        AnalysisMode::Transactions,
                        ObjectId::Transaction(event.focus, event.kind, event.offset),
                        event.primary,
                        secondary,
                        detail,
                        count,
                        event.evidence,
                    )
                    .with_presentation(RowPresentation::Transaction {
                        protocol: event.kind,
                        object: event.object,
                        status: event.status,
                        rcode: None,
                        rtt_ns: event.rtt_ns,
                    })
                }
            })
            .collect();

        Pages {
            connections,
            processes,
            transactions,
            diagnostics: diagnostics.into(),
            skipped_raw: self.skipped_raw,
            checksum_sampled: self.checksum_sampled,
        }
    }
}

fn format_vlan_scope(vlans: &[u16]) -> String {
    if vlans.is_empty() {
        String::new()
    } else {
        let joined = vlans
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join("/");
        format!(" · VLAN {joined}")
    }
}

fn format_mac_addr(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn dns_label(status: Option<DnsStatus>) -> &'static str {
    match status {
        Some(DnsStatus::Unique) => "唯一请求候选",
        Some(DnsStatus::Ambiguous) => "多个请求候选",
        Some(DnsStatus::Unmatched) => "无请求候选",
        Some(DnsStatus::MissingResponseTime | DnsStatus::MissingRequestTime) => "时间信息不足",
        Some(DnsStatus::PendingLimit) => "候选数达到上限",
        None => "本范围未见配对响应",
    }
}

#[allow(clippy::too_many_arguments)]
fn row(
    scope: &Arc<Scope>,
    mode: AnalysisMode,
    id: ObjectId,
    primary: String,
    secondary: String,
    detail: String,
    evidence_count: usize,
    evidence: Vec<(usize, &'static str)>,
) -> AnalysisRow {
    row_with_stream(
        scope,
        mode,
        id,
        primary,
        secondary,
        detail,
        evidence_count,
        evidence,
        Vec::new(),
    )
}

#[allow(clippy::too_many_arguments)]
fn row_with_stream(
    scope: &Arc<Scope>,
    mode: AnalysisMode,
    id: ObjectId,
    primary: String,
    secondary: String,
    detail: String,
    evidence_count: usize,
    mut evidence: Vec<(usize, &'static str)>,
    stream_frames: Vec<usize>,
) -> AnalysisRow {
    evidence.truncate(EVIDENCE_LIMIT);
    AnalysisRow {
        primary,
        secondary,
        evidence_count,
        presentation: RowPresentation::Basic,
        payload: Arc::new(AnalysisObject {
            id,
            mode,
            scope: Arc::clone(scope),
            detail,
            evidence,
            stream_frames,
        }),
    }
}

struct Pages {
    connections: Arc<[AnalysisRow]>,
    processes: Arc<[AnalysisRow]>,
    transactions: Arc<[AnalysisRow]>,
    diagnostics: Arc<[AnalysisRow]>,
    skipped_raw: usize,
    checksum_sampled: usize,
}

impl Pages {
    fn rows(&self, mode: AnalysisMode) -> Arc<[AnalysisRow]> {
        match mode {
            AnalysisMode::Packets | AnalysisMode::Topology => Arc::default(),
            AnalysisMode::Connections => Arc::clone(&self.connections),
            AnalysisMode::Processes => Arc::clone(&self.processes),
            AnalysisMode::Transactions => Arc::clone(&self.transactions),
            AnalysisMode::Diagnostics => Arc::clone(&self.diagnostics),
        }
    }
}

struct CompletedPages {
    pages: Pages,
    generation: u64,
    total: usize,
    examined: usize,
    through: Option<usize>,
}

#[derive(Default)]
struct AnalysisCache {
    scope: Option<Arc<Scope>>,
    scan: Option<Scan>,
    updating_notice: crate::swr::DelayedNotice,
    active_scan_started: Option<std::time::Instant>,
    last_scan_duration: Duration,
    pages: Option<Pages>,
    pages_generation: u64,
    total: usize,
    examined: usize,
    through: Option<usize>,
    completed_at: Option<std::time::Instant>,
    completed_total: usize,
    completed_examined: usize,
    completed_through: Option<usize>,
    list_rect: Option<Rect>,
    hover_frozen: bool,
    deferred_pages: Option<CompletedPages>,
}

fn set_analysis_list_rect(ctx: &egui::Context, rect: Option<Rect>) {
    let key = egui::Id::new(CACHE_ID);
    let cache = ctx.data_mut(|data| {
        data.get_temp_mut_or_default::<Arc<std::sync::Mutex<AnalysisCache>>>(key)
            .clone()
    });
    cache.lock().unwrap_or_else(|p| p.into_inner()).list_rect = rect;
}

#[derive(Clone, Default)]
struct FlowStreamCache(
    Option<(u64, TransportFlowKey, Arc<inspector_stream::ReconstructedStream>)>,
);

const CACHE_ID: &str = "local-inspect-workspace-cache";
const OBJECT_ID: &str = "local-inspect-workspace-selection";
const FLOW_STREAM_OPEN_ID: &str = "local-inspect-flow-stream-open";
const FLOW_STREAM_CACHE_ID: &str = "local-inspect-flow-stream-cache";

#[derive(Clone, Default)]
struct SelectionDisplay {
    display_id_offset: u64,
    domain_hint: Option<String>,
}

#[derive(Clone)]
struct AnalysisSelection {
    row: AnalysisRow,
    display: SelectionDisplay,
}

const WIDE_ANALYSIS: f32 = 760.0;
const RESULT_GUTTER: f32 = 14.0;

fn filter_connection_hint(lang: crate::i18n::Language) -> &'static str {
    crate::i18n::t(
        lang,
        "Filter packets by this flow's protocol, bidirectional endpoints, and capture interface",
        "按此连接的协议、双向端点及采集接口筛选报文",
    )
}

#[derive(PartialEq, Eq)]
enum ResultAction {
    Inspect,
    Stream,
    Evidence(usize),
    Filter(TransportFlowKey),
}

fn connection_filter_button(lang: crate::i18n::Language) -> egui::Button<'static> {
    theme::compact_button(crate::i18n::t(lang, "Filter Flow", "仅看此连接"))
}

fn diagnostic_frame_label_localized(
    lang: crate::i18n::Language,
    frame: u64,
    context: Option<&str>,
) -> String {
    let prefix = crate::i18n::t(lang, "Packet", "报文");
    match context {
        Some(context) => format!("{prefix} #{frame} · {context}"),
        None => format!("{prefix} #{frame}"),
    }
}

fn domain_hint<'a>(
    key: TransportFlowKey,
    resolve: &dyn Fn(&str) -> Option<&'a str>,
) -> Option<String> {
    let a = key.a.ip().to_string();
    let b = key.b.ip().to_string();
    let a = resolve(&a).map(str::trim).filter(|name| !name.is_empty());
    let b = resolve(&b).map(str::trim).filter(|name| !name.is_empty());
    match (a, b) {
        (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b) => Some(format!("{a} ↔ {b}")),
        (Some(name), _) | (_, Some(name)) => Some(name.to_owned()),
        (None, None) => None,
    }
}

fn result_columns<const N: usize>(rect: Rect, mut widths: [f32; N], flexible: usize) -> [Rect; N] {
    const GAP: f32 = 8.0;
    const INSET: f32 = 10.0;
    widths[flexible] =
        rect.width() - 2.0 * INSET - GAP * (N - 1) as f32 - widths.iter().sum::<f32>();
    let mut x = rect.left() + INSET;
    widths.map(|width| {
        let column = lane(rect, x, x + width);
        x = column.right() + GAP;
        column
    })
}

#[derive(Clone, Copy, Default)]
struct ConnectionMetrics {
    filter: f32,
    stream: f32,
    handshake: f32,
}

impl ConnectionMetrics {
    fn measure(ui: &Ui, lang: crate::i18n::Language) -> Self {
        let compact = theme::metrics::Size::Compact;
        let filter = crate::i18n::t(lang, "Filter Flow", "仅看此连接");
        let stream = crate::i18n::t(lang, "Follow Stream", "追踪流");
        let title = crate::i18n::t(lang, "Handshake RTT", "三次握手耗时");
        let handshake = ui.fonts(|f| {
            f.layout_no_wrap(title.into(), FontId::proportional(11.0), theme::MUTED)
                .size()
                .x
                .ceil()
                .max(74.0)
        });
        Self {
            filter: compact.button_width(ui, filter) + 2.0,
            stream: compact.button_width(ui, stream) + 2.0,
            handshake: handshake + 2.0,
        }
    }

    fn actions(self) -> f32 {
        self.filter + theme::DENSE_GAP + self.stream
    }
}

fn connection_columns(rect: Rect, metrics: ConnectionMetrics) -> [Rect; 7] {
    // Keep room for two-line endpoints first. On wide windows share extra
    // space across the data columns instead of pushing them against Actions.
    let extra = (rect.width() - 930.0).max(0.0);
    result_columns(
        rect,
        [
            0.0,
            64.0 + extra * 0.11,
            96.0 + extra * 0.14,
            metrics.handshake + extra * 0.09,
            92.0 + extra * 0.14,
            42.0 + extra * 0.07,
            metrics.actions(),
        ],
        0,
    )
}

fn transaction_columns(rect: Rect) -> [Rect; 4] {
    result_columns(rect, [72.0, 0.0, 188.0, 88.0], 1)
}

fn result_heading(ui: &mut Ui, mode: AnalysisMode, width: f32, metrics: ConnectionMetrics) {
    let lang = crate::i18n::current(ui.ctx());
    let (_, rect) = ui.allocate_space(Vec2::new(width, 24.0));
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0, theme::CANVAS);
    line_bottom(&painter, rect);
    let heading = |cell, text, align| {
        theme::line(
            &painter,
            cell,
            text,
            FontId::proportional(11.0),
            theme::MUTED,
            align,
        );
    };
    match mode {
        AnalysisMode::Connections => {
            let cols = if lang.is_en() {
                [
                    "Endpoints",
                    "Protocol",
                    "Traffic",
                    "Handshake RTT",
                    "Anomalies",
                    "Frames",
                    "Actions",
                ]
            } else {
                [
                    "端点",
                    "协议",
                    "双向流量",
                    "三次握手耗时",
                    "异常",
                    "帧数",
                    "操作",
                ]
            };
            for (index, (cell, text)) in connection_columns(rect, metrics)
                .into_iter()
                .zip(cols)
                .enumerate()
            {
                heading(
                    cell,
                    text,
                    if matches!(index, 2 | 3 | 5) {
                        Align::Max
                    } else {
                        Align::Min
                    },
                );
                if index == 2 {
                    ui.interact(cell, ui.id().with("traffic-legend"), Sense::hover())
                        .on_hover_ui(|ui| {
                            ui.colored_label(
                                theme::ACCENT,
                                crate::i18n::t(
                                    lang,
                                    "A → B (left to right)",
                                    "A → B（端点从左到右）",
                                ),
                            );
                            ui.colored_label(
                                theme::ACTIVE,
                                crate::i18n::t(
                                    lang,
                                    "B → A (right to left)",
                                    "B → A（端点从右到左）",
                                ),
                            );
                        });
                }
            }
        }
        AnalysisMode::Transactions => {
            let cols = if lang.is_en() {
                ["Protocol", "Target", "Status", "Latency"]
            } else {
                ["协议", "对象", "状态", "耗时"]
            };
            for (index, (cell, text)) in transaction_columns(rect).into_iter().zip(cols).enumerate()
            {
                heading(cell, text, if index == 3 { Align::Max } else { Align::Min });
            }
        }
        _ => {}
    }
}

fn result_lines(rect: Rect) -> (Rect, Rect) {
    let middle = rect.center().y;
    (
        Rect::from_min_max(rect.min, Pos2::new(rect.right(), middle)),
        Rect::from_min_max(Pos2::new(rect.left(), middle), rect.max),
    )
}

fn result_number(painter: &egui::Painter, cell: Rect, text: &str) {
    theme::line(
        painter,
        cell,
        text,
        theme::numeric(12.0),
        theme::INK,
        Align::Max,
    );
}

fn traffic_cell(painter: &egui::Painter, cell: Rect, bytes: [u64; 3]) {
    let [forward, reverse, same] = bytes;
    let total = forward.saturating_add(reverse).saturating_add(same);
    let (top, bottom) = result_lines(cell);
    result_number(painter, top, &inspector_stream::format_byte_size(total));
    let bar = Rect::from_center_size(
        bottom.center() + Vec2::new(0.0, -2.0),
        Vec2::new(cell.width(), 5.0),
    );
    painter.rect_filled(bar, 2.5, theme::SUBTLE_BORDER);
    let directional = forward.saturating_add(reverse);
    if directional != 0 {
        let split = egui::lerp(bar.x_range(), (forward as f64 / directional as f64) as f32);
        painter.rect_filled(bar, 2.5, theme::ACTIVE);
        painter
            .with_clip_rect(lane(bar, bar.left(), split))
            .rect_filled(bar, 2.5, theme::ACCENT);
    }
}

fn show_result_row(
    ui: &mut Ui,
    row: &AnalysisRow,
    ordinal: usize,
    selected: bool,
    size: Vec2,
    wide: bool,
    display: &SelectionDisplay,
    metrics: ConnectionMetrics,
) -> Option<ResultAction> {
    let lang = crate::i18n::current(ui.ctx());
    let (_, rect) = ui.allocate_space(size);
    let painter = ui.painter_at(rect);
    let stream_button = rect.width() >= 324.0_f32.max(metrics.actions() + 120.0);
    let action_width = if stream_button { metrics.actions() } else { 27.0 };
    let action_cell = if wide {
        connection_columns(rect, metrics)[6]
    } else {
        lane(
            rect,
            (rect.right() - action_width - 4.0).max(rect.left()),
            rect.right() - 4.0,
        )
    };
    let paired_http = matches!(row.payload.id, ObjectId::Transaction(_, "HTTP", _))
        && row.payload.evidence.len() == 2;
    let link_cells = paired_http.then(|| {
        if wide {
            result_lines(transaction_columns(rect)[2]).1
        } else {
            let lower = result_lines(rect).1;
            lane(lower, lower.center().x, lower.right() - 5.0)
        }
    });
    let main = if row.is_flow() {
        lane(rect, rect.left(), action_cell.left())
    } else if paired_http && !wide {
        result_lines(rect).0
    } else {
        rect
    };
    // Virtual slots are reused. A press must never follow a new object into
    // the same slot when a page arrives between pointer-down and pointer-up.
    let row_id = ui.make_persistent_id((
        "analysis-result",
        row.payload.scope.generation,
        ordinal,
        &row.payload.id,
    ));
    let response = ui.interact(main, row_id, Sense::click());
    if selected || response.hovered() || response.has_focus() || ordinal % 2 == 1 {
        let row_bg = rect.shrink2(Vec2::new(2.0, 1.0));
        let (fill, radius) = if selected {
            (theme::SELECTION, 5.0)
        } else if response.hovered() || response.has_focus() {
            (theme::ROLL_OVER, 5.0)
        } else {
            (theme::CANVAS.lerp_to_gamma(theme::PAPER, 0.42), 3.0)
        };
        painter.rect_filled(row_bg, radius, fill);
        if selected {
            let accent = Rect::from_min_max(
                Pos2::new(row_bg.left(), row_bg.top() + 4.0),
                Pos2::new(row_bg.left() + 3.0, row_bg.bottom() - 4.0),
            );
            painter.rect_filled(accent, 1.5, theme::ACCENT);
        }
    }
    if response.has_focus() {
        theme::focus(&painter, main.shrink(2.0));
    }
    let inset = rect.shrink2(Vec2::new(10.0, 0.0));
    let (top, bottom) = result_lines(inset);
    let mut action = response.clicked().then_some(ResultAction::Inspect);
    if action.is_some() {
        response.request_focus();
    }
    let hover = match (&row.payload.id, &row.presentation) {
        (
            ObjectId::Flow(key),
            RowPresentation::Connection {
                host_or_sni,
                l7_protocol,
                bytes,
                rtt_ms,
                anomalies,
            },
        ) => {
            let host = host_or_sni.as_deref();
            let domain = display.domain_hint.as_deref();
            let title = host.or(domain).unwrap_or(&row.primary);
            let protocol = l7_protocol.map_or_else(
                || key.protocol.label().into(),
                |protocol| format!("{} / {}", key.protocol.label(), protocol.label()),
            );
            let time = rtt_ms.map_or_else(|| "—".into(), |ms| format!("{ms:.2} ms"));
            let [retransmits, resets, zero_window] = *anomalies;
            let counts = [
                (crate::i18n::t(lang, "Retrans", "重传"), retransmits),
                ("RST", resets),
                (crate::i18n::t(lang, "Zero Window", "零窗口"), zero_window),
            ]
            .into_iter()
            .filter(|&(_, n)| n > 0)
            .map(|(kind, n)| format!("{kind} {n}"))
            .collect::<Vec<_>>();
            let events = if counts.is_empty() {
                "—".into()
            } else {
                counts.join(" · ")
            };
            if wide {
                let [endpoints, proto, traffic, timing, anomaly, frames, _] =
                    connection_columns(rect, metrics);
                if host.is_some() || domain.is_some() {
                    let (top, bottom) = result_lines(endpoints);
                    label(&painter, top, title, 13.5, theme::INK);
                    label(&painter, bottom, &row.primary, 11.5, theme::MUTED);
                } else {
                    label(&painter, endpoints, title, 13.0, theme::INK);
                }
                label(&painter, proto, &protocol, 12.0, theme::ACCENT);
                traffic_cell(&painter, traffic, *bytes);
                result_number(&painter, timing, &time);
                let (top, bottom) = result_lines(anomaly);
                if counts.len() == 3 {
                    label(&painter, top, &counts[..2].join(" · "), 11.5, theme::ALERT);
                    label(&painter, bottom, &counts[2], 11.5, theme::ALERT);
                } else {
                    label(
                        &painter,
                        anomaly,
                        &events,
                        11.5,
                        if counts.is_empty() {
                            theme::MUTED
                        } else {
                            theme::ALERT
                        },
                    );
                }
                result_number(
                    &painter,
                    frames,
                    &theme::grouped_u64(row.evidence_count as u64),
                );
            } else {
                let divider = if top.width() >= 180.0 {
                    top.right() - 58.0
                } else {
                    top.right()
                };
                label(
                    &painter,
                    lane(top, top.left(), divider - 4.0),
                    title,
                    13.5,
                    theme::INK,
                );
                let frame_count_text = if lang.is_en() {
                    format!("{} frames", row.evidence_count)
                } else {
                    format!("{} 帧", row.evidence_count)
                };
                theme::line(
                    &painter,
                    lane(top, divider, top.right()),
                    &frame_count_text,
                    FontId::proportional(11.5),
                    theme::MUTED,
                    Align::Max,
                );
                let summary = if title == row.primary {
                    let total = bytes.iter().copied().fold(0, u64::saturating_add);
                    if lang.is_en() {
                        format!(
                            "{protocol} · {} · Handshake {time} · {events}",
                            inspector_stream::format_byte_size(total)
                        )
                    } else {
                        format!(
                            "{protocol} · {} · 握手 {time} · {events}",
                            inspector_stream::format_byte_size(total)
                        )
                    }
                } else {
                    format!("{} · {protocol}", row.primary)
                };
                label(
                    &painter,
                    lane(
                        bottom,
                        bottom.left(),
                        (action_cell.left() - 5.0).max(bottom.left()),
                    ),
                    &summary,
                    11.5,
                    theme::MUTED,
                );
            }
            let button_line = if wide {
                action_cell
            } else {
                result_lines(action_cell).1
            };
            let button = |width, x| {
                Rect::from_center_size(
                    Pos2::new(
                        x + width * 0.5,
                        button_line.center().y.min(rect.bottom() - theme::COMPACT_HEIGHT / 2.0),
                    ),
                    Vec2::new(width, theme::COMPACT_HEIGHT),
                )
            };
            if stream_button {
                // ui.put advances its parent to the bottom of the last button.
                // Isolate the two actions so show_rows keeps its full 44 pt stride.
                let mut actions = ui.new_child(
                    egui::UiBuilder::new()
                        .id_salt(("flow-row-actions", row_id))
                        .max_rect(action_cell),
                );
                actions.set_clip_rect(ui.clip_rect().intersect(action_cell));
                theme::controls::compact_row(&mut actions);
                let ui = &mut actions;
                let filter_w = metrics.filter;
                let stream_offset = filter_w + theme::DENSE_GAP;
                let stream_w = metrics.stream;
                if ui
                    .put(
                        button(filter_w, button_line.left()),
                        connection_filter_button(lang),
                    )
                    .on_hover_text(filter_connection_hint(lang))
                    .clicked()
                {
                    action = Some(ResultAction::Filter(*key));
                }
                if ui
                    .put(
                        button(stream_w, button_line.left() + stream_offset),
                        theme::compact_button(crate::i18n::t(lang, "Follow Stream", "追踪流")),
                    )
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Follow bidirectional payload stream for this flow",
                        "追踪此连接的双向载荷流",
                    ))
                    .clicked()
                {
                    action = Some(ResultAction::Stream);
                }
            } else {
                let rect = button(25.0, button_line.left());
                let mut menu_ui = ui.new_child(
                    egui::UiBuilder::new()
                        .id_salt(("connection-actions", row_id))
                        .max_rect(rect),
                );
                egui::menu::menu_custom_button(&mut menu_ui, theme::compact_button("⋯"), |ui| {
                    if ui
                        .add(theme::controls::menu_item(crate::i18n::t(
                            lang,
                            "Filter Flow",
                            "仅看此连接",
                        )))
                        .clicked()
                    {
                        action = Some(ResultAction::Filter(*key));
                        ui.close_menu();
                    }
                    if ui
                        .add(theme::controls::menu_item(crate::i18n::t(
                            lang,
                            "Follow Stream",
                            "追踪流",
                        )))
                        .clicked()
                    {
                        action = Some(ResultAction::Stream);
                        ui.close_menu();
                    }
                })
                .response
                .on_hover_text(crate::i18n::t(lang, "Connection actions", "连接操作"));
            }
            let a_to_b = inspector_stream::format_byte_size(bytes[0]);
            let b_to_a = inspector_stream::format_byte_size(bytes[1]);
            let local = inspector_stream::format_byte_size(bytes[2]);
            if lang.is_en() {
                let name = host
                    .map(|host| format!("Host / Domain  {host}\n"))
                    .or_else(|| domain.map(|host| format!("Domain hint  {host}\n")))
                    .unwrap_or_default();
                format!("{name}{}\n{protocol} · Interface {} · {} frames\nA → B {a_to_b} · B → A {b_to_a} · Same endpoint {local}\nHandshake RTT {time} · Anomalies {events}", row.primary, key.interface, row.evidence_count)
            } else {
                let name = host
                    .map(|host| format!("主机 / 域名  {host}\n"))
                    .or_else(|| domain.map(|host| format!("域名提示  {host}\n")))
                    .unwrap_or_default();
                format!("{name}{}\n{protocol} · 接口 {} · {} 帧\nA → B {a_to_b} · B → A {b_to_a} · 同一端点 {local}\n三次握手耗时 {time} · 异常 {events}", row.primary, key.interface, row.evidence_count)
            }
        }
        (
            ObjectId::Transaction(frame, _, _),
            RowPresentation::Transaction {
                protocol,
                object,
                status,
                rcode,
                rtt_ns,
            },
        ) => {
            let time = rtt_ns.map_or_else(
                || "—".into(),
                |ns| format!("{:.2} ms", ns as f64 / 1_000_000.0),
            );
            let code = rcode.map(|code| {
                if lang.is_en() {
                    format!("Code {}", rcode_name(code))
                } else {
                    format!("响应码 {}", rcode_name(code))
                }
            });
            let first_byte_label = crate::i18n::t(lang, "TTFB", HTTP_FIRST_BYTE_LABEL);
            if wide {
                let [proto, target, state, elapsed] = transaction_columns(rect);
                label(&painter, proto, protocol, 12.0, theme::ACCENT);
                label(
                    &painter,
                    target,
                    if paired_http { &row.primary } else { object },
                    13.0,
                    theme::INK,
                );
                if let Some(code) = &code {
                    let (top, bottom) = result_lines(state);
                    label(&painter, top, status, 12.0, theme::INK);
                    label(&painter, bottom, code, 11.5, theme::MUTED);
                } else {
                    let target = if paired_http {
                        result_lines(state).0
                    } else {
                        state
                    };
                    label(&painter, target, status, 12.0, theme::INK);
                }
                if paired_http {
                    let (top, bottom) = result_lines(elapsed);
                    result_number(&painter, top, &time);
                    theme::line(
                        &painter,
                        bottom,
                        first_byte_label,
                        FontId::proportional(10.0),
                        theme::MUTED,
                        Align::Max,
                    );
                } else {
                    result_number(&painter, elapsed, &time);
                }
            } else {
                label(&painter, top, &row.primary, 13.5, theme::INK);
                let (bottom, caption) = if let Some(links) = link_cells {
                    (
                        lane(bottom, bottom.left(), links.left() - 4.0),
                        first_byte_label.to_owned(),
                    )
                } else {
                    let response_code = code
                        .as_deref()
                        .map_or_else(String::new, |code| format!(" · {code}"));
                    (bottom, format!("{status}{response_code} · {time}"))
                };
                label(&painter, bottom, &caption, 11.5, theme::MUTED);
            }
            if let Some(links) = link_cells {
                for (index, &(id, role)) in row.payload.evidence.iter().enumerate() {
                    let width = links.width() * 0.5;
                    let cell = Rect::from_min_size(
                        links.min + Vec2::new(index as f32 * width, 0.0),
                        Vec2::new(width - 2.0, links.height()),
                    );
                    let number = display_frame_number(id, display.display_id_offset);
                    let mut cell_ui = clipped_child(ui, "http-result-frame", cell);
                    cell_ui.push_id((row_id, index, id), |ui| {
                        if ui
                            .add(
                                egui::Label::new(
                                    egui::RichText::new(format!("#{number}"))
                                        .small()
                                        .color(theme::ACCENT),
                                )
                                .truncate()
                                .sense(Sense::click()),
                            )
                            .on_hover_text(format!("{role} #{number}"))
                            .clicked()
                        {
                            action = Some(ResultAction::Evidence(id));
                        }
                    });
                }
            }
            let packet_word = crate::i18n::t(lang, "Packet", "报文");
            format!(
                "{protocol} · {object}\n{status}{} · {time} · {packet_word} #{}",
                code.map_or_else(String::new, |code| format!(" · {code}")),
                display_frame_number(*frame, display.display_id_offset)
            )
        }
        (ObjectId::Diagnostic(frame, ..), RowPresentation::Diagnostic { severity, context }) => {
            let (badge, ink) = severity.badge_localized(lang);
            let text = painter.layout_no_wrap(badge.to_owned(), FontId::proportional(11.0), ink);
            let pill = Rect::from_center_size(
                Pos2::new(top.left() + text.size().x * 0.5 + 6.0, top.center().y),
                Vec2::new(text.size().x + 12.0, 17.0),
            );
            painter.rect(
                pill,
                5.0,
                theme::with_alpha(ink, 24),
                Stroke::new(0.75_f32, theme::with_alpha(ink, 52)),
                egui::StrokeKind::Inside,
            );
            label(
                &painter,
                pill.shrink2(Vec2::new(6.0, 0.0)),
                badge,
                11.0,
                ink,
            );
            label(
                &painter,
                lane(top, (pill.right() + 8.0).min(top.right()), top.right()),
                &row.primary,
                13.0,
                theme::INK,
            );
            let frame = diagnostic_frame_label_localized(
                lang,
                display_frame_number(*frame, display.display_id_offset),
                context.as_deref(),
            );
            label(&painter, bottom, &frame, 11.5, theme::MUTED);
            format!("{badge} · {}\n{frame}", row.primary)
        }
        _ => {
            label(&painter, top, &row.primary, 13.5, theme::INK);
            label(&painter, bottom, &row.secondary, 11.5, theme::MUTED);
            format!("{}\n{}", row.primary, row.secondary)
        }
    };
    response
        .widget_info(|| WidgetInfo::selected(WidgetType::SelectableLabel, true, selected, &hover));
    response.context_menu(|ui| {
        if ui
            .add(theme::controls::menu_item(crate::i18n::t(
                lang,
                "Copy Summary",
                "复制对象摘要",
            )))
            .clicked()
        {
            theme::copy_with_toast(
                ui.ctx(),
                hover.clone(),
                crate::i18n::t(lang, "Copied object summary", "已复制对象摘要"),
            );
            ui.close_menu();
        }
    });
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(hover);
    action
}

impl Analyzer {
    /// Render the bounded analysis results below the caller's mode and evidence controls.
    /// The optional resolver receives a bare endpoint IP. Use zero for a full capture.
    pub(in crate::analyzer) fn show_diagnostics_results<'a>(
        &mut self,
        ui: &mut Ui,
        mode: AnalysisMode,
        resolve_domain: Option<&dyn Fn(&str) -> Option<&'a str>>,
        display_id_offset: u64,
    ) {
        let lang = crate::i18n::current(ui.ctx());
        let page = self.analysis_page(ui.ctx(), mode);
        let subject = match mode {
            AnalysisMode::Connections => crate::i18n::t(lang, "Connections", "连接"),
            AnalysisMode::Transactions => crate::i18n::t(lang, "Transactions", "协议事务"),
            AnalysisMode::Diagnostics => crate::i18n::t(lang, "Anomalies", "异常事件"),
            AnalysisMode::Processes => crate::i18n::t(lang, "Processes", "进程记录"),
            AnalysisMode::Packets | AnalysisMode::Topology => return,
        };
        let status = if page.hover_frozen {
            crate::i18n::t(lang, " · Hover paused", " · 悬停已定格")
        } else if page.show_updating {
            crate::i18n::t(lang, " · Updating", " · 正在更新")
        } else {
            ""
        };
        let partial = if page.limited {
            crate::i18n::t(lang, " · Partial", " · 部分结果")
        } else {
            ""
        };
        let header = if lang.is_en() {
            format!(
                "{} {subject} · Snapshot · Checked {} / {} frames{partial}{status}",
                page.rows.len(),
                page.examined,
                page.total
            )
        } else {
            format!(
                "{subject} {} 条 · 快照 · 已检查 {} / {} 帧{partial}{status}",
                page.rows.len(),
                page.examined,
                page.total
            )
        };
        let kpi = ui.label(tabular_text_job(&header, 12.0, theme::MUTED));
        if let Some(id) = page.through {
            let tip = if lang.is_en() {
                format!(
                    "Snapshot max frame #{}\nChecked frames / matches in this snapshot. Live totals may be newer.\nEach scan examines up to {FRAME_LIMIT} frames and 4 MiB of raw data.",
                    display_frame_number(id, display_id_offset)
                )
            } else {
                format!(
                    "快照最大帧号 #{}\n已检查帧数 / 此快照命中帧数。实时总数可能已更新。\n每次最多检查 {FRAME_LIMIT} 帧、4 MiB 原始数据。",
                    display_frame_number(id, display_id_offset)
                )
            };
            kpi.on_hover_text(tip);
        }
        if let (AnalysisMode::Diagnostics, Some(sampled)) = (mode, page.checksum_sampled) {
            let errors = page
                .rows
                .iter()
                .filter(|row| matches!(row.primary.as_str(), "校验和异常" | "Checksum Error"))
                .count();
            let checksum_msg = if lang.is_en() {
                format!("Checksum sampled {sampled} frames, {errors} invalid")
            } else {
                format!("校验和抽样 {sampled} 帧，发现 {errors} 帧异常")
            };
            ui.label(tabular_text_job(&checksum_msg, 11.5, theme::MUTED));
        }
        if page.rows.is_empty() {
            set_analysis_list_rect(ui.ctx(), None);
            let message = if page.show_updating {
                crate::i18n::t(lang, "Analyzing packets…", "正在检查报文…").into()
            } else if page.examined == 0 {
                crate::i18n::t(
                    lang,
                    "No packets in current scope to analyze",
                    "当前范围无可检证报文",
                )
                .into()
            } else if lang.is_en() {
                format!("No {subject} found in checked packets")
            } else {
                format!("已检查的报文中没有{subject}")
            };
            theme::surfaces::empty_state(ui, &message, None);
            return;
        }

        let width = ui.available_width();
        let wide = width >= WIDE_ANALYSIS;
        let metrics = if mode == AnalysisMode::Connections {
            ConnectionMetrics::measure(ui, lang)
        } else {
            ConnectionMetrics::default()
        };
        let row_size = Vec2::new((width - RESULT_GUTTER).max(0.0), 44.0);
        if wide && matches!(mode, AnalysisMode::Connections | AnalysisMode::Transactions) {
            result_heading(ui, mode, row_size.x, metrics);
        }
        let mut interaction = None;
        let list_rect = ui
            .scope(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                egui::ScrollArea::vertical()
                    .id_salt(("diagnostics-results", self.session_generation, mode.label()))
                    .auto_shrink([false, false])
                    .show_rows(ui, row_size.y, page.rows.len(), |ui, rows| {
                        for ordinal in rows {
                            let row = &page.rows[ordinal];
                            let domain_hint =
                                match (&row.payload.id, &row.presentation, resolve_domain) {
                                    (
                                        ObjectId::Flow(key),
                                        RowPresentation::Connection {
                                            host_or_sni: None, ..
                                        },
                                        Some(resolve),
                                    ) => domain_hint(*key, resolve),
                                    _ => None,
                                };
                            let display = SelectionDisplay {
                                display_id_offset,
                                domain_hint,
                            };
                            if let Some(action) = show_result_row(
                                ui,
                                row,
                                ordinal,
                                self.analysis_row_active(ui.ctx(), row),
                                row_size,
                                wide,
                                &display,
                                metrics,
                            ) {
                                interaction = Some((row, action, display));
                            }
                        }
                    })
                    .inner_rect
            })
            .inner;
        set_analysis_list_rect(ui.ctx(), Some(list_rect));
        if let Some((row, action, display)) = interaction {
            match action {
                ResultAction::Filter(key) => {
                    if self.accepts_analysis_snapshot(&row.payload.scope) {
                        push_inspector_action(ui.ctx(), InspectorUiAction::FilterFlow(key));
                    }
                }
                ResultAction::Evidence(id) => {
                    if self.accepts_analysis_snapshot(&row.payload.scope)
                        && self.filtered_contains(id)
                    {
                        self.activate_analysis_row_inner(ui.ctx(), row, false, display);
                        self.jump_to_frame(ui.ctx(), id, false);
                        self.packet_from_analysis = true;
                        self.refresh_detail_snapshot();
                    }
                }
                ResultAction::Inspect | ResultAction::Stream => {
                    self.activate_analysis_row_inner(
                        ui.ctx(),
                        row,
                        action == ResultAction::Stream,
                        display,
                    );
                }
            }
        }
    }

    fn report_scope(&self) -> Option<Scope> {
        let scope = self.analysis_scope()?;
        (!self.session.packets.is_empty()
            && !self.packet_query_pending()
            && scope.revision == self.session.data_revision()
            && self.accepts_analysis_snapshot(&scope))
        .then_some(scope)
    }

    pub(in crate::analyzer) fn analysis_report_unavailable_reason(&self) -> &'static str {
        let lang = theme::thread_language();
        if self.session.packets.is_empty() {
            crate::i18n::t(lang, "No packets in current session", "当前会话没有报文")
        } else {
            crate::i18n::t(lang, "Analysis scope is updating", "分析范围正在更新")
        }
    }

    // A live append can arrive between two throttled packet-list refreshes.
    // Only this case may catch up on demand. Keep report_scope strict at freeze.
    pub(in crate::analyzer) fn can_sync_live_report(&self) -> bool {
        self.viewport_provider.is_none()
            && self.follow_live
            && self.is_actively_streaming()
            && self.selection.is_none()
            && !self.replay_active
            && !self.packet_query_pending()
            && !self.session.packets.is_empty()
            && self.analysis_scope().is_some_and(|scope| {
                let current = self.session.data_revision();
                !scope.selected_range
                    && scope.replay.is_none()
                    && scope.revision != current
                    && scope.revision.is_prefix_of(current)
                    && self.accepts_analysis_snapshot(&scope)
            })
    }

    pub(in crate::analyzer) fn analysis_report_available(&self) -> bool {
        self.report_scope().is_some() || self.can_sync_live_report()
    }

    pub(in crate::analyzer) fn show_analysis_report_header(
        &self,
        ui: &mut Ui,
    ) -> Option<ReportAction> {
        let lang = crate::i18n::current(ui.ctx());
        let blocker = self.analysis_report_blocker();
        let export_blocker = blocker.as_deref().or(self
            .analysis_report_export_pending()
            .then_some(crate::i18n::t(
                lang,
                "Exporting Markdown report…",
                "正在导出 Markdown 报告…",
            )));
        let mut action = None;
        ui.push_id("analysis-report-actions", |ui| {
            let mut actions = |ui: &mut Ui| {
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    theme::control_row(ui);
                    ui.add_enabled_ui(export_blocker.is_none(), |ui| {
                        egui::menu::menu_custom_button(ui, theme::control_button("⋯"), |ui| {
                            if ui
                                .add(theme::controls::menu_item(crate::i18n::t(
                                    lang,
                                    "Export Markdown…",
                                    "导出 Markdown…",
                                )))
                                .clicked()
                            {
                                action = Some(ReportAction::ExportReportMarkdown);
                                ui.close_menu();
                            }
                        })
                        .response
                        .on_hover_text(crate::i18n::t(
                            lang,
                            "Analysis report actions",
                            "分析报告操作",
                        ))
                        .on_disabled_hover_text(export_blocker.unwrap_or_default());
                    });
                    if theme::prominent_action(
                        ui,
                        crate::i18n::t(lang, "Copy Summary", "复制分析摘要"),
                        blocker.is_none(),
                        theme::ACCENT,
                    )
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Copy Markdown analysis report for the current scope",
                        "复制当前范围的 Markdown 分析报告",
                    ))
                    .on_disabled_hover_text(blocker.as_deref().unwrap_or_default())
                    .clicked()
                    {
                        action = Some(ReportAction::CopyReportMarkdown);
                    }
                });
            };
            if ui.layout().main_dir().is_horizontal() {
                actions(ui);
            } else {
                ui.horizontal(actions);
            }
        });
        action
    }

    pub(in crate::analyzer) fn analysis_report_snapshot(
        &self,
    ) -> Result<MarkdownReport, &'static str> {
        let scope = self
            .report_scope()
            .ok_or_else(|| self.analysis_report_unavailable_reason())?;
        let (kind, title) = self.viewed_source.heading();
        let ids = self.filtered_page(0, FRAME_LIMIT);
        let matched_frames = self.filtered_len();
        let mut conditions = Vec::new();
        if !scope.query.filter.is_empty() {
            conditions.push(packet_filter_ui::filter_label(&scope.query.filter));
        }
        if !scope.query.text.trim().is_empty() {
            conditions.push(format!("摘要包含 {}", scope.query.text.trim()));
        }
        if let ProtocolQuery::Exact(protocol) = &scope.query.protocol {
            conditions.push(format!("协议等于 {protocol}"));
        }
        let filter_summary = conditions.join(" · ");
        let scope_label = if matches!(scope.query.scope, PageScope::Overall)
            && matched_frames == self.session.packets.len()
            && filter_summary.is_empty()
            && !scope.selected_range
            && scope.replay.is_none()
        {
            "整段会话"
        } else {
            "当前筛选范围"
        };
        let (start, end) = scope.range;
        let range = format!("{start:.6}–{end:.6} 秒（会话相对时间）");
        Ok(MarkdownReport {
            source_title: format!("{kind} · {title}"),
            format: self.session.format().into(),
            frames: ReportFrames::freeze(&self.session, ids, &self.remote_hydration),
            scope: Arc::new(scope),
            remote_base_offset: self.remote_base_offset as usize,
            scope_label,
            matched_frames,
            filter_summary,
            time_range_label: range,
        })
    }

    #[cfg(test)]
    pub(in crate::analyzer) fn analysis_report_markdown(&self) -> Result<String, &'static str> {
        self.analysis_report_snapshot()
            .map(|report| report.render())
    }

    fn analysis_scope(&self) -> Option<Scope> {
        self.packet_list_request
            .as_ref()
            .map(|request| Scope::new(self.session_generation, request))
    }

    fn accepts_analysis_snapshot(&self, old: &Scope) -> bool {
        self.analysis_scope().is_some_and(|now| {
            old.generation == now.generation
                && old.query == now.query
                && old.selected_range == now.selected_range
                && old.replay == now.replay
                && old.revision.is_prefix_of(now.revision)
                && (old.range == now.range || (self.follow_live && !now.selected_range))
                && self
                    .indexed_scope()
                    .is_some_and(|scope| self.frame_query(scope) == now.query)
                && !self.selection_editing()
        })
    }

    pub(in crate::analyzer) fn analysis_page(
        &self,
        ctx: &egui::Context,
        mode: AnalysisMode,
    ) -> AnalysisPage {
        if matches!(mode, AnalysisMode::Packets | AnalysisMode::Topology) {
            return AnalysisPage::default();
        }
        let total = self.filtered_len();
        let Some(scope) = self.analysis_scope() else {
            return AnalysisPage::default();
        };
        let key = egui::Id::new(CACHE_ID);
        let cache = ctx.data_mut(|data| {
            data.get_temp_mut_or_default::<Arc<std::sync::Mutex<AnalysisCache>>>(key)
                .clone()
        });
        let mut cache = cache.lock().unwrap_or_else(|p| p.into_inner());
        let compatible = |old: &Scope, new: &Scope| {
            old.generation == new.generation
                && old.query == new.query
                && old.selected_range == new.selected_range
                && old.replay == new.replay
                && old.revision.is_prefix_of(new.revision)
                && (old.range == new.range || (self.follow_live && !new.selected_range))
        };
        // Never allow stale SWR pages from a previous recording generation to
        // leak across recordings even after `cache.scope` was cleared.
        if cache.pages.is_some() && cache.pages_generation != scope.generation {
            *cache = AnalysisCache::default();
        }
        let mut scope_compatible = false;
        if let Some(old) = cache.scope.as_deref() {
            if old.generation != scope.generation {
                *cache = AnalysisCache::default();
            } else if !compatible(old, &scope) {
                // SWR: keep the last completed pages visible while the new scope
                // scans so panning, zooming, or filtering never flashes blank.
                cache.scan = None;
                cache.active_scan_started = None;
                cache.updating_notice.clear();
                cache.scope = None;
                cache.completed_at = None;
                cache.deferred_pages = None;
                cache.hover_frozen = false;
            } else {
                scope_compatible = true;
            }
        }
        let is_live = self.capture_busy() || self.follow_live;
        let pointer_in_list = cache.list_rect.is_some_and(|rect| {
            ctx.input(|i| i.pointer.hover_pos())
                .is_some_and(|pos| rect.contains(pos))
        });
        let was_frozen = cache.hover_frozen;
        let hover_frozen = is_live
            && cache.pages.is_some()
            && scope_compatible
            && (pointer_in_list
                || (was_frozen
                    && (ctx.is_context_menu_open() || ctx.memory(|m| m.any_popup_open()))));
        cache.hover_frozen = hover_frozen;
        if was_frozen && !hover_frozen {
            if let Some(deferred) = cache.deferred_pages.take() {
                if deferred.generation == scope.generation {
                    cache.pages = Some(deferred.pages);
                    cache.pages_generation = deferred.generation;
                    cache.completed_total = deferred.total;
                    cache.completed_examined = deferred.examined;
                    cache.completed_through = deferred.through;
                }
            }
            cache.completed_at = None;
        }
        // Keep the last completed snapshot visible while the user drags a selection
        // or edits filters so diagnostics never flash blank to "正在检查报文…".
        let query_matches = self
            .indexed_scope()
            .is_some_and(|s| self.frame_query(s) == scope.query);
        if self.selection_editing() || !query_matches {
            if cache.pages.is_some() {
                cache.updating_notice.arm(std::time::Instant::now());
                let show_updating = if self.selection_editing() {
                    cache.updating_notice.elapsed_past(UPDATING_BADGE_DELAY)
                } else {
                    cache.updating_notice.visible(ctx, UPDATING_BADGE_DELAY)
                };
                let pages = cache.pages.as_ref().expect("analysis cache pages");
                return AnalysisPage {
                    checksum_sampled: Some(pages.checksum_sampled),
                    rows: pages.rows(mode),
                    examined: cache.completed_examined,
                    total: cache.completed_total,
                    pending: true,
                    show_updating,
                    hover_frozen: cache.hover_frozen,
                    limited: cache.completed_total > FRAME_LIMIT
                        || (mode != AnalysisMode::Processes && pages.skipped_raw != 0),
                    through: cache.completed_through,
                };
            }
            return AnalysisPage {
                total,
                pending: true,
                show_updating: true,
                ..Default::default()
            };
        }
        let ready = !self.packet_query_pending() && scope.revision == self.session.data_revision();
        let cooldown = crate::swr::adaptive_interval(
            LIVE_REFRESH_COOLDOWN,
            cache.last_scan_duration,
            2,
            LIVE_REFRESH_COOLDOWN_MAX,
        );
        let refresh_due = cache.completed_at.is_none_or(|t| t.elapsed() >= cooldown);
        if cache.scan.is_none()
            && !cache.hover_frozen
            && ready
            && (cache.scope.as_deref() != Some(&scope) || cache.pages.is_none())
            && refresh_due
        {
            let ids = self.filtered_page(0, FRAME_LIMIT);
            let now = std::time::Instant::now();
            cache.through = ids.iter().copied().max();
            cache.scope = Some(Arc::new(scope));
            cache.scan = Some(Scan::new(ids));
            cache.active_scan_started = Some(now);
            cache.updating_notice.arm(now);
            cache.total = total;
            cache.examined = 0;
        }
        if let Some(mut scan) = cache.scan.take() {
            let done = scan.advance(&self.session, &self.remote_hydration);
            cache.examined = scan.examined;
            if done {
                let now = std::time::Instant::now();
                if let Some(started) = cache.active_scan_started.take() {
                    cache.last_scan_duration = now.saturating_duration_since(started);
                }
                let (finished_pages, completed_generation) = {
                    let completed_scope = cache.scope.as_ref().expect("analysis cache scope");
                    (
                        scan.finish(completed_scope, |id| self.session.try_packet_timestamp_ns(id)),
                        completed_scope.generation,
                    )
                };
                if cache.hover_frozen {
                    cache.deferred_pages = Some(CompletedPages {
                        pages: finished_pages,
                        generation: completed_generation,
                        total: cache.total,
                        examined: cache.examined,
                        through: cache.through,
                    });
                } else {
                    cache.pages = Some(finished_pages);
                    cache.pages_generation = completed_generation;
                    cache.completed_total = cache.total;
                    cache.completed_examined = cache.examined;
                    cache.completed_through = cache.through;
                }
                cache.completed_at = Some(now);
                cache.updating_notice.clear();
            } else {
                cache.scan = Some(scan);
                request_paced_repaint(ctx, 16);
            }
        }
        let throttled_refresh = cache.scan.is_none()
            && !cache.hover_frozen
            && ready
            && (cache.scope.as_deref() != self.analysis_scope().as_ref() || cache.pages.is_none())
            && !refresh_due;
        if throttled_refresh {
            let remaining_ms = cache
                .completed_at
                .and_then(|t| cooldown.checked_sub(t.elapsed()))
                .map_or(16, |d| (d.as_millis() as u64).max(16));
            request_paced_repaint(ctx, remaining_ms);
        } else if !ready
            && !cache.hover_frozen
            && (cache.pages.is_none() || self.capture_busy())
            && !self.packet_query_pending()
        {
            request_paced_repaint(ctx, 250);
        }
        let pending = cache.scan.is_some() || cache.pages.is_none();
        if !pending {
            cache.updating_notice.clear();
        }
        let show_updating = if cache.pages.is_none() {
            true
        } else if cache.scan.is_some() {
            cache.updating_notice.visible(ctx, UPDATING_BADGE_DELAY)
        } else {
            false
        };
        AnalysisPage {
            checksum_sampled: cache.pages.as_ref().map(|pages| pages.checksum_sampled),
            rows: cache
                .pages
                .as_ref()
                .map_or_else(Arc::default, |pages| pages.rows(mode)),
            examined: if cache.pages.is_some() {
                cache.completed_examined
            } else {
                cache.examined
            },
            total: if cache.pages.is_some() {
                cache.completed_total
            } else {
                cache.total
            },
            pending,
            show_updating,
            hover_frozen: cache.hover_frozen,
            limited: cache.completed_total > FRAME_LIMIT
                || (mode != AnalysisMode::Processes
                    && cache
                        .pages
                        .as_ref()
                        .is_some_and(|pages| pages.skipped_raw != 0)),
            through: cache.completed_through,
        }
    }

    fn analysis_selection(&self, ctx: &egui::Context) -> Option<AnalysisSelection> {
        ctx.data(|data| data.get_temp::<AnalysisSelection>(egui::Id::new(OBJECT_ID)))
            .filter(|selected| selected.row.payload.scope.generation == self.session_generation)
    }

    pub(in crate::analyzer) fn clear_analysis_origin(&mut self, ctx: &egui::Context) {
        if self.selected.is_none()
            && self.inspector_tab == InspectorTab::Packet
            && self.analysis_selection(ctx).is_some()
        {
            self.drawer_open = false;
        }
        self.packet_from_analysis = false;
        ctx.data_mut(|data| data.remove::<AnalysisSelection>(egui::Id::new(OBJECT_ID)));
    }

    pub(in crate::analyzer) fn analysis_row_active(
        &self,
        ctx: &egui::Context,
        row: &AnalysisRow,
    ) -> bool {
        self.drawer_open
            && self.inspector_tab == InspectorTab::Packet
            && (self.selected.is_none() || self.packet_from_analysis)
            && self.analysis_selection(ctx).is_some_and(|selected| {
                selected.row.payload.id == row.payload.id
                    && selected.row.payload.scope == row.payload.scope
            })
    }

    pub(in crate::analyzer) fn activate_analysis_row(
        &mut self,
        ctx: &egui::Context,
        row: &AnalysisRow,
    ) {
        self.activate_analysis_row_inner(ctx, row, false, SelectionDisplay::default());
    }

    pub(in crate::analyzer) fn activate_analysis_row_stream(
        &mut self,
        ctx: &egui::Context,
        row: &AnalysisRow,
    ) {
        self.activate_analysis_row_inner(ctx, row, true, SelectionDisplay::default());
    }

    fn activate_analysis_row_inner(
        &mut self,
        ctx: &egui::Context,
        row: &AnalysisRow,
        open_stream: bool,
        display: SelectionDisplay,
    ) {
        if !self.accepts_analysis_snapshot(&row.payload.scope) {
            return;
        }
        ctx.data_mut(|data| {
            data.insert_temp(
                egui::Id::new(OBJECT_ID),
                AnalysisSelection {
                    row: row.clone(),
                    display,
                },
            );
            data.insert_temp(egui::Id::new(FLOW_STREAM_OPEN_ID), open_stream);
            data.remove_temp::<FlowStreamCache>(egui::Id::new(FLOW_STREAM_CACHE_ID));
        });
        self.selected = None;
        self.packet_from_analysis = false;
        self.selected_field = None;
        self.detail_snapshot = None;
        self.inspector_tab = InspectorTab::Packet;
        self.drawer_open = true;
        self.drawer_dismissal.frame_activated = true;
        ctx.request_repaint();
    }

    pub(in crate::analyzer) fn analysis_return(&mut self, ui: &mut Ui) -> bool {
        if !self.packet_from_analysis || self.selected.is_none() || self.packet_query_pending() {
            return false;
        }
        let Some(AnalysisSelection { row, display }) = self.analysis_selection(ui.ctx()) else {
            return false;
        };
        if !self.accepts_analysis_snapshot(&row.payload.scope) {
            return false;
        }

        let lang = crate::i18n::current(ui.ctx());
        let action = if lang.is_en() {
            format!("← Back to {}", row.payload.mode.label_localized(lang))
        } else {
            format!("← 返回{}详情", row.payload.mode.label())
        };
        let target = match &row.payload.id {
            ObjectId::Transaction(frame, _, _) | ObjectId::Diagnostic(frame, ..) => {
                format!(
                    "#{} · {}",
                    packet_list::display_frame_number(*frame, display.display_id_offset),
                    row.primary
                )
            }
            ObjectId::Flow(key) => {
                format!(
                    "{} · {} {} · {}",
                    key.protocol.label(),
                    crate::i18n::t(lang, "Interface", "接口"),
                    key.interface,
                    row.primary
                )
            }
            ObjectId::Process(_) => row.primary.clone(),
        };
        let accessible_label = format!("{action}，{target}");
        let (rect, painter) = strip(ui, 28.0);
        let response = ui.interact(
            rect,
            ui.make_persistent_id("analysis-return"),
            Sense::click(),
        );
        response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, &accessible_label));

        let hover_rect = rect.shrink2(Vec2::new(4.0, 2.0));
        if response.hovered() || response.has_focus() {
            painter.rect_filled(hover_rect, 6.0, theme::ROLL_OVER);
        }
        line_bottom(&painter, rect);
        if response.has_focus() {
            theme::focus(&painter, hover_rect);
        }
        let left = rect.left() + EDGE;
        let right = rect.right() - EDGE;
        let action_font = FontId::proportional(theme::CONTROL_TEXT_SIZE);
        let action_width = painter
            .layout_no_wrap(action.clone(), action_font.clone(), theme::ACCENT)
            .size()
            .x
            .ceil();
        let target_left = (left + action_width + 10.0).min(right);
        theme::line(
            &painter,
            lane(rect, left, target_left),
            &action,
            action_font,
            theme::ACCENT,
            Align::Min,
        );
        label(
            &painter,
            lane(rect, target_left, right),
            &target,
            theme::CAPTION_TEXT_SIZE,
            theme::MUTED,
        );
        let response = response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_ui(|ui| {
                ui.strong(&row.primary);
                ui.label(row.inspector_secondary_localized(lang, display.display_id_offset));
            });
        if response.clicked() {
            self.activate_analysis_row_inner(ui.ctx(), &row, false, display);
        }
        response.clicked()
    }

    pub(in crate::analyzer) fn show_analysis_inspector(&mut self, ui: &mut Ui) -> bool {
        if self.selected.is_some() || self.inspector_tab != InspectorTab::Packet {
            return false;
        }
        let Some(AnalysisSelection { row, display }) = self.analysis_selection(ui.ctx()) else {
            return false;
        };
        let lang = crate::i18n::current(ui.ctx());
        let current = self.accepts_analysis_snapshot(&row.payload.scope);
        let frame_number = |id| packet_list::display_frame_number(id, display.display_id_offset);
        let mut clicked = None;
        let mut pin = None;
        egui::Frame::new()
            .inner_margin(egui::Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                let process = row.payload.mode == AnalysisMode::Processes;
                egui::Frame::new()
                    .fill(theme::PAPER)
                    .stroke(Stroke::new(1.0_f32, theme::SUBTLE_BORDER))
                    .corner_radius(10.0)
                    .inner_margin(egui::Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width().max(1.0));
                        ui.spacing_mut().item_spacing.y = 6.0;
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(row.payload.mode.label_localized(lang))
                                    .size(11.5)
                                    .color(theme::MUTED),
                            );
                            if !process {
                                if let RowPresentation::Diagnostic { severity, .. } =
                                    &row.presentation
                                {
                                    let (badge, ink) = severity.badge_localized(lang);
                                    egui::Frame::new()
                                        .fill(theme::with_alpha(ink, 24))
                                        .stroke(Stroke::new(0.75_f32, theme::with_alpha(ink, 52)))
                                        .corner_radius(5.0)
                                        .inner_margin(egui::Margin::symmetric(6, 1))
                                        .show(ui, |ui| {
                                            ui.label(
                                                egui::RichText::new(badge)
                                                    .size(11.0)
                                                    .strong()
                                                    .color(ink),
                                            );
                                        });
                                }
                            }
                        });
                        let title = match &row.presentation {
                            RowPresentation::Connection { host_or_sni, .. } => host_or_sni
                                .as_deref()
                                .or(display.domain_hint.as_deref())
                                .unwrap_or(&row.primary),
                            _ => &row.primary,
                        };
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(title)
                                    .strong()
                                    .size(17.0)
                                    .color(theme::INK),
                            )
                            .wrap(),
                        );
                        if !process {
                            let secondary =
                                row.inspector_secondary_localized(lang, display.display_id_offset);
                            ui.add(
                                egui::Label::new(tabular_text_job(
                                    &secondary,
                                    theme::CAPTION_TEXT_SIZE,
                                    theme::INK,
                                ))
                                .wrap(),
                            );
                        }
                        ui.add(
                            egui::Label::new(tabular_text_job(
                                &row.payload.detail,
                                theme::CAPTION_TEXT_SIZE,
                                theme::MUTED,
                            ))
                            .wrap(),
                        );
                    });
                if !current {
                    ui.colored_label(
                        theme::MUTED,
                        crate::i18n::t(
                            lang,
                            "The list scope has changed; select an item from the updated results.",
                            "列表范围已更新，请从当前结果重新选择。",
                        ),
                    );
                    return;
                }
                let mut show_stream = false;
                if let ObjectId::Flow(key) = &row.payload.id {
                    let stream_id = egui::Id::new(FLOW_STREAM_OPEN_ID);
                    show_stream = ui
                        .ctx()
                        .data(|data| data.get_temp::<bool>(stream_id))
                        .unwrap_or(false);
                    ui.horizontal_wrapped(|ui| {
                        theme::controls::compact_row(ui);
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if ui
                            .add(connection_filter_button(lang))
                            .on_hover_text(filter_connection_hint(lang))
                            .clicked()
                        {
                            push_inspector_action(ui.ctx(), InspectorUiAction::FilterFlow(*key));
                        }
                        let pin_hover = if lang.is_en() {
                            format!(
                                "Exact bidirectional flow: Section {} · Interface {} · {} · {} ↔ {}",
                                key.section,
                                key.interface,
                                key.protocol.label(),
                                key.a,
                                key.b,
                            )
                        } else {
                            format!(
                                "精确双向连接：段 {} · 接口 {} · {} · {} ↔ {}",
                                key.section,
                                key.interface,
                                key.protocol.label(),
                                key.a,
                                key.b,
                            )
                        };
                        if ui
                            .add(theme::compact_button(crate::i18n::t(
                                lang,
                                "Pin Flow Track",
                                "固定为连接轨道",
                            )))
                            .on_hover_text(pin_hover)
                            .clicked()
                        {
                            pin = Some(*key);
                        }
                        if let Some(next_stream) = workbench_bar::segmented_tabs(
                            ui,
                            show_stream,
                            &[
                                (false, crate::i18n::t(lang, "Packets", "原始报文")),
                                (true, crate::i18n::t(lang, "Follow Stream", "追踪流")),
                            ],
                            true,
                        ) {
                            show_stream = next_stream;
                            ui.ctx()
                                .data_mut(|data| data.insert_temp(stream_id, next_stream));
                        }
                    });
                }
                if let (true, ObjectId::Flow(key)) = (show_stream, &row.payload.id) {
                    let cache_id = egui::Id::new(FLOW_STREAM_CACHE_ID);
                    let cached = ui
                        .ctx()
                        .data(|data| data.get_temp::<FlowStreamCache>(cache_id))
                        .and_then(|c| c.0);
                    let stream = match cached {
                        Some((gen, cached_key, stream))
                            if gen == self.session_generation && cached_key == *key =>
                        {
                            stream
                        }
                        _ => {
                            let ids = if !row.payload.stream_frames.is_empty() {
                                row.payload.stream_frames.clone()
                            } else {
                                row.payload.evidence.iter().map(|&(id, _)| id).collect()
                            };
                            let built = Arc::new(inspector_stream::reconstruct_stream(
                                &self.session,
                                *key,
                                &ids,
                            ));
                            ui.ctx().data_mut(|data| {
                                data.insert_temp(
                                    cache_id,
                                    FlowStreamCache(Some((
                                        self.session_generation,
                                        *key,
                                        Arc::clone(&built),
                                    ))),
                                )
                            });
                            built
                        }
                    };
                    let max_height = (ui.available_height() - 12.0).max(160.0).floor();
                    if let Some(frame_id) = inspector_stream::render_stream_view(
                        ui,
                        (
                            "analysis-flow-stream",
                            self.session_generation,
                            key.section,
                            key.interface,
                            key.a,
                            key.b,
                        ),
                        &stream,
                        max_height,
                    ) {
                        clicked = Some(frame_id);
                    }
                    return;
                }
                let shown = row.payload.evidence.len();
                let evidence_heading = if lang.is_en() {
                    if shown == row.evidence_count {
                        format!("Packets · {shown}")
                    } else {
                        format!("Packets · Showing {shown} / {}", row.evidence_count)
                    }
                } else if shown == row.evidence_count {
                    format!("原始报文 · {shown} 条")
                } else {
                    format!("原始报文 · 显示 {shown} / {} 条", row.evidence_count)
                };
                ui.add(
                    egui::Label::new(tabular_text_job(
                        &evidence_heading,
                        theme::CAPTION_TEXT_SIZE,
                        theme::MUTED,
                    ))
                    .truncate(),
                );
                let evidence_max_height = ui.available_height().max(0.0).floor();
                egui::ScrollArea::vertical()
                    .max_height(evidence_max_height)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for &(id, evidence) in &row.payload.evidence {
                            let Some(packet) = self.session.packets.get(id) else {
                                continue;
                            };
                            if process {
                                let clock = match self.session.try_packet_timestamp_ns(id) {
                                    Ok(time) => crate::capture_clock::format_local(time, 3, false)
                                        .unwrap_or_else(|| {
                                            crate::i18n::t(lang, "Time unknown", "时间未知").into()
                                        }),
                                    Err(_) => {
                                        crate::i18n::t(lang, "Time read error", "时间读取失败")
                                            .into()
                                    }
                                };
                                use protocol_analyzer_core::PacketDirection;
                                let metadata = match self.session.packet_direction(id) {
                                    Some(PacketDirection::Inbound) => {
                                        format!("{clock} · {}", crate::i18n::t(lang, "Inbound", "入站"))
                                    }
                                    Some(PacketDirection::Outbound) => {
                                        format!(
                                            "{clock} · {}",
                                            crate::i18n::t(lang, "Outbound", "出站")
                                        )
                                    }
                                    None => clock,
                                };
                                ui.horizontal(|ui| {
                                    if ui
                                        .link(format!(
                                            "#{} · {}",
                                            frame_number(id),
                                            packet.protocol
                                        ))
                                        .clicked()
                                    {
                                        clicked = Some(id);
                                    }
                                    ui.add(
                                        egui::Label::new(tabular_text_job(
                                            &metadata,
                                            11.5,
                                            theme::MUTED,
                                        ))
                                        .truncate(),
                                    );
                                });
                            } else if ui
                                .link(format!(
                                    "#{} · {evidence} · {}",
                                    frame_number(id),
                                    packet.protocol
                                ))
                                .clicked()
                            {
                                clicked = Some(id);
                            }
                        }
                    });
            });
        if let Some(key) = pin {
            self.pin_connection_track(key);
            ui.ctx().request_repaint();
        }
        if let Some(id) = clicked.filter(|&id| self.filtered_contains(id)) {
            self.jump_to_frame(ui.ctx(), id, false);
            self.packet_from_analysis = true;
            self.refresh_detail_snapshot();
            ui.ctx().request_repaint_of(egui::ViewportId::ROOT);
        }
        true
    }
}

pub struct PagedRangeSummaryInput<'a> {
    pub source_title: &'a str,
    pub section_label: &'a str,
    /// Display label for the exact half-open time interval of the snapshot.
    pub time_range_label: &'a str,
    pub committed_prefix: u64,
    pub filter_summary: &'a str,
    pub analytics: &'a crate::remote::range_view::PagedAnalytics,
}

pub fn build_paged_range_summary_markdown(input: PagedRangeSummaryInput<'_>) -> String {
    use std::fmt::Write as _;
    use theme::grouped_u64 as count;

    let mut md = String::from("# 范围统计摘要\n\n");
    for (label, value) in [
        ("来源", input.source_title),
        ("记录段", input.section_label),
        ("精确时间边界", input.time_range_label),
        (
            "筛选条件",
            if input.filter_summary.is_empty() {
                "无"
            } else {
                input.filter_summary
            },
        ),
    ] {
        let _ = writeln!(md, "- **{label}**　{}", escape_md_text(value));
    }
    let _ = writeln!(md, "- **已提交前缀**　{} 帧", count(input.committed_prefix));

    md.push_str("\n## 主要端点（按字节，最多 64）\n\n");
    let mut endpoints: Vec<_> = input.analytics.endpoints.iter().collect();
    endpoints.sort_by_key(|row| {
        (
            Reverse(row.bytes),
            Reverse(row.frames),
            row.address.as_str(),
        )
    });
    if endpoints.is_empty() {
        md.push_str("当前范围无端点统计。\n");
    } else {
        md.push_str("| 端点 | 捕获字节 | 帧数 |\n| --- | ---: | ---: |\n");
        for row in endpoints.into_iter().take(64) {
            let _ = writeln!(
                md,
                "| {} | {} | {} |",
                escape_md_text(&row.address),
                count(row.bytes),
                count(row.frames)
            );
        }
    }

    md.push_str("\n## 主要进程（按帧数，最多 64）\n\n");
    let mut processes: Vec<_> = input.analytics.processes.iter().collect();
    processes.sort_by_key(|row| {
        (
            Reverse(row.frames),
            Reverse(row.bytes),
            row.name.as_deref(),
            row.pid,
        )
    });
    if processes.is_empty() {
        md.push_str("当前范围无进程归属统计。\n");
    } else {
        md.push_str("| 进程 | PID | 帧数 | 捕获字节 |\n| --- | ---: | ---: | ---: |\n");
        for row in processes.into_iter().take(64) {
            let pid = row
                .pid
                .map_or_else(|| "—".to_owned(), |pid| pid.to_string());
            let _ = writeln!(
                md,
                "| {} | {pid} | {} | {} |",
                escape_md_text(row.name.as_deref().unwrap_or("未知")),
                count(row.frames),
                count(row.bytes)
            );
        }
    }

    md.push_str("\n## 捕获质量\n\n");
    let diagnostics = &input.analytics.diagnostics;
    let _ = writeln!(md, "- 截断帧数　{}", count(diagnostics.truncated_frames));
    let _ = writeln!(
        md,
        "- 部分解析帧数　{}",
        count(diagnostics.malformed_frames)
    );
    if diagnostics.bad_checksum_sampled == 0 {
        md.push_str("- 校验和　未采样\n");
    } else {
        let _ = writeln!(
            md,
            "- 校验和　前 {} 个匹配到达帧中检出 {} 帧异常（最多抽取 256 帧）",
            count(diagnostics.bad_checksum_sampled),
            count(diagnostics.bad_checksum_frames),
        );
    }
    md
}

pub(in crate::analyzer) fn escape_md_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_cr = false;
    for ch in text.chars() {
        if ch == '\r' {
            out.push(' ');
            prev_cr = true;
            continue;
        }
        if ch == '\n' {
            if !prev_cr {
                out.push(' ');
            }
            prev_cr = false;
            continue;
        }
        prev_cr = false;
        if ch.is_control() {
            out.push(' ');
            continue;
        }
        if matches!(
            ch,
            '\\' | '`' | '|' | '[' | ']' | '<' | '>' | '#' | '*' | '_' | '~' | '!'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn format_md_code_span(text: &str, in_table: bool) -> String {
    let mut sanitized = String::with_capacity(text.len());
    let mut prev_cr = false;
    let mut max_ticks = 0usize;
    let mut cur_ticks = 0usize;
    for ch in text.chars() {
        if ch == '\r' {
            sanitized.push(' ');
            prev_cr = true;
            cur_ticks = 0;
            continue;
        }
        if ch == '\n' {
            if !prev_cr {
                sanitized.push(' ');
            }
            prev_cr = false;
            cur_ticks = 0;
            continue;
        }
        prev_cr = false;
        if ch.is_control() {
            sanitized.push(' ');
            cur_ticks = 0;
            continue;
        }
        if ch == '`' {
            cur_ticks += 1;
            max_ticks = max_ticks.max(cur_ticks);
        } else {
            cur_ticks = 0;
        }
        if in_table && ch == '|' {
            sanitized.push('\\');
        }
        sanitized.push(ch);
    }
    let fence = "`".repeat(max_ticks + 1);
    if sanitized.starts_with('`') || sanitized.ends_with('`') {
        format!("{fence} {sanitized} {fence}")
    } else {
        format!("{fence}{sanitized}{fence}")
    }
}

struct ReportFrame {
    packet: source::Packet,
    captured: Option<usize>,
    hydrated: Option<Vec<u8>>,
    attribution: protocol_analyzer_core::pktap::ProcessAttribution,
    format: Option<(u32, u32)>,
    timestamp: Result<Option<i128>, String>,
}

struct ReportFrames {
    ids: Vec<usize>,
    metadata: BTreeMap<usize, ReportFrame>,
    raw: source::RawFrameSnapshot,
}

impl ReportFrames {
    fn freeze(session: &Session, mut ids: Vec<usize>, hydration: &RemoteHydrationCache) -> Self {
        ids.truncate(FRAME_LIMIT);
        ids.dedup();
        let mut bytes = 0;
        let mut spool_ids = Vec::new();
        let metadata = ids
            .iter()
            .filter_map(|&id| {
                let packet = session.packets.get(id)?.clone();
                let hydrated = hydration.full_packets.get(&id);
                let captured = hydrated.map(Vec::len).or_else(|| {
                    hydration.captured_len_for_truncation(id, session.captured_len(id))
                });
                let mut frozen_hydration = None;
                if let Some(len) = captured.filter(|&len| len > 0 && fits_raw_budget(len, bytes)) {
                    bytes += len;
                    if let Some(raw) = hydrated {
                        frozen_hydration = Some(raw.clone());
                    } else {
                        spool_ids.push(id);
                    }
                }
                Some((
                    id,
                    ReportFrame {
                        packet,
                        captured,
                        hydrated: frozen_hydration,
                        attribution: session.attribution(id).unwrap_or_default(),
                        format: session
                            .packet_linktype(id)
                            .zip(session.packet_interface(id)),
                        timestamp: session.try_packet_timestamp_ns(id),
                    },
                ))
            })
            .collect();
        Self {
            ids,
            metadata,
            raw: session.snapshot_raw_frames(spool_ids.into_iter()),
        }
    }
}

pub(in crate::analyzer) struct MarkdownReport {
    source_title: String,
    format: String,
    frames: ReportFrames,
    scope: Arc<Scope>,
    remote_base_offset: usize,
    scope_label: &'static str,
    matched_frames: usize,
    filter_summary: String,
    time_range_label: String,
}

impl MarkdownReport {
    pub(in crate::analyzer) fn render(&self) -> String {
        build_markdown_report_scoped(
            &self.source_title,
            &self.format,
            &self.frames,
            &self.scope,
            ReportScopeMeta {
                remote_base_offset: self.remote_base_offset,
                scope_label: self.scope_label,
                matched_frames: self.matched_frames,
                filter_summary: (!self.filter_summary.is_empty()).then_some(&self.filter_summary),
                time_range_label: Some(&self.time_range_label),
                process_summary: None,
            },
        )
    }
}

struct ReportScopeMeta<'a> {
    remote_base_offset: usize,
    scope_label: &'a str,
    matched_frames: usize,
    filter_summary: Option<&'a str>,
    time_range_label: Option<&'a str>,
    process_summary: Option<&'a str>,
}

#[cfg(test)]
pub(in crate::analyzer) fn build_markdown_report(
    source_title: &str,
    session: &Session,
    candidate_ids: &[usize],
    hydration: &RemoteHydrationCache,
) -> String {
    let scope = Arc::new(Scope {
        generation: 0,
        query: FrameQuery {
            section: session.active_section,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            text: String::new(),
            filter: PacketFilterSet::default(),
        },
        range: (0.0, 0.0),
        selected_range: false,
        revision: session.data_revision(),
        replay: None,
    });
    build_markdown_report_scoped(
        source_title,
        session.format(),
        &ReportFrames::freeze(
            session,
            candidate_ids.iter().copied().take(FRAME_LIMIT).collect(),
            hydration,
        ),
        &scope,
        ReportScopeMeta {
            remote_base_offset: 0,
            scope_label: if candidate_ids.len() == session.packets.len() {
                "整段会话"
            } else {
                "当前筛选范围"
            },
            matched_frames: candidate_ids.len(),
            filter_summary: None,
            time_range_label: None,
            process_summary: None,
        },
    )
}

fn build_markdown_report_scoped(
    source_title: &str,
    format: &str,
    frames: &ReportFrames,
    scope: &Arc<Scope>,
    meta: ReportScopeMeta<'_>,
) -> String {
    let mut scan = Scan::new(frames.ids.clone());
    let mut total_bytes = 0u64;
    let mut truncated = 0usize;
    let mut min_ts: Option<i128> = None;
    let mut max_ts: Option<i128> = None;
    let mut proto_stats: BTreeMap<&str, (usize, u64)> = BTreeMap::new();
    let mut recorded_frames = 0usize;
    for idx in 0..scan.candidates.len() {
        let id = scan.candidates[idx];
        let Some(frame) = frames.metadata.get(&id) else {
            continue;
        };
        let pkt = &frame.packet;
        scan.observe_frame(
            id,
            pkt,
            frame.attribution.clone(),
            frame.captured,
            frame.format,
            || match &frame.hydrated {
                Some(raw) => Ok(Cow::Borrowed(raw.as_slice())),
                None => frames.raw.read(id),
            },
            || frame.timestamp.clone(),
        );
        recorded_frames += 1;
        let bytes = u64::from(pkt.original_len);
        total_bytes += bytes;
        let entry = proto_stats.entry(pkt.protocol.as_str()).or_default();
        entry.0 += 1;
        entry.1 += bytes;
        truncated += usize::from(
            frame
                .captured
                .is_some_and(|len| len < pkt.original_len as usize),
        );
        if let Ok(Some(ts)) = frame.timestamp {
            min_ts = Some(min_ts.map_or(ts, |min| min.min(ts)));
            max_ts = Some(max_ts.map_or(ts, |max| max.max(ts)));
        }
    }
    let time_span_text = match (min_ts, max_ts) {
        (Some(start), Some(end)) => {
            let format_time = |ts| {
                crate::capture_clock::format_local(Some(ts), 3, true)
                    .unwrap_or_else(|| "未知".into())
            };
            let dur_s = (end - start) as f64 / 1_000_000_000.0;
            format!(
                "{} → {}（持续 {dur_s:.3} 秒）",
                format_time(start),
                format_time(end)
            )
        }
        _ => "未知".into(),
    };
    let mut proto_rows: Vec<_> = proto_stats.into_iter().collect();
    proto_rows.sort_by(|(a, (ac, _)), (b, (bc, _))| bc.cmp(ac).then_with(|| a.cmp(b)));

    let sampled_frames = scan.candidates.len();
    let checksum_sampled = scan.checksum_sampled;
    let inspected_frames = scan.inspected_raw;
    let raw_budget_skipped = scan.skipped_raw_budget;
    let unreadable_frames = sampled_frames - inspected_frames - raw_budget_skipped;
    let frame_limit_skipped = meta.matched_frames.saturating_sub(sampled_frames);
    let budget_skipped_frames = frame_limit_skipped + raw_budget_skipped;
    let offset = meta.remote_base_offset as u64;

    // Collect top connections before finish consumes scan
    struct ReportConn {
        protocol: &'static str,
        endpoints: String,
        frames: usize,
        fwd_bytes: u64,
        rev_bytes: u64,
        same_bytes: u64,
        total_bytes: u64,
        rtt_ms: Option<f64>,
        host: String,
        anomalies: String,
    }
    let mut top_conns: Vec<ReportConn> = scan
        .connections
        .iter()
        .map(|(key, flow)| {
            let mut flags = Vec::new();
            if flow.retransmits > 0 {
                flags.push(format!("重传 {}", flow.retransmits));
            }
            if flow.rst_count > 0 {
                flags.push(format!("RST {}", flow.rst_count));
            }
            if flow.zero_window_count > 0 {
                flags.push(format!("零窗口 {}", flow.zero_window_count));
            }
            if flow.has_refused_syn() {
                flags.push("握手被拒绝".into());
            }
            if flow.has_unanswered_syn() {
                flags.push("未响应 SYN".into());
            }
            ReportConn {
                protocol: key.protocol.label(),
                endpoints: format!("A {} ↔ B {}", key.a, key.b),
                frames: flow.group.count,
                fwd_bytes: flow.forward_bytes,
                rev_bytes: flow.reverse_bytes,
                same_bytes: flow.same_endpoint_bytes,
                total_bytes: flow.total_bytes(),
                rtt_ms: flow.handshake_rtt_ms(),
                host: flow.host_or_sni.clone().unwrap_or_else(|| "—".into()),
                anomalies: if flags.is_empty() {
                    "—".into()
                } else {
                    flags.join(" / ")
                },
            }
        })
        .collect();
    top_conns.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| b.frames.cmp(&a.frames))
            .then_with(|| a.endpoints.cmp(&b.endpoints))
            .then_with(|| a.protocol.cmp(b.protocol))
    });

    let pages = scan.finish(scope, |id| {
        frames
            .metadata
            .get(&id)
            .map_or(Ok(None), |frame| frame.timestamp.clone())
    });

    let mut md = String::with_capacity(4096);
    md.push_str("# 网络抓包分析报告\n\n");

    md.push_str("## 1. 捕获概况\n\n");
    md.push_str(&format!(
        "- **数据来源**: {}\n",
        escape_md_text(source_title)
    ));
    md.push_str(&format!(
        "- **捕获格式**: {}\n",
        format_md_code_span(format, false)
    ));
    md.push_str(&format!(
        "- **范围**　{}\n",
        escape_md_text(meta.scope_label)
    ));
    if let Some(summary) = meta.filter_summary {
        md.push_str(&format!("- **筛选条件**　{}\n", escape_md_text(summary)));
    }
    if let Some(range) = meta.time_range_label {
        md.push_str(&format!("- **时间范围**　{}\n", escape_md_text(range)));
    }
    md.push_str(&format!(
        "- **快照样本**　{recorded_frames} 帧（原始长度合计 {}），其中已知截断 {truncated} 帧\n",
        inspector_stream::format_byte_size(total_bytes)
    ));
    md.push_str(&format!("- **样本时间跨度**　{time_span_text}\n"));
    md.push_str(&format!(
        "- **深度分析范围**　已检查 {inspected_frames} / {} 帧（范围命中）；样本中不可读取或缺少原始数据 {unreadable_frames} 帧；预算跳过 {budget_skipped_frames} 帧（帧数上限跳过 {frame_limit_skipped} 帧，原始字节预算跳过 {raw_budget_skipped} 帧）\n\n",
        meta.matched_frames
    ));

    md.push_str("## 2. 协议层次分布\n\n");
    if proto_rows.is_empty() {
        md.push_str("暂无报文记录。\n\n");
    } else {
        md.push_str("| 协议 | 报文数 | 占比 | 字节数 |\n");
        md.push_str("| --- | ---: | ---: | ---: |\n");
        for (proto, (count, bytes)) in &proto_rows {
            let pct = *count as f64 * 100.0 / recorded_frames as f64;
            md.push_str(&format!(
                "| {} | {} | {:.1}% | {} |\n",
                escape_md_text(theme::protocol_display_label(proto).as_ref()),
                theme::grouped_u64(*count as u64),
                pct,
                inspector_stream::format_byte_size(*bytes)
            ));
        }
        md.push('\n');
    }

    md.push_str("## 3. 主要双向连接\n\n");
    if inspected_frames == 0 {
        md.push_str("当前范围无可检证报文。\n\n");
    } else if top_conns.is_empty() {
        md.push_str("已检查范围内未识别出 TCP/UDP 双向连接。\n\n");
    } else {
        md.push_str("| 协议 | 端点 | 帧数 | A → B / B → A / 同一端点字节 | 三次握手耗时（含 SYN→SYN-ACK） | 主机 / 域名 | 异常 |\n");
        md.push_str("| --- | --- | ---: | ---: | ---: | --- | --- |\n");
        for conn in top_conns.iter().take(20) {
            let rtt = conn
                .rtt_ms
                .map_or_else(|| "—".into(), |ms| format!("{ms:.2} ms"));
            md.push_str(&format!(
                "| {} | {} | {} | {} / {} / {} | {} | {} | {} |\n",
                escape_md_text(conn.protocol),
                format_md_code_span(&conn.endpoints, true),
                conn.frames,
                inspector_stream::format_byte_size(conn.fwd_bytes),
                inspector_stream::format_byte_size(conn.rev_bytes),
                inspector_stream::format_byte_size(conn.same_bytes),
                rtt,
                escape_md_text(&conn.host),
                escape_md_text(&conn.anomalies),
            ));
        }
        if top_conns.len() > 20 {
            md.push_str(&format!(
                "\n*注：共识别出 {} 条连接，以上仅列前 20 条。*\n",
                top_conns.len()
            ));
        }
        md.push('\n');
    }

    md.push_str("## 4. 协议事务摘要\n\n");
    if inspected_frames == 0 {
        md.push_str("当前范围无可检证报文。\n\n");
    } else if pages.transactions.is_empty() {
        md.push_str("已检查范围内未识别出 DNS / ICMP / TLS / HTTP 协议事务。\n\n");
    } else {
        md.push_str("| 事务 | 摘要与证据帧 | 证据帧数 | 响应首字节耗时（HTTP） |\n");
        md.push_str("| --- | --- | ---: | ---: |\n");
        for tx in pages.transactions.iter().take(50) {
            md.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                escape_md_text(&tx.primary),
                escape_md_text(&tx.inspector_secondary(offset)),
                tx.evidence_count,
                match tx.presentation {
                    RowPresentation::Transaction {
                        protocol: "HTTP",
                        rtt_ns: Some(ns),
                        ..
                    } => format!("{:.2} ms", ns as f64 / 1_000_000.0),
                    _ => "—".into(),
                },
            ));
        }
        if pages.transactions.len() > 50 {
            md.push_str(&format!(
                "\n*注：共记录 {} 条事务，以上仅列前 50 条。*\n",
                pages.transactions.len()
            ));
        }
        md.push('\n');
    }

    md.push_str("## 5. 专家诊断与异常事件\n\n");
    let checksum_errors = pages
        .diagnostics
        .iter()
        .filter(|row| matches!(row.primary.as_str(), "校验和异常" | "Checksum Error"))
        .count();
    md.push_str(&format!(
        "校验和抽样 {checksum_sampled} 帧，发现 {checksum_errors} 帧异常。\n\n"
    ));
    if inspected_frames == 0 {
        md.push_str("当前范围无可检证报文。\n");
    } else if pages.diagnostics.is_empty() {
        md.push_str("已检查范围内未发现明显异常。\n");
    } else {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for d in pages.diagnostics.iter() {
            *counts.entry(d.primary.as_str()).or_default() += 1;
        }
        md.push_str("### 分类统计\n\n");
        for (kind, count) in counts {
            md.push_str(&format!("- **{}**: {} 条\n", escape_md_text(kind), count));
        }
        md.push_str("\n### 事件明细\n\n");
        for d in pages.diagnostics.iter().take(50) {
            let joined = d
                .payload
                .detail
                .replace("\r\n", " · ")
                .replace(['\r', '\n'], " · ");
            md.push_str(&format!(
                "- **{}** ({}): {}\n",
                escape_md_text(&d.primary),
                escape_md_text(&d.inspector_secondary(offset)),
                escape_md_text(&joined),
            ));
        }
        if pages.diagnostics.len() > 50 {
            md.push_str(&format!(
                "\n*注：共检测到 {} 条诊断事件，以上仅列前 50 条。*\n",
                pages.diagnostics.len()
            ));
        }
    }

    md.push_str("\n## 6. 进程归属\n\n");
    if let Some(summary) = meta.process_summary {
        md.push_str(&format!("{}\n\n", escape_md_text(summary)));
    }
    if pages.processes.is_empty() {
        md.push_str("快照样本无进程归属记录。\n");
    } else {
        md.push_str("| 进程 | 归属来源 | 关联帧数 |\n| --- | --- | ---: |\n");
        for process in pages.processes.iter().take(20) {
            md.push_str(&format!(
                "| {} | {} | {} |\n",
                escape_md_text(&process.primary),
                escape_md_text(&process.secondary),
                process.evidence_count,
            ));
        }
        if pages.processes.len() > 20 {
            md.push_str(&format!(
                "\n共 {} 项，以上列出前 20 项。\n",
                pages.processes.len()
            ));
        }
    }

    md
}

// The first pass may yield under load. Exercise the real incremental scan
// and require it to finish before checking any results in fixture tests.
#[cfg(test)]
pub(in crate::analyzer) fn completed_analysis(app: &Analyzer, ctx: &egui::Context, mode: AnalysisMode) -> AnalysisPage {
    for _ in 0..200 {
        let page = app.analysis_page(ctx, mode);
        if !page.pending {
            return page;
        }
    }
    panic!("bounded analysis page did not finish");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(ctx: &egui::Context, path: &str) -> Analyzer {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(source::open(&path).unwrap(), "fixture".into());
        app.selection = Some((-1.0, 60.0));
        app.rebuild_filter();
        app
    }

    use super::completed_analysis as page;

    #[test]
    fn connection_rows_keep_their_stride_and_separate_actions() {
        use crate::i18n::Language;
        for lang in [Language::En, Language::ZhCn] {
            let ctx = egui::Context::default();
            let app = open(&ctx, "../cli/fixtures/analysis-demo.pcap");
            crate::analyzer::presentation::change(&ctx, |s| s.language = lang);
            let connections = page(&app, &ctx, AnalysisMode::Connections);
            let flow = connections.rows.iter().find(|row| row.is_flow()).unwrap();
            let display = SelectionDisplay {
                domain_hint: Some("example.test".into()),
                display_id_offset: 0,
            };
            for dpi in [1.0, 1.25, 1.5, 1.75, 2.0] {
                for width in [298.0, 360.0, 759.0, 760.0, 2010.0] {
                    let mut input = egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 300.0))),
                        ..Default::default()
                    };
                    input.viewports.get_mut(&egui::ViewportId::ROOT).unwrap()
                        .native_pixels_per_point = Some(dpi);
                    let wide = width >= WIDE_ANALYSIS;
                    let output = ctx.run(input, |ctx| {
                        egui::CentralPanel::default().frame(egui::Frame::new()).show(ctx, |ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            let metrics = ConnectionMetrics::measure(ui, lang);
                            let size = Vec2::new(width - RESULT_GUTTER, 44.0);
                            if wide {
                                result_heading(ui, AnalysisMode::Connections, size.x, metrics);
                            }
                            let start = ui.cursor().top();
                            for i in 0..3 {
                                show_result_row(ui, flow, i, false, size, wide, &display, metrics);
                            }
                            assert!((ui.cursor().top() - start - 3.0 * size.y).abs() < 0.25);
                        });
                    });
                    if width >= 360.0 {
                        let buttons: Vec<_> = output.shapes.iter().filter_map(|s| match &s.shape {
                            egui::Shape::Rect(r) if (r.rect.height() - theme::COMPACT_HEIGHT).abs() < 1.0
                                && r.rect.width() > 35.0 && r.rect.width() < 160.0 => Some(r.rect),
                            _ => None,
                        }).collect();
                        assert_eq!(buttons.len(), 6, "{lang:?} {dpi} {width}");
                        for pair in buttons.chunks_exact(2) {
                            assert!(pair[1].left() - pair[0].right() >= 3.0, "{pair:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_refresh_cannot_retarget_a_pressed_connection_action() {
        let ctx = egui::Context::default();
        let app = open(&ctx, "../../fixtures/demo_traffic.pcap");
        let page = page(&app, &ctx, AnalysisMode::Connections);
        let rows = &page.rows;
        assert!(rows[0].payload.id != rows[1].payload.id);
        let size = Vec2::new(940., 44.);
        let render = |row: &AnalysisRow, events| {
            let mut action = None;
            let mut filter = Pos2::ZERO;
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(960., 120.))),
                events,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().frame(egui::Frame::new()).show(ctx, |ui| {
                    let metrics = ConnectionMetrics::measure(ui, crate::i18n::current(ctx));
                    let cell = connection_columns(Rect::from_min_size(ui.cursor().min, size), metrics)[6];
                    filter = Pos2::new(cell.left() + metrics.filter / 2., cell.center().y);
                    let display = SelectionDisplay { domain_hint: None, display_id_offset: 0 };
                    action = show_result_row(ui, row, 0, false, size, true, &display, metrics);
                });
            });
            (action, filter)
        };
        let (_, filter) = render(&rows[0], vec![]);
        for pos in [filter, Pos2::new(35., 22.), Pos2::new(915., 22.)] {
            let click = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            render(&rows[0], vec![]);
            render(&rows[0], vec![egui::Event::PointerMoved(pos), click(true)]);
            assert!(render(&rows[1], vec![click(false)]).0.is_none(), "row changed at {pos:?}");
            render(&rows[1], vec![click(true)]);
            assert!(render(&rows[1], vec![click(false)]).0.is_some(), "valid click at {pos:?}");
        }
    }

    #[test]
    fn live_report_catches_up_only_on_click_for_a_compatible_append() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let data = source::sample().raw(0).unwrap();
        let source = SourceMetadata { backend: "synthetic".into(), interface: None, clock: None };
        let obs = |i| Observation {
            timestamp_ticks: Some(i),
            ticks_per_second: Some(200),
            timestamp_offset_seconds: Some(0),
            section: 0,
            interface_id: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data: data.clone(),
        };
        let mut session = Session::new_live(source.clone()).unwrap();
        session.append_live((0..100).map(obs).collect()).unwrap();
        app.load(session, "synthetic".into());
        app.follow_live = true;
        app.remote_appending = true;
        app.selection = None;
        app.view = (0., 30.);
        app.rebuild_filter();
        assert_eq!(app.analysis_report_snapshot().unwrap().matched_frames, 100);
        for i in 100..110 {
            let batch = source::PreparedLiveBatch::plain(source.clone(), vec![obs(i)]).unwrap();
            app.commit_capture_batch(batch);
            assert!(app.analysis_report_available());
            assert!(app.analysis_report_snapshot().is_err(), "stale snapshot accepted");
            if i != 109 {
                app.rebuild_filter();
                assert!(app.analysis_report_available());
            }
        }
        app.selection = Some((0., 1.));
        assert!(!app.analysis_report_available());
        app.selection = None;
        app.replay_active = true;
        assert!(!app.analysis_report_available());
        app.replay_active = false;
        app.pending_frame_query = Some(app.analysis_scope().unwrap().query);
        assert!(!app.analysis_report_available());
        app.pending_frame_query = None;
        app.handle_analysis_report_action(&ctx, ReportAction::CopyReportMarkdown);
        assert_eq!(app.analysis_report_jobs.len(), 1);
        assert_eq!(app.analysis_report_snapshot().unwrap().matched_frames, 110);
    }

    #[test]
    fn rich_results_paint_responsive_tables_domain_hints_and_absolute_diagnostics() {
        let ctx = egui::Context::default();
        let mut app = open(&ctx, "../cli/fixtures/analysis-demo.pcap");
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let connections = page(&app, &ctx, AnalysisMode::Connections);
        let ObjectId::Flow(key) = connections.rows[0].payload.id else {
            panic!("expected an observed connection");
        };
        let mut relations = protocol_analyzer_core::relations::SessionRelations::default();
        relations
            .ip_to_host
            .insert(key.b.ip(), "resolved.example".into());
        let resolve = |ip: &str| relations.resolve_ip_str(ip);
        let mut render = |mode, width, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 450.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            app.show_analysis_report_header(ui);
                            app.show_diagnostics_results(ui, mode, Some(&resolve), 195_000);
                        });
                },
            )
        };
        let find = |output: &egui::FullOutput, value: &str| {
            output.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text)
                    if text.galley.text().contains(value) && !text.galley.elided =>
                {
                    Some(text.pos + text.galley.size() * 0.5)
                }
                _ => None,
            })
        };
        let narrow = render(AnalysisMode::Connections, 759.0, vec![]);
        assert!(find(&narrow, "双向流量").is_none());
        assert!(find(&narrow, "resolved.example").is_some());
        assert!(find(&narrow, "仅看此连接").is_some());

        let wide = render(AnalysisMode::Connections, 760.0, vec![]);
        assert!(find(&wide, "双向流量").is_some());
        assert!(find(&wide, "resolved.example").is_some());
        let button = find(&wide, "仅看此连接").expect("connection filter button");
        let click = |pressed| egui::Event::PointerButton {
            pos: button,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = render(
            AnalysisMode::Connections,
            760.0,
            vec![egui::Event::PointerMoved(button), click(true)],
        );
        let _ = render(AnalysisMode::Connections, 760.0, vec![click(false)]);
        assert_eq!(
            take_inspector_actions(&ctx),
            [InspectorUiAction::FilterFlow(key)]
        );

        let transactions = render(AnalysisMode::Transactions, 760.0, vec![]);
        let status = find(&transactions, "唯一请求候选").expect("DNS pairing status");
        let rcode = find(&transactions, "响应码 NOERROR").expect("DNS response code");
        assert!(status.y < rcode.y);
        assert!(find(&transactions, "耗时").is_some());

        let diagnostics = render(AnalysisMode::Diagnostics, 760.0, vec![]);
        assert!(find(&diagnostics, "已检查 6 / 6 帧").is_some());
        assert!(find(&diagnostics, "快照最大帧号").is_none());
        assert!(find(&diagnostics, "捕获质量").is_some());
        assert!(find(&diagnostics, "证据不足").is_some());
        assert!(find(&diagnostics, "报文 #195005").is_some());

        let compact = render(AnalysisMode::Connections, 298.0, vec![]);
        let header = find(&compact, "复制分析摘要").expect("report action");
        let row_menu = compact
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "⋯" => {
                    Some(text.pos + text.galley.size() * 0.5)
                }
                _ => None,
            })
            .filter(|pos| pos.y > header.y + 24.0)
            .min_by(|a, b| a.y.total_cmp(&b.y))
            .expect("connection action menu");
        let pointer = |pressed| egui::Event::PointerButton {
            pos: row_menu,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = render(
            AnalysisMode::Connections,
            298.0,
            vec![egui::Event::PointerMoved(row_menu), pointer(true)],
        );
        let _ = render(AnalysisMode::Connections, 298.0, vec![pointer(false)]);
        let open = render(AnalysisMode::Connections, 298.0, vec![]);
        assert!(find(&open, "追踪流").is_some());
    }

    #[test]
    fn process_roles_count_the_same_frame_once() {
        let mut group = Group::default();
        group.note_process(1298658, false);
        group.note_process(1298658, true);
        group.note_process(1298659, true);
        assert_eq!(group.count, 2);
        assert_eq!(group.process_roles, 3);
        assert_eq!(
            group.evidence,
            [(1298658, "捕获及有效进程归属"), (1298659, "有效进程归属")]
        );
    }

    #[test]
    fn same_captured_and_effective_identity_is_one_process_row() {
        use protocol_analyzer_core::{
            pktap::{ProcessAttribution, ProcessIdentity},
            Observation, ObservedFrame, SourceMetadata,
        };
        let ctx = egui::Context::default();
        let bytes = source::sample().raw(0).unwrap();
        let identity = ProcessIdentity {
            pid: Some(42),
            name: Some("same".into()),
        };
        let frame = ObservedFrame {
            observation: Observation {
                timestamp_ticks: Some(1),
                ticks_per_second: Some(1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: bytes.len() as u32,
                data: bytes,
            },
            attribution: Some(ProcessAttribution {
                process: Some(identity.clone()),
                effective_process: Some(identity),
            }),
            direction: None,
        };
        let mut session = Session::new_live(SourceMetadata {
            backend: "synthetic".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session.append_live_evidenced(vec![frame]).unwrap();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "test".into());
        app.selection = Some((0.0, 10.0));
        app.rebuild_filter();
        let result = page(&app, &ctx, AnalysisMode::Processes);
        assert_eq!(result.rows.len(), 1);
        assert_eq!(result.rows[0].evidence_count, 1);
        assert_eq!(result.rows[0].payload.evidence, [(0, "捕获及有效进程归属")]);
        assert!(result.rows[0].secondary.contains("有效进程"));
    }

    #[test]
    fn continuous_appends_complete_a_bounded_snapshot_and_keep_it_during_refresh() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let ctx = egui::Context::default();
        let bytes = source::sample().raw(0).unwrap();
        let observation = || Observation {
            timestamp_ticks: Some(1),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        };
        let mut session = Session::new_live(SourceMetadata {
            backend: "synthetic".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live((0..(FRAME_LIMIT + 88)).map(|_| observation()).collect())
            .unwrap();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "test".into());
        app.selection = Some((0.0, 10.0));
        app.rebuild_filter();
        let initial = app.analysis_page(&ctx, AnalysisMode::Processes);
        assert!(initial.pending);
        let mut complete = None;
        for _ in 0..500 {
            app.session.append_live(vec![observation()]).unwrap();
            app.rebuild_filter();
            let result = app.analysis_page(&ctx, AnalysisMode::Processes);
            if !result.pending {
                complete = Some(result);
                break;
            }
        }
        let result = complete.expect("continuous appends must not restart the scan");
        assert_eq!(result.examined, FRAME_LIMIT);
        assert_eq!(result.through, Some(FRAME_LIMIT - 1));
        assert!(!result.rows.is_empty());
        let cache = ctx.data_mut(|data| {
            data.get_temp_mut_or_default::<Arc<std::sync::Mutex<AnalysisCache>>>(egui::Id::new(
                CACHE_ID,
            ))
            .clone()
        });
        // Within the adaptive cooldown, no rescan starts yet.
        cache.lock().unwrap().completed_at =
            Some(std::time::Instant::now() - LIVE_REFRESH_COOLDOWN / 2);
        let throttled = app.analysis_page(&ctx, AnalysisMode::Processes);
        assert!(!throttled.pending);
        assert_eq!(throttled.rows.len(), result.rows.len());

        // After the adaptive cooldown elapses, SWR keeps previous rows visible while rescanning,
        // and suppresses the "正在更新" badge until the active scan exceeds 450ms.
        let cooldown = crate::swr::adaptive_interval(
            LIVE_REFRESH_COOLDOWN,
            cache.lock().unwrap().last_scan_duration,
            2,
            LIVE_REFRESH_COOLDOWN_MAX,
        );
        cache.lock().unwrap().completed_at =
            Some(std::time::Instant::now() - cooldown - Duration::from_millis(50));
        let refreshing = app.analysis_page(&ctx, AnalysisMode::Processes);
        assert!(refreshing.pending);
        assert!(!refreshing.show_updating);
        assert_eq!(refreshing.through, result.through);
        assert_eq!(refreshing.rows.len(), result.rows.len());

        cache.lock().unwrap().updating_notice.restart(
            std::time::Instant::now() - UPDATING_BADGE_DELAY - Duration::from_millis(20),
        );
        let slow_refresh = app.analysis_page(&ctx, AnalysisMode::Processes);
        assert!(slow_refresh.pending);
        assert!(slow_refresh.show_updating);

        // Panning to a different time range within the same session also retains SWR rows.
        app.selection = Some((0.0, 5.0));
        app.rebuild_filter();
        let panned = app.analysis_page(&ctx, AnalysisMode::Processes);
        assert!(panned.pending);
        assert!(!panned.show_updating);
        assert_eq!(panned.rows.len(), result.rows.len());
    }

    #[test]
    fn dns_modes_match_existing_offline_evidence_and_inspector_opens_the_same_raw_frame() {
        let ctx = egui::Context::default();
        let mut app = open(&ctx, "../cli/fixtures/analysis-demo.pcap");
        let tx = page(&app, &ctx, AnalysisMode::Transactions);
        assert_eq!((tx.examined, tx.total, tx.limited), (6, 6, false));
        let expected = [
            ("唯一请求候选", vec![(1, "响应"), (0, "请求候选")]),
            (
                "多个请求候选",
                vec![(4, "响应"), (2, "请求候选"), (3, "请求候选")],
            ),
            ("无请求候选", vec![(5, "响应")]),
        ];
        assert_eq!(tx.rows.len(), expected.len());
        for (row, (label, evidence)) in tx.rows.iter().zip(expected) {
            assert_eq!(row.primary, "DNS · www.example.com");
            let frame_id = evidence[0].0;
            let clock = crate::capture_clock::format_local(
                app.session.packet_timestamp_ns(frame_id),
                0,
                false,
            )
            .unwrap();
            assert!(
                row.secondary
                    .starts_with(&format!("{clock} · #{} · A · NOERROR", frame_id + 1)),
                "unexpected DNS secondary: {}",
                row.secondary
            );
            assert!(
                row.secondary.ends_with(&format!(" · {label}")),
                "unexpected DNS secondary suffix: {}",
                row.secondary
            );
            assert!(
                row.payload.detail.contains("类型 A (1)"),
                "DNS detail should display human qtype name: {}",
                row.payload.detail
            );
            assert_eq!(row.payload.evidence, evidence);
        }
        let diagnostics = page(&app, &ctx, AnalysisMode::Diagnostics);
        let dns_diags: Vec<_> = diagnostics
            .rows
            .iter()
            .filter(|r| r.primary != "校验和异常")
            .collect();
        assert_eq!(dns_diags.len(), 2);
        assert!(diagnostics
            .rows
            .iter()
            .filter(|r| r.primary == "校验和异常")
            .all(|r| r.payload.detail.contains("offload")));
        let flows = page(&app, &ctx, AnalysisMode::Connections);
        assert_eq!(flows.rows.len(), 1);
        assert!(flows.rows[0].payload.detail.contains("A → B  3   B → A  3"));
        assert_eq!(flows.rows[0].evidence_count, 6);
        let processes = page(&app, &ctx, AnalysisMode::Processes);
        assert_eq!(processes.rows.len(), 1);
        assert_eq!(processes.rows[0].primary, "归属未知");

        app.activate_analysis_row(&ctx, &tx.rows[0]);
        assert!(app.analysis_row_active(&ctx, &tx.rows[0]));
        let run = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 620.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| app.inspector(ui));
                },
            )
        };
        let out = run(&mut app, Vec::new());
        let cursor = out
            .shapes
            .iter()
            .find_map(|shape| {
                if let egui::Shape::Text(text) = &shape.shape {
                    if text.galley.text() == "#2 · 响应 · UDP" {
                        return Some(Rect::from_min_size(text.pos, text.galley.size()).center());
                    }
                }
                None
            })
            .expect("response is a rendered link");
        let click = |pressed| egui::Event::PointerButton {
            pos: cursor,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        run(
            &mut app,
            vec![egui::Event::PointerMoved(cursor), click(true)],
        );
        run(&mut app, vec![click(false)]);
        assert_eq!(app.selected, Some(1));
        assert!(app.drawer_open);
        assert_eq!(
            app.detail_snapshot.as_ref().unwrap().raw.as_ref().unwrap(),
            &app.session.raw(1).unwrap()
        );

        app.selection = Some((20.0, 25.0));
        app.rebuild_filter();
        app.activate_analysis_row(&ctx, &tx.rows[0]);
        assert_eq!(
            app.selected,
            Some(1),
            "a stale result cannot overwrite frame selection"
        );
    }

    #[test]
    fn inspector_returns_to_original_dns_object_after_opening_a_same_flow_frame() {
        let ctx = egui::Context::default();
        ctx.style_mut(|style| style.animation_time = 0.0);
        let mut app = open(&ctx, "../cli/fixtures/analysis-demo.pcap");
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let transactions = page(&app, &ctx, AnalysisMode::Transactions);
        let origin = &transactions.rows[0];
        assert_eq!(origin.payload.evidence, vec![(1, "响应"), (0, "请求候选")]);
        let selection = app.selection;
        let view = app.view;
        let list = app.filtered_page(0, 20);
        let run = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 620.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| app.inspector(ui));
                },
            )
        };
        let position = |out: &egui::FullOutput, prefix: &str| {
            out.shapes.iter().find_map(|shape| {
                let egui::Shape::Text(t) = &shape.shape else {
                    return None;
                };
                let r = t.galley.rect.translate(t.pos.to_vec2());
                (t.galley.text().starts_with(prefix) && shape.clip_rect.contains(r.center()))
                    .then(|| r.center())
            })
        };
        let click = |app: &mut Analyzer, label: &str| {
            let out = run(app, vec![]);
            let pos = position(&out, label).unwrap_or_else(|| panic!("missing visible {label}"));
            let down = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            run(app, vec![egui::Event::PointerMoved(pos), down(true)]);
            run(app, vec![down(false)]);
        };

        app.activate_analysis_row(&ctx, origin);
        click(&mut app, "#2 · 响应");
        assert_eq!(app.selected, Some(1));
        assert!(app.analysis_row_active(&ctx, origin));
        click(&mut app, "追踪流");
        click(&mut app, "#3");
        assert_eq!(
            app.selected,
            Some(2),
            "same flow, outside the selected transaction evidence"
        );
        assert_eq!(
            app.detail_snapshot.as_ref().unwrap().raw.as_ref().unwrap(),
            &app.session.raw(2).unwrap()
        );
        assert!(app.analysis_row_active(&ctx, origin));
        assert!(!app.analysis_row_active(&ctx, &transactions.rows[1]));
        let frame = run(&mut app, vec![]);
        let back = position(&frame, "← 返回事务详情").unwrap();
        let target = position(&frame, "#2 · DNS · www.example.com").unwrap();
        assert!(back.x < target.x && (back.y - target.y).abs() < 1.0);
        assert!(!frame.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Text(text)
                if text.galley.text() == "#2 · DNS · www.example.com" && text.galley.elided)
        }));
        click(&mut app, "#2 · DNS · www.example.com");
        assert!(app.analysis_row_active(&ctx, origin));
        assert_eq!(app.selection, selection);
        assert_eq!(app.view, view);
        assert_eq!(app.filtered_page(0, 20), list);

        app.activate_frame(1);
        app.refresh_detail_snapshot();
        assert!(!app.analysis_row_active(&ctx, origin));
        assert!(
            position(&run(&mut app, vec![]), "← 返回事务详情").is_none(),
            "opening the same frame directly from the workbench starts a new route"
        );

        app.activate_analysis_row(&ctx, origin);
        click(&mut app, "#2 · 响应");
        app.selection = None;
        app.rebuild_filter();
        assert!(
            position(&run(&mut app, vec![]), "← 返回事务详情").is_none(),
            "clearing the selection invalidates the original analysis scope"
        );
        assert_eq!(app.selected, Some(1));

        app.selection = selection;
        app.rebuild_filter();
        let transactions = page(&app, &ctx, AnalysisMode::Transactions);
        app.activate_analysis_row(&ctx, &transactions.rows[0]);
        click(&mut app, "#2 · 响应");
        app.switch_analysis(&ctx, AnalysisMode::Diagnostics);
        assert_eq!(app.diagnostics_mode, AnalysisMode::Diagnostics);
        assert_eq!(
            app.selected,
            Some(1),
            "changing result mode preserves the raw frame"
        );
        assert!(app.drawer_open);
        assert!(position(&run(&mut app, vec![]), "← 返回事务详情").is_none());
        assert!(app.analysis_selection(&ctx).is_none());

        let processes = page(&app, &ctx, AnalysisMode::Processes);
        app.activate_analysis_row(&ctx, &processes.rows[0]);
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/coursework_attribution.pcapng");
        app.load_file(source::open(&path).unwrap(), path);
        app.activate_frame(1);
        app.refresh_detail_snapshot();
        app.activate_analysis_row(&ctx, &processes.rows[0]);
        assert_eq!(app.selected, Some(1));
        assert!(app.analysis_selection(&ctx).is_none());
        assert!(position(&run(&mut app, vec![]), "← 返回").is_none());
    }

    #[test]
    fn process_and_diagnostic_rows_follow_documented_capture_facts() {
        let ctx = egui::Context::default();
        let app = open(&ctx, "../../fixtures/coursework_attribution.pcapng");
        let processes = page(&app, &ctx, AnalysisMode::Processes);
        assert_eq!(processes.total, 7);
        assert!(processes
            .rows
            .iter()
            .any(|row| row.primary.contains("demo-curl")));
        assert!(processes
            .rows
            .iter()
            .any(|row| row.primary.contains("demo-ping")));
        assert!(processes
            .rows
            .iter()
            .flat_map(|row| &row.payload.evidence)
            .all(|&(id, _)| app.filtered_contains(id)));

        let diagnostics_ctx = egui::Context::default();
        let app = open(
            &diagnostics_ctx,
            "../../fixtures/protocol_decode_cases.pcapng",
        );
        let diagnostics = page(&app, &diagnostics_ctx, AnalysisMode::Diagnostics);
        let truncated = diagnostics
            .rows
            .iter()
            .find(|row| row.primary == "捕获截断")
            .expect("fixture contains a truncated record");
        let id = truncated.payload.evidence[0].0;
        assert!(app.session.raw(id).unwrap().len() < app.session.packets[id].original_len as usize);
    }

    #[test]
    fn connection_and_process_frames_keep_a_visible_origin() {
        let ctx = egui::Context::default();
        let mut app = open(&ctx, "../../fixtures/coursework_attribution.pcapng");
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let routes = [
            (
                AnalysisMode::Connections,
                "192.0.2.10:51514 ↔ 203.0.113.24:443",
                "← 返回连接详情",
                "TCP · 接口 0 · 192.0.2.10:51514 ↔ 203.0.113.24:443",
            ),
            (
                AnalysisMode::Processes,
                "demo-curl · 41001",
                "← 返回进程详情",
                "demo-curl · 41001",
            ),
        ];
        for (mode, primary, back, identity) in routes {
            let results = page(&app, &ctx, mode);
            let origin = results
                .rows
                .iter()
                .find(|row| row.primary == primary)
                .unwrap();
            let (frame, _) = origin.payload.evidence[0];
            assert_eq!(frame, 0);
            app.activate_analysis_row(&ctx, origin);
            app.open_inspector_frame(frame, true);
            app.refresh_detail_snapshot();
            assert!(app.analysis_row_active(&ctx, origin));
            let out = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 620.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| app.inspector(ui));
                },
            );
            for expected in [back, identity] {
                assert!(out.shapes.iter().any(|shape| {
                    matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == expected)
                }), "missing {expected}");
            }
        }
    }

    #[test]
    fn analysis_exposes_a_partial_page_with_bounded_evidence_and_preserves_filters() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let ctx = egui::Context::default();
        let mut app = open(&ctx, "../cli/fixtures/analysis-demo.pcap");
        let raw = app.session.raw(0).unwrap();
        let mut session = Session::new_live(SourceMetadata {
            backend: "analysis cap test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        let total_frames = FRAME_LIMIT as u64 + 88;
        session
            .append_live(
                (0..total_frames)
                    .map(|i| Observation {
                        timestamp_ticks: Some(i),
                        ticks_per_second: Some(10_000),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: raw.len() as u32,
                        data: raw.clone(),
                    })
                    .collect(),
            )
            .unwrap();
        app.load(session, "bounded synthetic frames".into());
        app.selection = Some((-1.0, 2.0));
        app.rebuild_filter();
        let flows = page(&app, &ctx, AnalysisMode::Connections);
        assert_eq!(
            (flows.examined, flows.total, flows.limited),
            (FRAME_LIMIT, total_frames as usize, true)
        );
        assert_eq!(flows.rows[0].evidence_count, FRAME_LIMIT);
        assert_eq!(flows.rows[0].payload.evidence.len(), EVIDENCE_LIMIT);
        app.apply_packet_filters(
            PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("TCP".into()),
                }],
            )
            .unwrap(),
        );
        let filtered = page(&app, &ctx, AnalysisMode::Connections);
        assert_eq!((filtered.examined, filtered.total), (0, 0));
        assert!(filtered.rows.is_empty());
    }

    fn ones_complement_16(bytes: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut chunks = bytes.chunks_exact(2);
        for c in &mut chunks {
            sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        if let Some(&rem) = chunks.remainder().first() {
            sum += u32::from(u16::from_be_bytes([rem, 0]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn eth_ipv4(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        payload: &[u8],
        bad_ip_csum: bool,
    ) -> Vec<u8> {
        let total = (20 + payload.len()) as u16;
        let mut frame = Vec::with_capacity(14 + total as usize);
        frame.extend([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend([0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        frame.extend(0x0800u16.to_be_bytes());
        let ip_start = frame.len();
        frame.push(0x45);
        frame.push(0x00);
        frame.extend(total.to_be_bytes());
        frame.extend(0x0001u16.to_be_bytes());
        frame.extend(0x4000u16.to_be_bytes());
        frame.push(64);
        frame.push(proto);
        frame.extend([0, 0]);
        frame.extend(src);
        frame.extend(dst);
        let csum = if bad_ip_csum {
            0xdead
        } else {
            ones_complement_16(&frame[ip_start..ip_start + 20])
        };
        frame[ip_start + 10..ip_start + 12].copy_from_slice(&csum.to_be_bytes());
        frame.extend(payload);
        frame
    }

    fn tcp_seg(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = Vec::with_capacity(20 + payload.len());
        tcp.extend(sport.to_be_bytes());
        tcp.extend(dport.to_be_bytes());
        tcp.extend(seq.to_be_bytes());
        tcp.extend(ack.to_be_bytes());
        tcp.push(0x50);
        tcp.push(flags);
        tcp.extend(window.to_be_bytes());
        tcp.extend([0, 0]);
        tcp.extend([0, 0]);
        tcp.extend(payload);
        // Compute valid TCP checksum
        let mut pseudo = Vec::with_capacity(12 + tcp.len());
        pseudo.extend(src);
        pseudo.extend(dst);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend((tcp.len() as u16).to_be_bytes());
        pseudo.extend(&tcp);
        let csum = ones_complement_16(&pseudo);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        eth_ipv4(src, dst, 6, &tcp, false)
    }

    fn icmp_echo(src: [u8; 4], dst: [u8; 4], icmp_type: u8, id: u16, seq: u16) -> Vec<u8> {
        let mut icmp = vec![icmp_type, 0, 0, 0];
        icmp.extend(id.to_be_bytes());
        icmp.extend(seq.to_be_bytes());
        let csum = ones_complement_16(&icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        eth_ipv4(src, dst, 1, &icmp, false)
    }

    fn arp_ipv4(sender_mac: [u8; 6], sender_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(42);
        frame.extend([0xff; 6]);
        frame.extend(sender_mac);
        frame.extend(0x0806u16.to_be_bytes());
        frame.extend(1u16.to_be_bytes()); // Ethernet
        frame.extend(0x0800u16.to_be_bytes()); // IPv4
        frame.push(6);
        frame.push(4);
        frame.extend(1u16.to_be_bytes()); // Request
        frame.extend(sender_mac);
        frame.extend(sender_ip);
        frame.extend([0; 6]);
        frame.extend(target_ip);
        frame
    }

    fn udp_dns(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, dns: &[u8]) -> Vec<u8> {
        let udp_len = (8 + dns.len()) as u16;
        let mut udp = Vec::with_capacity(udp_len as usize);
        udp.extend(sport.to_be_bytes());
        udp.extend(dport.to_be_bytes());
        udp.extend(udp_len.to_be_bytes());
        udp.extend([0, 0]); // IPv4 optional UDP checksum 0
        udp.extend(dns);
        eth_ipv4(src, dst, 17, &udp, false)
    }

    fn http_events(segments: &[(bool, u32, u32, &[u8])]) -> Vec<L7TransactionEvent> {
        http_events_with_truncation(segments, None)
    }

    fn http_events_with_truncation(
        segments: &[(bool, u32, u32, &[u8])],
        truncation: Option<(usize, usize)>,
    ) -> Vec<L7TransactionEvent> {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let client = [192, 0, 2, 1];
        let server = [192, 0, 2, 2];
        let mut session = Session::new_live(SourceMetadata {
            backend: "HTTP framing".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                segments
                    .iter()
                    .enumerate()
                    .map(|(id, &(reply, seq, ack, payload))| {
                        let (src, dst, sport, dport) = if reply {
                            (server, client, 80, 51000)
                        } else {
                            (client, server, 51000, 80)
                        };
                        let mut data =
                            tcp_seg(src, dst, sport, dport, seq, ack, 0x18, 8192, payload);
                        let original_len = data.len() as u32;
                        if let Some((_, lost_bytes)) = truncation.filter(|&(frame, _)| frame == id)
                        {
                            data.truncate(data.len() - lost_bytes);
                        }
                        Observation {
                            timestamp_ticks: Some(id as u64),
                            ticks_per_second: Some(1000),
                            timestamp_offset_seconds: Some(0),
                            interface_id: 0,
                            section: 0,
                            linktype: 1,
                            original_len,
                            data,
                        }
                    })
                    .collect(),
            )
            .unwrap();
        let mut scan = Scan::new(Vec::new());
        for id in 0..segments.len() {
            scan.observe(&session, &RemoteHydrationCache::default(), id);
        }
        scan.transactions
            .into_iter()
            .filter_map(|event| match event {
                TransactionEvent::L7(event) if event.kind == "HTTP" => Some(event),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn http_fifo_frames_head_before_get_and_ignores_retransmissions() {
        let requests = b"HEAD /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n";
        let replies = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nOK";
        let ack = 1 + requests.len() as u32;
        let events = http_events(&[
            (false, 1, 1, requests),
            (false, 1, 1, requests),
            (true, 1, ack, replies),
            (true, 1, ack, replies),
        ]);
        assert_eq!(events.len(), 2);
        assert_eq!((&*events[0].object, &*events[0].status), ("HEAD /a", "200"));
        assert_eq!((&*events[1].object, &*events[1].status), ("GET /b", "201"));
        for event in &events {
            assert_eq!(event.evidence, [(0, "HTTP 请求"), (2, "HTTP 响应")]);
        }
        assert!(!events[0].detail.contains("HTTP Body"));
    }

    #[test]
    fn http_fifo_keeps_split_request_and_response_headers_standalone() {
        let requests = b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n";
        let response_prefix = b"HTTP/1.1 200 OK\r\nContent-Length: ";
        let response_tail = b"0\r\n\r\n";
        let ack = 1 + requests.len() as u32;
        let next = b"HTTP/1.1 204 No Content\r\n\r\n";
        let events = http_events(&[
            (false, 1, 1, requests),
            (true, 1, ack, response_prefix),
            (true, 1 + response_prefix.len() as u32, ack, response_tail),
            (
                true,
                1 + (response_prefix.len() + response_tail.len()) as u32,
                ack,
                next,
            ),
        ]);
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].evidence, [(0, "HTTP 请求")]);
        assert_eq!(events[1].evidence, [(0, "HTTP 请求")]);
        assert_eq!(events[2].evidence, [(1, "HTTP 响应")]);
        assert!(events[2].detail.contains("HTTP 首部不完整"));
        assert_eq!(events[3].evidence, [(3, "HTTP 响应")]);

        let request_prefix = b"GET /a HTTP/1.1\r\nHost: ";
        let request_tail = b"example.test\r\n\r\n";
        let events = http_events(&[
            (false, 1, 1, request_prefix),
            (false, 1 + request_prefix.len() as u32, 1, request_tail),
            (
                true,
                1,
                1 + (request_prefix.len() + request_tail.len()) as u32,
                next,
            ),
        ]);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].evidence, [(0, "HTTP 请求")]);
        assert!(events[0].detail.contains("HTTP 首部不完整"));
        assert_eq!(events[1].evidence, [(2, "HTTP 响应")]);
    }

    #[test]
    fn http_fifo_skips_a_response_shaped_body_and_pairs_at_its_sequence_end() {
        let requests = b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n";
        let imitation = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let first = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\nx",
            imitation.len() + 1
        );
        let next = b"HTTP/1.1 204 No Content\r\n\r\n";
        let second = [imitation.as_slice(), next].concat();
        let ack = 1 + requests.len() as u32;
        let server_start = u32::MAX - 20;
        let body_at = server_start.wrapping_add(first.len() as u32);
        let events = http_events(&[
            (false, 1, 1, requests),
            (true, server_start, ack, first.as_bytes()),
            (true, body_at, ack, imitation),
            (true, body_at, ack, &second), // overlapping retransmission adds the real response
            (true, body_at, ack, &second),
        ]);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].status, "200");
        assert_eq!(events[0].evidence, [(0, "HTTP 请求"), (1, "HTTP 响应")]);
        assert_eq!(events[1].status, "204");
        assert_eq!(events[1].evidence, [(0, "HTTP 请求"), (3, "HTTP 响应")]);
    }

    fn assert_http_pair(
        event: &L7TransactionEvent,
        object: &str,
        status: &str,
        request: usize,
        response: usize,
    ) {
        assert_eq!(
            (event.object.as_str(), event.status.as_str()),
            (object, status)
        );
        assert_eq!(
            event.evidence,
            [(request, "HTTP 请求"), (response, "HTTP 响应")]
        );
        assert_eq!(event.rtt_ns, Some((response - request) as i128 * 1_000_000));
        assert!(event.detail.contains(HTTP_FIRST_BYTE_LABEL));
    }

    #[test]
    fn http_fifo_pairs_two_responses_in_one_segment_after_chunked_body() {
        let a = b"GET /a HTTP/1.1\r\n\r\n";
        let b = b"GET /b HTTP/1.1\r\n\r\n";
        let replies = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
        let events = http_events(&[
            (false, 1, 1, a),
            (false, 1 + a.len() as u32, 1, b),
            (true, 1, 1 + (a.len() + b.len()) as u32, replies),
        ]);
        assert_eq!(events.len(), 2);
        assert_http_pair(&events[0], "GET /a", "200", 0, 2);
        assert_http_pair(&events[1], "GET /b", "204", 1, 2);
    }

    #[test]
    fn http_fifo_skips_response_shaped_chunk_data_across_segments() {
        let requests = b"GET /a HTTP/1.1\r\n\r\nGET /c HTTP/1.1\r\n\r\n";
        let imitation = b"HTTP/1.1 200 OK\r\n\r\n";
        let response_parts: [&[u8]; 8] = [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1",
            b"4;tag=\"x,y\"\r", // 0x14 is one byte plus the response-shaped data.
            b"\nx",
            imitation,
            b"\r",
            b"\n0\r\n\r",
            b"\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ];
        assert_eq!(imitation.len() + 1, 0x14);
        let ack = 1 + requests.len() as u32;
        let mut seq = u32::MAX - 20;
        let mut segments = vec![(false, 1, seq, requests.as_slice())];
        for (index, part) in response_parts.into_iter().enumerate() {
            segments.push((true, seq, ack, part));
            if index == 3 {
                segments.push((true, seq, ack, part)); // Retransmitted body bytes.
            }
            seq = seq.wrapping_add(part.len() as u32);
        }
        let events = http_events(&segments);
        assert_eq!(events.len(), 2);
        assert_http_pair(&events[0], "GET /a", "200", 0, 1);
        assert_http_pair(&events[1], "GET /c", "200", 0, 9);
    }

    #[test]
    fn http_fifo_resumes_keep_alive_after_chunk_trailers() {
        let a = b"GET /a HTTP/1.1\r\n\r\n";
        let b = b"GET /b HTTP/1.1\r\n\r\n";
        let first = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, CHUNKED\r\n\r\n0\r\nX-Trailer:";
        let tail = b" ok\r\n\r\n";
        let client_next = 1 + a.len() as u32;
        let server_next = 1 + (first.len() + tail.len()) as u32;
        let events = http_events(&[
            (false, 1, 1, a),
            (true, 1, client_next, first),
            (true, 1 + first.len() as u32, client_next, tail),
            (false, client_next, server_next, b),
            (
                true,
                server_next,
                client_next + b.len() as u32,
                b"HTTP/1.1 204 No Content\r\n\r\n",
            ),
        ]);
        assert_eq!(events.len(), 2);
        assert_http_pair(&events[0], "GET /a", "200", 0, 1);
        assert_http_pair(&events[1], "GET /b", "204", 3, 4);
    }

    #[test]
    fn http_fifo_checks_head_and_bodyless_status_before_chunked_framing() {
        let requests = b"HEAD /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n";
        let replies = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n";
        let events = http_events(&[
            (false, 1, 1, requests),
            (true, 1, 1 + requests.len() as u32, replies),
        ]);
        assert_eq!(events.len(), 2);
        assert_http_pair(&events[0], "HEAD /a", "200", 0, 1);
        assert_http_pair(&events[1], "GET /b", "204", 0, 1);
    }

    #[test]
    fn http_fifo_skips_chunked_request_and_reads_next_request() {
        let requests = b"POST /a HTTP/1.1\r\nTransfer-Encoding: custom; tag=\"a,b\"\r\nTransfer-Encoding: ChUnKeD\r\n\r\n1\r\nx\r\n0\r\n\r\nGET /b HTTP/1.1\r\n\r\n";
        let replies =
            b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
        let events = http_events(&[
            (false, 1, 1, requests),
            (true, 1, 1 + requests.len() as u32, replies),
        ]);
        assert_eq!(events.len(), 2);
        assert_http_pair(&events[0], "POST /a", "201", 0, 1);
        assert_http_pair(&events[1], "GET /b", "204", 0, 1);
    }

    #[test]
    fn http_fifo_keeps_paired_header_when_chunk_framing_breaks() {
        let requests = b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n";
        let header = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let next = b"HTTP/1.1 204 No Content\r\n\r\n";
        let ack = 1 + requests.len() as u32;
        let complete = b"1\r\nx\r\n0\r\n\r\n";
        let broken_chunks: &[(&[u8], u32, Option<(usize, usize)>)] = &[
            (b"10000000000000000\r\n", 0, None), // u64 overflow.
            (b"1\r\nxx\r\n0\r\n\r\n", 0, None),  // Missing chunk-data CRLF.
            (b"0\r\nInvalid trailer\r\n\r\n", 0, None),
            (complete, 1, None),         // TCP sequence gap.
            (complete, 0, Some((2, 2))), // Truncated body segment.
        ];
        for &(body, gap, truncation) in broken_chunks {
            let body_seq = 1 + header.len() as u32 + gap;
            let events = http_events_with_truncation(
                &[
                    (false, 1, 1, requests),
                    (true, 1, ack, header),
                    (true, body_seq, ack, body),
                    (true, body_seq + body.len() as u32, ack, next),
                ],
                truncation,
            );
            assert_eq!(events.len(), 2, "{body:?} {gap} {truncation:?}");
            assert_http_pair(&events[0], "GET /a", "200", 0, 1);
            assert_eq!(events[1].evidence, [(0, "HTTP 请求")]);
        }

        let first = [header.as_slice(), complete].concat();
        let events = http_events_with_truncation(
            &[
                (false, 1, 1, requests),
                (true, 1, ack, &first),
                (true, 1 + first.len() as u32, ack, next),
            ],
            Some((1, 2)), // The same segment carries the complete header and truncated body.
        );
        assert_eq!(events.len(), 2);
        assert_http_pair(&events[0], "GET /a", "200", 0, 1);
        assert_eq!(events[1].evidence, [(0, "HTTP 请求")]);
    }

    #[test]
    fn http_fifo_requires_unambiguous_chunked_headers_and_request_ack() {
        let request = b"GET /a HTTP/1.1\r\n\r\n";
        let ack = 1 + request.len() as u32;
        for (version, headers, response_ack) in [
            (
                "HTTP/1.1",
                "Transfer-Encoding: chunked\r\nContent-Length: 0\r\n",
                ack,
            ),
            ("HTTP/1.1", "Transfer-Encoding: chunked, gzip\r\n", ack),
            (
                "HTTP/1.1",
                "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
                ack,
            ),
            ("HTTP/1.0", "Transfer-Encoding: chunked\r\n", ack),
            ("HTTP/1.1", "Transfer-Encoding: chunked\r\n", ack - 1),
        ] {
            let response = format!("{version} 200 OK\r\n{headers}\r\n0\r\n\r\n");
            let events = http_events(&[
                (false, 1, 1, request),
                (true, 1, response_ack, response.as_bytes()),
            ]);
            assert_eq!(events.len(), 2, "{headers}");
            assert_eq!(events[0].evidence, [(0, "HTTP 请求")]);
            assert_eq!(events[1].evidence, [(1, "HTTP 响应")]);
            assert_eq!(events[0].rtt_ns, None);
        }
    }

    #[test]
    fn http_fifo_keeps_later_responses_standalone_after_unknown_framing() {
        let requests = b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n";
        let first = b"HTTP/1.1 200 OK\r\n\r\nconnection-close body";
        let next = b"HTTP/1.1 204 No Content\r\n\r\n";
        let ack = 1 + requests.len() as u32;
        let events = http_events(&[
            (false, 1, 1, requests),
            (true, 1, ack, first),
            (true, 1 + first.len() as u32, ack, next),
        ]);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].evidence, [(0, "HTTP 请求"), (1, "HTTP 响应")]);
        assert_eq!(events[1].evidence, [(0, "HTTP 请求")]);
        assert_eq!(events[2].evidence, [(2, "HTTP 响应")]);
    }

    #[test]
    fn http_fifo_does_not_consume_pending_requests_across_a_gap_or_truncated_frame() {
        let requests = b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n";
        let first = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        let next = b"HTTP/1.1 204 No Content\r\n\r\n";
        let ack = 1 + requests.len() as u32;
        let segments = [
            (false, 1, 1, requests.as_slice()),
            (true, 1, ack, first.as_slice()),
            (true, 1 + first.len() as u32, ack, next.as_slice()),
        ];
        let events = http_events_with_truncation(&segments, Some((1, 2)));
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].evidence, [(0, "HTTP 请求")]);
        assert_eq!(events[1].evidence, [(0, "HTTP 请求")]);
        assert_eq!(events[2].evidence, [(1, "HTTP 响应")]);
        assert_eq!(events[3].evidence, [(2, "HTTP 响应")]);

        let mut missing_byte = segments;
        missing_byte[2].1 += 1;
        let events = http_events(&missing_byte);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].evidence, [(0, "HTTP 请求"), (1, "HTTP 响应")]);
        assert_eq!(events[1].evidence, [(0, "HTTP 请求")]);
        assert_eq!(events[2].evidence, [(2, "HTTP 响应")]);
    }

    #[test]
    fn paged_range_summary_ranks_rows_and_distinguishes_empty_and_unsampled() {
        use crate::remote::range_view::{
            EndpointSummaryRow, PagedAnalytics, PagedDiagnostics, ProcessSummaryRow,
        };
        let mut analytics = PagedAnalytics {
            endpoints: (1..=65)
                .map(|i| EndpointSummaryRow {
                    address: format!("192.0.2.{i}"),
                    frames: 66 - i,
                    bytes: i * 100,
                })
                .collect(),
            processes: (1..=65)
                .map(|i| ProcessSummaryRow {
                    pid: Some(i),
                    name: Some(format!("worker|{i}")),
                    frames: i as u64,
                    bytes: (66 - i) as u64 * 10,
                })
                .collect(),
            ports: Vec::new(),
            diagnostics: PagedDiagnostics {
                truncated_frames: 3,
                malformed_frames: 7,
                bad_checksum_frames: 5,
                bad_checksum_sampled: 256,
                ..Default::default()
            },
        };
        let render = |analytics: &PagedAnalytics| {
            build_paged_range_summary_markdown(PagedRangeSummaryInput {
                source_title: "抓包 A",
                section_label: "第 2 段",
                time_range_label: "[12:00:00.000000001, 12:01:00.000000002)",
                committed_prefix: 1234,
                filter_summary: "UDP | DNS",
                analytics,
            })
        };
        let populated = render(&analytics);
        assert!(populated.starts_with("# 范围统计摘要\n"));
        for text in [
            "抓包 A",
            "第 2 段",
            "12:00:00.000000001",
            "12:01:00.000000002",
            "1,234 帧",
            "UDP \\| DNS",
            "截断帧数　3",
            "部分解析帧数　7",
            "前 256 个匹配到达帧中检出 5 帧异常（最多抽取 256 帧）",
        ] {
            assert!(populated.contains(text), "{text}");
        }
        let endpoints: Vec<_> = populated
            .lines()
            .filter(|line| line.starts_with("| 192.0.2."))
            .collect();
        let processes: Vec<_> = populated
            .lines()
            .filter(|line| line.starts_with("| worker"))
            .collect();
        assert_eq!(endpoints.len(), 64);
        assert_eq!(processes.len(), 64);
        assert_eq!(endpoints[0], "| 192.0.2.65 | 6,500 | 1 |");
        assert_eq!(processes[0], "| worker\\|65 | 65 | 65 | 10 |");
        assert!(endpoints[63].starts_with("| 192.0.2.2 |"));
        assert!(processes[63].starts_with("| worker\\|2 |"));

        analytics.diagnostics = PagedDiagnostics::default();
        let unsampled = render(&analytics);
        assert!(unsampled.contains("192.0.2.65"));
        assert!(unsampled.contains("校验和　未采样"));
        analytics.endpoints.clear();
        analytics.processes.clear();
        let empty = render(&analytics);
        assert!(empty.contains("当前范围无端点统计。"));
        assert!(empty.contains("当前范围无进程归属统计。"));
        assert!(empty.contains("截断帧数　0"));
        assert!(empty.contains("部分解析帧数　0"));
        assert!(empty.contains("校验和　未采样"));
    }

    #[test]
    fn http_fifo_handles_retransmissions_interim_responses_and_tunnel_boundaries() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let cli = [192, 0, 2, 1];
        let srv = [192, 0, 2, 2];
        let request_a = b"GET /a HTTP/1.1\r\n\r\n";
        let request_b = b"CONNECT example.test:443 HTTP/1.1\r\n\r\n";
        let continued = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
        let tunnel = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        let client_end = 11 + (request_a.len() + request_b.len()) as u32;
        let server_end = 41 + (continued.len() + tunnel.len()) as u32;
        let frames = [
            tcp_seg(cli, srv, 51000, 80, 10, 0, 2, 8192, b""),
            tcp_seg(srv, cli, 80, 51000, 40, 11, 0x12, 8192, b""),
            tcp_seg(cli, srv, 51000, 80, 11, 41, 0x18, 8192, request_a),
            tcp_seg(cli, srv, 51000, 80, 11, 41, 0x18, 8192, request_a),
            tcp_seg(
                cli,
                srv,
                51000,
                80,
                11 + request_a.len() as u32,
                41,
                0x18,
                8192,
                request_b,
            ),
            tcp_seg(srv, cli, 80, 51000, 41, client_end, 0x18, 8192, continued),
            tcp_seg(
                srv,
                cli,
                80,
                51000,
                41 + continued.len() as u32,
                client_end,
                0x18,
                8192,
                tunnel,
            ),
            tcp_seg(
                cli, srv, 51000, 80, client_end, server_end, 0x18, 8192, request_a,
            ),
            // Same endpoints, fresh SYN. Pairing starts again, then 101 shuts it down.
            tcp_seg(cli, srv, 51000, 80, 10_000, 0, 2, 8192, b""),
            tcp_seg(cli, srv, 51000, 80, 10_001, 21_000, 0x18, 8192, request_a),
            tcp_seg(
                srv,
                cli,
                80,
                51000,
                21_000,
                10_001 + request_a.len() as u32,
                0x18,
                8192,
                b"HTTP/1.1 101 Switching Protocols\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n",
            ),
        ];
        let mut session = Session::new_live(SourceMetadata {
            backend: "HTTP FIFO".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                frames
                    .into_iter()
                    .enumerate()
                    .map(|(id, data)| Observation {
                        timestamp_ticks: Some(id as u64 * 10),
                        ticks_per_second: Some(1000),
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
        let mut scan = Scan::new(Vec::new());
        for id in 0..session.packets.len() {
            scan.observe(&session, &RemoteHydrationCache::default(), id);
        }
        let http: Vec<_> = scan
            .transactions
            .iter()
            .filter_map(|event| match event {
                TransactionEvent::L7(event) if event.kind == "HTTP" => Some(event),
                _ => None,
            })
            .collect();
        assert_eq!(http.len(), 5);
        assert_eq!(http[0].primary, "GET /a · 204 · 30.00 ms");
        assert_eq!(http[0].evidence, [(2, "HTTP 请求"), (5, "HTTP 响应")]);
        assert_eq!(http[1].primary, "CONNECT example.test:443 · 200 · 20.00 ms");
        assert_eq!(http[1].evidence, [(4, "HTTP 请求"), (6, "HTTP 响应")]);
        for event in &http[2..4] {
            assert_eq!(event.status, "信息响应");
            assert_eq!(event.rtt_ns, None);
        }
        assert_eq!(http[4].primary, "GET /a · 101 · 10.00 ms");
    }

    #[test]
    fn http_fifo_keeps_overflow_as_single_frames() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let cli = [192, 0, 2, 1];
        let srv = [192, 0, 2, 2];
        let request = b"GET / HTTP/1.1\r\n\r\n";
        let response = b"HTTP/1.1 204 No Content\r\n\r\n";
        let count = HTTP_PENDING_LIMIT + 1;
        let mut frames = Vec::new();
        for index in 0..count {
            frames.push(tcp_seg(
                cli,
                srv,
                51000,
                80,
                1 + (index * request.len()) as u32,
                1,
                0x18,
                8192,
                request,
            ));
        }
        for index in 0..count {
            frames.push(tcp_seg(
                srv,
                cli,
                80,
                51000,
                1 + (index * response.len()) as u32,
                1 + (count * request.len()) as u32,
                0x18,
                8192,
                response,
            ));
        }
        let mut session = Session::new_live(SourceMetadata {
            backend: "HTTP overflow".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                frames
                    .into_iter()
                    .enumerate()
                    .map(|(id, data)| Observation {
                        timestamp_ticks: Some(id as u64),
                        ticks_per_second: Some(1000),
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
        let mut scan = Scan::new(Vec::new());
        for id in 0..session.packets.len() {
            scan.observe(&session, &RemoteHydrationCache::default(), id);
            assert!(scan
                .http
                .values()
                .all(|flow| flow.pending_len() <= HTTP_PENDING_LIMIT));
        }
        let lone: Vec<_> = scan
            .transactions
            .iter()
            .filter_map(|event| match event {
                TransactionEvent::L7(event) if event.evidence.len() == 1 => {
                    assert_eq!(event.rtt_ns, None);
                    Some(event.focus)
                }
                _ => None,
            })
            .collect();
        assert_eq!(scan.transactions.len(), HTTP_PENDING_LIMIT + 2);
        assert_eq!(lone, [HTTP_PENDING_LIMIT, count * 2 - 1]);
    }

    fn tls_client_hello_bytes(sni: &str) -> Vec<u8> {
        let sb = sni.as_bytes();
        let mut sni_data = Vec::new();
        sni_data.extend(((3 + sb.len()) as u16).to_be_bytes());
        sni_data.push(0);
        sni_data.extend((sb.len() as u16).to_be_bytes());
        sni_data.extend(sb);
        let mut exts = Vec::new();
        exts.extend(0x0000u16.to_be_bytes());
        exts.extend((sni_data.len() as u16).to_be_bytes());
        exts.extend(sni_data);
        exts.extend(0x002bu16.to_be_bytes());
        exts.extend(3u16.to_be_bytes());
        exts.extend([2, 0x03, 0x04]);
        let mut ch = Vec::new();
        ch.extend(0x0303u16.to_be_bytes());
        ch.extend([0x22; 32]);
        ch.push(0);
        ch.extend(2u16.to_be_bytes());
        ch.extend(0x1301u16.to_be_bytes());
        ch.push(1);
        ch.push(0);
        ch.extend((exts.len() as u16).to_be_bytes());
        ch.extend(exts);
        let len = ch.len();
        let mut hs = vec![
            1,
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ];
        hs.extend(ch);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    #[test]
    fn tcp_dns_transaction_rows_distinguish_messages_in_the_same_frame() {
        use protocol_analyzer_core::{Observation, SourceMetadata};

        let framed_dns = |id: u8, response: bool| {
            let mut message = vec![0, id, if response { 0x81 } else { 0x01 }, 0, 0, 1];
            message.extend([0; 6]);
            message.extend([1, b'a' + id, 0, 0, 1, 0, 1]);
            let mut framed = (message.len() as u16).to_be_bytes().to_vec();
            framed.extend(message);
            framed
        };
        let client = [192, 0, 2, 1];
        let server = [192, 0, 2, 2];
        let request = [framed_dns(1, false), framed_dns(2, false)].concat();
        let response = [framed_dns(1, true), framed_dns(2, true)].concat();
        let tcp_frames = [
            tcp_seg(client, server, 50053, 53, 10, 20, 0x18, 4096, &request),
            tcp_seg(server, client, 53, 50053, 20, 52, 0x18, 4096, &response),
        ];
        let mut session = source::Session::new_live(SourceMetadata {
            backend: "TCP DNS transaction test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                tcp_frames
                    .into_iter()
                    .enumerate()
                    .map(|(index, data)| Observation {
                        timestamp_ticks: Some(100 + index as u64 * 15),
                        ticks_per_second: Some(1000),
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
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "TCP DNS".into());
        app.selection = Some((-1.0, 10.0));
        app.rebuild_filter();
        let page = page(&app, &ctx, AnalysisMode::Transactions);
        assert_eq!(page.rows.len(), 2);
        for (ordinal, question) in ["b", "c"].into_iter().enumerate() {
            let row = page
                .rows
                .iter()
                .find(|row| row.payload.id == ObjectId::Transaction(1, "DNS", ordinal))
                .expect("separately selectable TCP DNS transaction");
            assert_eq!(row.primary, format!("DNS · {question}"));
            assert!(row.payload.detail.contains("· TCP"));
            assert!(row.secondary.contains("15.00 ms"));
            assert_eq!(row.payload.evidence, [(1, "响应"), (0, "请求候选")]);
        }
    }

    #[test]
    fn upgraded_connections_transactions_diagnostics_and_markdown_report_work_end_to_end() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let cli = [10, 0, 0, 10];
        let srv = [93, 184, 216, 34];
        let tls_ch = tls_client_hello_bytes("api.github.com");
        // Plaintext TLS Fatal Alert: handshake_failure (40)
        let tls_fatal = [0x15u8, 0x03, 0x03, 0x00, 0x02, 0x02, 40];
        // DNS query & NXDOMAIN response for missing.example
        let mut dns_q = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        dns_q.extend([7]);
        dns_q.extend(b"missing");
        dns_q.extend([7]);
        dns_q.extend(b"example");
        dns_q.extend([0, 0, 28, 0, 1]); // AAAA IN
        let mut dns_nx = dns_q.clone();
        dns_nx[2] = 0x81;
        dns_nx[3] = 0x83; // RCODE = 3 (NXDOMAIN)

        let http_req = b"GET /v1/health HTTP/1.1\r\nHost: svc.local\r\n\r\n";
        let http_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}";

        let obs = |ms: u64, data: Vec<u8>| Observation {
            timestamp_ticks: Some(ms),
            ticks_per_second: Some(1000),
            timestamp_offset_seconds: Some(1_700_000_000),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        };

        let frames = vec![
            // Flow 1: TLS handshake + RTT (SYN->SA 12ms, SA->ACK 3ms) + SNI + Retransmit + ZeroWin + Fatal Alert + RST
            obs(10, tcp_seg(cli, srv, 50001, 443, 100, 0, 0x02, 65535, &[])),
            obs(
                22,
                tcp_seg(srv, cli, 443, 50001, 500, 101, 0x12, 65535, &[]),
            ),
            obs(
                25,
                tcp_seg(cli, srv, 50001, 443, 101, 501, 0x10, 65535, &[]),
            ),
            obs(
                30,
                tcp_seg(cli, srv, 50001, 443, 101, 501, 0x18, 65535, &tls_ch),
            ),
            obs(
                40,
                tcp_seg(cli, srv, 50001, 443, 101, 501, 0x18, 65535, &tls_ch),
            ), // Retransmit
            obs(
                45,
                tcp_seg(
                    srv,
                    cli,
                    443,
                    50001,
                    501,
                    101 + tls_ch.len() as u32,
                    0x10,
                    0,
                    &[],
                ),
            ), // Zero window
            obs(
                50,
                tcp_seg(
                    srv,
                    cli,
                    443,
                    50001,
                    501,
                    101 + tls_ch.len() as u32,
                    0x18,
                    1024,
                    &tls_fatal,
                ),
            ), // Fatal alert
            obs(
                55,
                tcp_seg(
                    srv,
                    cli,
                    443,
                    50001,
                    508,
                    101 + tls_ch.len() as u32,
                    0x04,
                    0,
                    &[],
                ),
            ), // RST
            // Flow 2: HTTP GET / 200 OK
            obs(
                60,
                tcp_seg(cli, srv, 50002, 80, 1, 1, 0x18, 65535, http_req),
            ),
            obs(
                65,
                tcp_seg(
                    srv,
                    cli,
                    80,
                    50002,
                    1,
                    1 + http_req.len() as u32,
                    0x18,
                    65535,
                    http_resp,
                ),
            ),
            // Flow 3: Unanswered SYN
            obs(70, tcp_seg(cli, srv, 50003, 8443, 777, 0, 0x02, 65535, &[])),
            // ICMPv4 Echo paired (RTT = 8ms) + unpaired (无应答)
            obs(100, icmp_echo(cli, srv, 8, 0x1234, 1)),
            obs(108, icmp_echo(srv, cli, 0, 0x1234, 1)),
            obs(120, icmp_echo(cli, srv, 8, 0x1234, 2)),
            // DNS Query + NXDOMAIN response (RTT = 15ms, AAAA)
            obs(130, udp_dns(cli, [8, 8, 8, 8], 55555, 53, &dns_q)),
            obs(145, udp_dns([8, 8, 8, 8], cli, 53, 55555, &dns_nx)),
            // Bad IPv4 checksum frame
            obs(
                160,
                eth_ipv4(cli, srv, 1, &[8, 0, 0xf7, 0xff, 0, 1, 0, 9], true),
            ),
            // ARP IP-MAC conflict for 192.168.1.50
            obs(
                170,
                arp_ipv4(
                    [0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01],
                    [192, 168, 1, 50],
                    [192, 168, 1, 1],
                ),
            ),
            obs(
                175,
                arp_ipv4(
                    [0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x02],
                    [192, 168, 1, 50],
                    [192, 168, 1, 1],
                ),
            ),
        ];

        let mut session = Session::new_live(SourceMetadata {
            backend: "expert diagnostics fixture".into(),
            interface: Some("en0".into()),
            clock: None,
        })
        .unwrap();
        session.append_live(frames).unwrap();

        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "expert".into());
        app.selection = Some((-1.0, 10.0));
        app.rebuild_filter();

        // The same decoded field the Inspector shows must match its producing frame
        // through the normal session evaluator, including when L7 is absent from the summary.
        use crate::source::packet_filter::{FilterCondition, FilterRelation};
        let ipv4_frames = (0..app.session.packets.len())
            .filter(|&id| app.session.raw(id).unwrap()[12..14] == [0x08, 0x00])
            .count();
        for (name, value, expected_matches) in [
            ("EtherType", "0x0800 (IPv4)", ipv4_frames),
            ("TLS SNI", "api.github.com", 2),
            ("HTTP Header: Host", "svc.local", 1),
            ("DNS QNAME", "missing.example", 2),
            ("ICMP type", "8 (Echo Request)", 3),
        ] {
            let field = source::Field {
                name: name.into(),
                value: value.into(),
                offset: 0,
                len: 0,
            };
            let predicate = field_to_filter_predicate(&field).expect("Inspector predicate");
            let filter = PacketFilterSet::new(
                source::packet_filter::FilterMode::All,
                vec![FilterCondition {
                    predicate,
                    relation: FilterRelation::Is,
                }],
            )
            .unwrap();
            let query = FrameQuery {
                section: app.session.active_section,
                scope: PageScope::Overall,
                protocol: ProtocolQuery::All,
                text: String::new(),
                filter,
            };
            let matches = app
                .session
                .with_frame_range(&query, -1.0, 10.0, |range| range.count());
            assert_eq!(matches, expected_matches, "{name}");
        }

        // 1. Connections: check TX/RX bytes, handshake RTT, retransmits, RST, and L7 SNI
        let conns = page(&app, &ctx, AnalysisMode::Connections);
        let tls_conn = conns
            .rows
            .iter()
            .find(|r| r.primary.contains(":443"))
            .expect("TLS connection row");
        assert!(
            tls_conn.secondary.contains("api.github.com"),
            "{}",
            tls_conn.secondary
        );
        assert!(
            tls_conn.secondary.contains("三次握手 15.00 ms"),
            "{}",
            tls_conn.secondary
        );
        assert!(
            tls_conn.secondary.contains("重传 1"),
            "{}",
            tls_conn.secondary
        );
        assert!(
            tls_conn.secondary.contains("RST 1"),
            "{}",
            tls_conn.secondary
        );
        assert!(tls_conn.payload.detail.contains("SYN→SYN-ACK 12.00 ms"));
        assert!(tls_conn.payload.detail.contains("SYN-ACK→ACK 3.00 ms"));

        // 2. Transactions: DNS (AAAA + NXDOMAIN + RTT), ICMP Ping (8ms + 无应答), TLS, HTTP
        let txs = page(&app, &ctx, AnalysisMode::Transactions);
        assert!(
            txs.rows.iter().any(|r| r.primary == "DNS · missing.example"
                && r.secondary.contains("AAAA")
                && r.secondary.contains("NXDOMAIN")
                && r.secondary.contains("15.00 ms")),
            "DNS AAAA NXDOMAIN transaction missing"
        );
        assert!(
            txs.rows.iter().any(|r| r.primary.contains("ICMP Ping")
                && r.primary.contains("seq=1")
                && r.secondary.contains("RTT 8.00 ms")),
            "paired ICMP Ping with RTT missing"
        );
        assert!(
            txs.rows.iter().any(|r| r.primary.contains("ICMP Ping")
                && r.primary.contains("seq=2")
                && r.secondary.contains("无应答")),
            "unanswered ICMP Ping missing"
        );
        assert!(
            txs.rows.iter().any(|r| r.primary == "TLS · api.github.com"),
            "TLS ClientHello transaction missing"
        );
        let http: Vec<_> = txs
            .rows
            .iter()
            .filter(|row| {
                matches!(
                    row.presentation,
                    RowPresentation::Transaction {
                        protocol: "HTTP",
                        ..
                    }
                )
            })
            .collect();
        assert_eq!(http.len(), 1);
        assert_eq!(http[0].primary, "GET /v1/health · 200 · 5.00 ms");
        assert_eq!(http[0].payload.evidence.len(), 2);
        assert_eq!(http[0].payload.evidence[0].1, "HTTP 请求");
        assert_eq!(http[0].payload.evidence[1].1, "HTTP 响应");
        assert_eq!(
            http[0].payload.evidence[1].0,
            http[0].payload.evidence[0].0 + 1
        );
        assert!(http[0].payload.detail.contains("响应首字节耗时 5.00 ms"));

        // 3. Diagnostics: Checksum, TCP Retransmit/ZeroWin/RST/UnansweredSYN, DNS error, TLS Fatal Alert, ARP conflict
        let diags = page(&app, &ctx, AnalysisMode::Diagnostics);
        let has_diag = |name: &str| diags.rows.iter().any(|r| r.primary == name);
        assert!(has_diag("校验和异常"), "missing checksum diagnostic");
        assert!(has_diag("TCP 重传"), "missing TCP retransmit diagnostic");
        assert!(has_diag("TCP 零窗口"), "missing TCP zero window diagnostic");
        assert!(has_diag("TCP 连接重置 (RST)"), "missing TCP RST diagnostic");
        assert!(
            has_diag("TCP 未响应 SYN"),
            "missing unanswered SYN diagnostic"
        );
        assert!(
            has_diag("DNS 错误 (NXDOMAIN)"),
            "missing DNS NXDOMAIN diagnostic"
        );
        assert!(
            has_diag("TLS 致命告警"),
            "missing TLS fatal alert diagnostic"
        );
        assert!(
            has_diag("ARP IP-MAC 冲突"),
            "missing ARP IP-MAC conflict diagnostic"
        );

        // 4. Markdown Report Export
        let all_ids: Vec<usize> = (0..app.session.packets.len()).collect();
        let md = build_markdown_report("测试会话", &app.session, &all_ids, &app.remote_hydration);
        for needle in [
            "# 网络抓包分析报告",
            "## 1. 捕获概况",
            "## 2. 协议层次分布",
            "## 3. 主要双向连接",
            "## 4. 协议事务摘要",
            "## 5. 专家诊断与异常事件",
            "api.github.com",
            "15.00 ms",
            "DNS · missing.example",
            "ICMP Ping",
            "GET /v1/health · 200 · 5.00 ms",
            "ARP IP-MAC 冲突",
            "TLS 致命告警",
            "校验和异常",
        ] {
            assert!(
                md.contains(needle),
                "Markdown report missing {needle:?}:\n{md}"
            );
        }

        app.remote_base_offset = 195_000;
        let md = app.analysis_report_markdown().unwrap();
        assert!(md.contains("当前筛选范围"));
        let first_diagnostic = diags
            .rows
            .iter()
            .find_map(|row| match row.payload.id {
                ObjectId::Diagnostic(id, ..) => Some(id),
                _ => None,
            })
            .unwrap();
        let frame = display_frame_number(first_diagnostic, 195_000);
        assert!(md.contains(&format!("报文 \\#{frame}")));
    }

    fn wrap_vlan(mut eth_frame: Vec<u8>, vlan_id: u16) -> Vec<u8> {
        let mut out = Vec::with_capacity(eth_frame.len() + 4);
        out.extend_from_slice(&eth_frame[..12]);
        out.extend_from_slice(&0x8100u16.to_be_bytes());
        out.extend_from_slice(&(vlan_id & 0x0fff).to_be_bytes());
        out.extend_from_slice(&eth_frame.split_off(12));
        out
    }

    #[test]
    fn tcp_handshake_classifies_syn_rst_separately_and_rejects_ambiguous_rtt() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let cli = [10, 0, 1, 10];
        let srv = [10, 0, 1, 20];
        let obs = |ms: u64, data: Vec<u8>| Observation {
            timestamp_ticks: Some(ms),
            ticks_per_second: Some(1000),
            timestamp_offset_seconds: Some(1_700_000_000),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        };
        let frames = vec![
            // Flow A (port 40001): SYN rejected by RST-ACK -> refused, NOT unanswered SYN
            obs(10, tcp_seg(cli, srv, 40001, 80, 100, 0, 0x02, 65535, &[])),
            obs(15, tcp_seg(srv, cli, 80, 40001, 0, 101, 0x14, 0, &[])),
            // Flow B (port 40002): SYN retransmitted before SYN-ACK -> RTT is ambiguous -> None
            obs(20, tcp_seg(cli, srv, 40002, 80, 200, 0, 0x02, 65535, &[])),
            obs(30, tcp_seg(cli, srv, 40002, 80, 200, 0, 0x02, 65535, &[])),
            obs(35, tcp_seg(srv, cli, 80, 40002, 500, 201, 0x12, 65535, &[])),
            obs(38, tcp_seg(cli, srv, 40002, 80, 201, 501, 0x10, 65535, &[])),
            // Flow C (port 40003): SYN -> SYN-ACK without final ACK -> incomplete handshake, no RTT
            obs(40, tcp_seg(cli, srv, 40003, 80, 300, 0, 0x02, 65535, &[])),
            obs(48, tcp_seg(srv, cli, 80, 40003, 600, 301, 0x12, 65535, &[])),
        ];
        let mut session = Session::new_live(SourceMetadata {
            backend: "tcp handshake test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session.append_live(frames).unwrap();

        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "hs".into());
        app.selection = Some((-1.0, 10.0));
        app.rebuild_filter();

        let diags = page(&app, &ctx, AnalysisMode::Diagnostics);
        assert!(
            diags
                .rows
                .iter()
                .any(|r| r.primary == "TCP 握手被拒绝 (SYN→RST)"),
            "expected SYN->RST refusal diagnostic"
        );
        assert!(
            !diags.rows.iter().any(|r| r.primary == "TCP 未响应 SYN"),
            "RST-refused SYN must not be reported as unanswered SYN"
        );

        let conns = page(&app, &ctx, AnalysisMode::Connections);
        for port in [":40001", ":40002", ":40003"] {
            let conn = conns
                .rows
                .iter()
                .find(|r| r.primary.contains(port))
                .expect("connection row present");
            assert!(
                !conn.secondary.contains("RTT "),
                "connection {port} should not report handshake RTT: {}",
                conn.secondary
            );
        }
    }

    #[test]
    fn icmp_echo_and_arp_conflict_are_scoped_by_interface_and_vlan() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let cli = [10, 1, 0, 10];
        let srv = [10, 1, 0, 20];
        let obs_if = |ms: u64, interface_id: u32, data: Vec<u8>| Observation {
            timestamp_ticks: Some(ms),
            ticks_per_second: Some(1000),
            timestamp_offset_seconds: Some(1_700_000_000),
            interface_id,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        };

        let frames = vec![
            // ARP same IP with different MACs on DIFFERENT interfaces -> no conflict
            obs_if(
                10,
                0,
                arp_ipv4([0x02, 0, 0, 0, 0, 1], [192, 168, 10, 5], [192, 168, 10, 1]),
            ),
            obs_if(
                11,
                1,
                arp_ipv4([0x02, 0, 0, 0, 0, 2], [192, 168, 10, 5], [192, 168, 10, 1]),
            ),
            // ARP same IP with different MACs on SAME interface but DIFFERENT VLANs -> no conflict
            obs_if(
                12,
                0,
                wrap_vlan(
                    arp_ipv4([0x02, 0, 0, 0, 1, 1], [192, 168, 20, 5], [192, 168, 20, 1]),
                    100,
                ),
            ),
            obs_if(
                13,
                0,
                wrap_vlan(
                    arp_ipv4([0x02, 0, 0, 0, 1, 2], [192, 168, 20, 5], [192, 168, 20, 1]),
                    200,
                ),
            ),
            // ARP same IP with different MACs on SAME interface and SAME VLAN -> real conflict!
            obs_if(
                14,
                0,
                wrap_vlan(
                    arp_ipv4([0x02, 0, 0, 0, 2, 1], [192, 168, 30, 5], [192, 168, 30, 1]),
                    300,
                ),
            ),
            obs_if(
                15,
                0,
                wrap_vlan(
                    arp_ipv4([0x02, 0, 0, 0, 2, 2], [192, 168, 30, 5], [192, 168, 30, 1]),
                    300,
                ),
            ),
            // ICMP Echo request on interface 0, reply on interface 1 -> must NOT cross-pair
            obs_if(20, 0, icmp_echo(cli, srv, 8, 0x0042, 1)),
            obs_if(25, 1, icmp_echo(srv, cli, 0, 0x0042, 1)),
            // ICMP Echo request on VLAN 10, reply on VLAN 20 -> must NOT cross-pair
            obs_if(30, 0, wrap_vlan(icmp_echo(cli, srv, 8, 0x0043, 1), 10)),
            obs_if(35, 0, wrap_vlan(icmp_echo(srv, cli, 0, 0x0043, 1), 20)),
            // ICMP Echo request & reply on same interface and same VLAN 10 -> paired (RTT 4ms)
            obs_if(40, 0, wrap_vlan(icmp_echo(cli, srv, 8, 0x0044, 1), 10)),
            obs_if(44, 0, wrap_vlan(icmp_echo(srv, cli, 0, 0x0044, 1), 10)),
        ];

        let mut session = Session::new_live(SourceMetadata {
            backend: "iface vlan scope".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session.append_live(frames).unwrap();

        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "scope".into());
        app.selection = Some((-1.0, 10.0));
        app.rebuild_filter();

        let diags = page(&app, &ctx, AnalysisMode::Diagnostics);
        let arp_conflicts: Vec<_> = diags
            .rows
            .iter()
            .filter(|r| r.primary == "ARP IP-MAC 冲突")
            .collect();
        assert_eq!(
            arp_conflicts.len(),
            1,
            "only same-interface same-VLAN ARP conflict should be reported"
        );
        assert!(arp_conflicts[0].payload.detail.contains("192.168.30.5"));
        assert!(arp_conflicts[0].payload.detail.contains("VLAN 300"));

        let txs = page(&app, &ctx, AnalysisMode::Transactions);
        assert!(
            txs.rows
                .iter()
                .any(|r| r.secondary.contains("id=0x0042") && r.secondary.contains("无应答")),
            "cross-interface ICMP request must stay unanswered"
        );
        assert!(
            txs.rows
                .iter()
                .any(|r| r.secondary.contains("id=0x0042") && r.secondary.contains("无对应请求")),
            "cross-interface ICMP reply must not pair with another interface's request"
        );
        assert!(
            txs.rows
                .iter()
                .any(|r| r.secondary.contains("id=0x0043") && r.secondary.contains("无应答")),
            "cross-VLAN ICMP request must stay unanswered"
        );
        assert!(
            txs.rows
                .iter()
                .any(|r| r.secondary.contains("id=0x0044") && r.secondary.contains("RTT 4.00 ms")),
            "same-interface same-VLAN ICMP request/reply should pair"
        );
    }

    #[test]
    fn markdown_report_preserves_empty_filtered_list_and_reports_budget_skips_separately() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let cli = [10, 0, 0, 1];
        let srv = [10, 0, 0, 2];
        let small = tcp_seg(
            cli,
            srv,
            50010,
            80,
            1,
            1,
            0x18,
            65535,
            b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n",
        );
        let mut oversized = tcp_seg(cli, srv, 50011, 80, 1, 1, 0x18, 65535, &[]);
        oversized.resize(FRAME_BYTES + 64, 0);

        let mut session = Session::new_live(SourceMetadata {
            backend: "md empty filter".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![
                Observation {
                    timestamp_ticks: Some(1),
                    ticks_per_second: Some(1000),
                    timestamp_offset_seconds: Some(1_700_000_000),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: small.len() as u32,
                    data: small,
                },
                Observation {
                    timestamp_ticks: Some(2),
                    ticks_per_second: Some(1000),
                    timestamp_offset_seconds: Some(1_700_000_000),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: oversized.len() as u32,
                    data: oversized,
                },
            ])
            .unwrap();

        // Explicit empty filtered list must NOT fall back to scanning unfiltered frames.
        let hydration = RemoteHydrationCache::default();
        let empty_md = build_markdown_report("empty filter", &session, &[], &hydration);
        assert!(empty_md.contains("已检查 0 / 0 帧"));
        assert!(empty_md.contains("原始字节预算跳过 0 帧"));
        assert!(empty_md.contains("当前范围无可检证报文"));
        assert!(!empty_md.contains("a.test"));

        // Non-empty list reports examined frames and raw-byte-budget skips separately.
        let full_md = build_markdown_report("with oversize", &session, &[0, 1], &hydration);
        assert!(full_md.contains("已检查 1 / 2 帧"));
        assert!(full_md.contains("原始字节预算跳过 1 帧"));
    }

    #[test]
    fn markdown_report_escapes_capture_derived_strings_and_source_title() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let cli = [10, 0, 2, 1];
        let srv = [10, 0, 2, 2];
        let evil_http =
            b"GET /[click](https://evil.test)|`x` HTTP/1.1\r\nHost: bad|host`#1`\r\n\r\n";
        let frame = tcp_seg(cli, srv, 51000, 80, 1, 1, 0x18, 65535, evil_http);
        let mut session = Session::new_live(SourceMetadata {
            backend: "md escape".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![Observation {
                timestamp_ticks: Some(1),
                ticks_per_second: Some(1000),
                timestamp_offset_seconds: Some(1_700_000_000),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: frame.len() as u32,
                data: frame,
            }])
            .unwrap();

        let injected_title = "cap\r\n## Injected Section\n[phish](https://evil.test) | `cmd`";
        let md = build_markdown_report(
            injected_title,
            &session,
            &[0],
            &RemoteHydrationCache::default(),
        );

        assert!(
            !md.contains("\n## Injected Section"),
            "newline in source title must not inject a Markdown heading:\n{md}"
        );
        assert!(
            !md.contains('\r'),
            "carriage returns must be normalized out of Markdown output"
        );
        assert!(
            md.contains(r"\#\# Injected Section")
                && md.contains(r"\[phish\](https://evil.test)")
                && md.contains(r"\| \`cmd\`"),
            "source title Markdown control characters must be escaped:\n{md}"
        );
        assert!(
            md.contains(r"bad\|host\`\#1\`"),
            "capture-derived HTTP Host must be escaped:\n{md}"
        );
        assert!(
            md.contains(r"\[click\](https://evil.test)"),
            "capture-derived HTTP request line must escape Markdown links:\n{md}"
        );
    }

    #[test]
    fn stale_swr_pages_never_leak_across_recording_generations() {
        let ctx = egui::Context::default();
        let mut app = open(&ctx, "../cli/fixtures/analysis-demo.pcap");
        let first = page(&app, &ctx, AnalysisMode::Transactions);
        assert!(!first.rows.is_empty());

        let cache = ctx.data_mut(|data| {
            data.get_temp_mut_or_default::<Arc<std::sync::Mutex<AnalysisCache>>>(egui::Id::new(
                CACHE_ID,
            ))
            .clone()
        });
        assert_eq!(cache.lock().unwrap().pages_generation, app.session_generation);

        // Simulate an incompatible scope change inside Recording #1 that cleared
        // `cache.scope` while keeping SWR `cache.pages` visible.
        cache.lock().unwrap().scope = None;

        // Switch to Recording #2 (empty live session -> new session_generation).
        let empty = Session::new_live(protocol_analyzer_core::SourceMetadata {
            backend: "synthetic".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        app.load(empty, "recording-2".into());
        app.rebuild_filter();
        // Force a selection edit so if Recording #1's stale pages were not purged,
        // the SWR branch would immediately return Recording #1's rows!
        app.drag_start = Some(0.0);
        let second = app.analysis_page(&ctx, AnalysisMode::Transactions);
        assert!(
            second.rows.is_empty(),
            "Recording #1 pages must never leak into Recording #2"
        );
        assert!(cache.lock().unwrap().pages.is_none());
    }

    #[test]
    fn adaptive_cooldown_and_hover_freeze_defer_and_promote_on_leave() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let ctx = egui::Context::default();
        let bytes = source::sample().raw(0).unwrap();
        let observation = |sec: u64| Observation {
            timestamp_ticks: Some(sec),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        };
        let mut session = Session::new_live(SourceMetadata {
            backend: "synthetic".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session.append_live(vec![observation(1)]).unwrap();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "live-hover".into());
        app.view = (0.0, 10.0);
        app.follow_live = true;
        app.rebuild_filter();

        let initial = page(&app, &ctx, AnalysisMode::Processes);
        assert_eq!(initial.total, 1);

        let cache = ctx.data_mut(|data| {
            data.get_temp_mut_or_default::<Arc<std::sync::Mutex<AnalysisCache>>>(egui::Id::new(
                CACHE_ID,
            ))
            .clone()
        });

        // Adaptive cooldown: 400ms scan -> 2x = 800ms cooldown; 500ms elapsed stays throttled.
        app.session.append_live(vec![observation(2)]).unwrap();
        app.rebuild_filter();
        {
            let mut guard = cache.lock().unwrap();
            guard.last_scan_duration = Duration::from_millis(400);
            guard.completed_at = Some(std::time::Instant::now() - Duration::from_millis(500));
        }
        let still_throttled = app.analysis_page(&ctx, AnalysisMode::Processes);
        assert!(!still_throttled.pending, "adaptive 800ms cooldown must still hold at 500ms");

        // At 850ms elapsed (> 800ms adaptive cooldown), refresh starts immediately.
        cache.lock().unwrap().completed_at =
            Some(std::time::Instant::now() - Duration::from_millis(850));
        // Hover over list rect while live -> freezes new scan launches.
        let list_rect = Rect::from_min_max(Pos2::new(10.0, 10.0), Pos2::new(300.0, 200.0));
        cache.lock().unwrap().list_rect = Some(list_rect);
        let mut frozen_page = AnalysisPage::default();
        let screen = Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 600.0)));
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: screen,
                events: vec![egui::Event::PointerMoved(Pos2::new(50.0, 50.0))],
                ..Default::default()
            },
            |ctx| {
                frozen_page = app.analysis_page(ctx, AnalysisMode::Processes);
            },
        );
        assert!(frozen_page.hover_frozen);
        assert!(
            !frozen_page.pending,
            "hover-freeze must not launch a new scan while pointer is inside list"
        );
        assert_eq!(frozen_page.total, 1);

        // If an in-flight scan finishes while hover-frozen, results go to deferred_pages
        // without mutating displayed pages until pointer leaves.
        {
            let mut guard = cache.lock().unwrap();
            let ids = app.filtered_page(0, FRAME_LIMIT);
            guard.through = ids.iter().copied().max();
            guard.scope = app.analysis_scope().map(Arc::new);
            guard.scan = Some(Scan::new(ids));
            guard.total = app.filtered_len();
            guard.examined = 0;
        }
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: screen,
                events: vec![egui::Event::PointerMoved(Pos2::new(60.0, 60.0))],
                ..Default::default()
            },
            |ctx| {
                frozen_page = app.analysis_page(ctx, AnalysisMode::Processes);
            },
        );
        assert!(frozen_page.hover_frozen);
        assert_eq!(
            frozen_page.total, 1,
            "displayed pages must remain frozen while hovered"
        );
        assert!(
            cache.lock().unwrap().deferred_pages.is_some(),
            "completed scan during hover-freeze must be stashed in deferred_pages"
        );

        // Moving pointer outside list_rect immediately promotes deferred_pages and clears cooldown.
        let mut resumed_page = AnalysisPage::default();
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: screen,
                events: vec![egui::Event::PointerMoved(Pos2::new(500.0, 500.0))],
                ..Default::default()
            },
            |ctx| {
                resumed_page = app.analysis_page(ctx, AnalysisMode::Processes);
            },
        );
        assert!(!resumed_page.hover_frozen);
        assert_eq!(
            resumed_page.total, 2,
            "leaving list must immediately promote deferred_pages"
        );
        assert!(cache.lock().unwrap().deferred_pages.is_none());
        assert!(cache.lock().unwrap().completed_at.is_none());
    }
}
