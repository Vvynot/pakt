//! Hostname, causality and RTT indexes over packets in capture order.
use crate::dns::{
    decode_dns_message, dns_elapsed_ns, dns_question_from_decoded, iter_tcp_dns_messages,
    DnsQuestion, DnsRecordSection, DNS_WINDOW_NS,
};
use crate::l7::{inspect_l7_summary, L7Protocol};
use crate::packet_decode::{frame_ip_with_vlans, icmp_echo, read_u32, TriggerFields, VlanVids};
use crate::{extract_icmp_embedded, Packet};
use std::collections::{hash_map::Entry, HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const LOOKUP_LIMIT: usize = 8_192;
const WINDOW_NS: i128 = 30_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CausalKind {
    DnsRequestToResponse,
    DnsResponseToRequest,
    IcmpRequestToReply,
    IcmpReplyToRequest,
    TcpSynToSynAck,
    TcpSynAckToSyn,
    TcpRetransmissionOf,
    IcmpErrorTriggeredBy,
    TriggeredIcmpError,
}

impl CausalKind {
    fn priority(self) -> u8 {
        match self {
            Self::IcmpErrorTriggeredBy => 3,
            Self::TriggeredIcmpError => 2,
            Self::TcpRetransmissionOf => 0,
            _ => 1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CausalLink {
    pub peer_index: usize,
    pub kind: CausalKind,
    pub rtt_us: Option<u64>,
    /// True only on a response link with a measured RTT.
    pub counts_for_rtt: bool,
    pub label: String,
}

#[derive(Clone, Debug, Default)]
pub struct SessionRelations {
    /// Hostnames learned in section 0.
    pub ip_to_host: HashMap<IpAddr, String>,
    /// A packet's highest-priority link, keyed by its zero-based input index.
    pub links: HashMap<usize, CausalLink>,
    /// RTT sum in microseconds and sample count for each sorted IP pair in section 0.
    pub flow_rtt_us: FlowRtt,
    rtt_samples: HashMap<usize, u64>,
    other_sections: HashMap<u32, SectionRelations>,
}

type FlowRtt = HashMap<(IpAddr, IpAddr), (u64, u32)>;

#[derive(Clone, Debug, Default)]
struct SectionRelations {
    ip_to_host: HashMap<IpAddr, String>,
    flow_rtt_us: FlowRtt,
}

impl SessionRelations {
    /// Build in capture order with at most 8,192 insertions retained per working lookup.
    pub fn build_from_packets(packets: &[Packet]) -> Self {
        let mut relations = Self::default();
        let mut builder = RelationsBuilder::new();
        for (index, packet) in packets.iter().enumerate() {
            builder.observe_packet(&mut relations, index, packet);
        }
        relations
    }

    pub fn resolve_ip_str(&self, ip_or_endpoint: &str) -> Option<&str> {
        self.resolve_ip_str_in_section(0, ip_or_endpoint)
    }

    pub fn resolve_ip_str_in_section(&self, section: u32, ip_or_endpoint: &str) -> Option<&str> {
        let input = ip_or_endpoint.trim();
        let ip = input
            .parse::<IpAddr>()
            .or_else(|_| input.parse::<SocketAddr>().map(|addr| addr.ip()))
            .ok()?;
        self.resolve_host_in_section(section, ip)
    }

    pub fn resolve_host_in_section(&self, section: u32, ip: IpAddr) -> Option<&str> {
        self.hosts(section)?.get(&ip).map(String::as_str)
    }

    pub fn causal_link(&self, index: usize) -> Option<&CausalLink> {
        self.links.get(&index)
    }

    /// Measured RTT in microseconds at the response's arrival ID, independent of its display link.
    /// For frames with multiple exchanges, this returns the first measured RTT.
    /// Live sessions retain samples through the same arrival watermark as causal links.
    pub fn rtt_for_frame(&self, frame_id: usize) -> Option<u64> {
        self.rtt_samples.get(&frame_id).copied()
    }

    pub fn avg_rtt_ms(&self, a: IpAddr, b: IpAddr) -> Option<f32> {
        self.avg_rtt_ms_in_section(0, a, b)
    }

    pub fn avg_rtt_ms_in_section(&self, section: u32, a: IpAddr, b: IpAddr) -> Option<f32> {
        let rtt = if section == 0 {
            &self.flow_rtt_us
        } else {
            &self.other_sections.get(&section)?.flow_rtt_us
        };
        let &(sum, count) = rtt.get(&ordered(a, b))?;
        (count != 0).then(|| (sum as f64 / count as f64 / 1_000.0) as f32)
    }

    fn hosts(&self, section: u32) -> Option<&HashMap<IpAddr, String>> {
        if section == 0 {
            Some(&self.ip_to_host)
        } else {
            self.other_sections
                .get(&section)
                .map(|section| &section.ip_to_host)
        }
    }

    fn hosts_mut(&mut self, section: u32) -> &mut HashMap<IpAddr, String> {
        if section == 0 {
            &mut self.ip_to_host
        } else {
            &mut self.other_sections.entry(section).or_default().ip_to_host
        }
    }
}

pub fn format_rtt(us: u64) -> String {
    match us {
        0..=999 => format!("{us} µs"),
        1_000..=999_999 => format!("{:.1} ms", us as f64 / 1_000.0),
        _ => format!("{:.2} s", us as f64 / 1_000_000.0),
    }
}

type Endpoints = (SocketAddr, SocketAddr);
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct WireScope {
    section: u32,
    interface_id: Option<u32>,
    vlans: VlanVids,
}

type TriggerKey = (WireScope, u8, IpAddr, IpAddr, TriggerFields);
type PendingKey = (WireScope, Exchange);

#[derive(Clone, PartialEq, Eq, Hash)]
enum Exchange {
    Dns(bool, DnsQuestion, Endpoints),
    Echo(u8, IpAddr, IpAddr, u16, u16),
    Syn(Endpoints, u32),
}

#[derive(Clone, Copy)]
struct RecentFrame {
    index: usize,
    timestamp_ns: Option<i128>,
}

#[derive(Clone, Copy)]
struct PendingExchange {
    frame: RecentFrame,
    /// DNS keeps the two newest candidates by timestamp, with unknown times taking precedence.
    /// Other exchanges retain the latest arrival and its competitor.
    competitor: Option<RecentFrame>,
}

impl PendingExchange {
    fn live_dns_candidates(self, now: Option<i128>) -> impl Iterator<Item = RecentFrame> {
        [Some(self.frame), self.competitor]
            .into_iter()
            .flatten()
            .filter(move |candidate| !candidate.expired_at(now, DNS_WINDOW_NS))
    }
}

impl RecentFrame {
    fn expired_at(self, now: Option<i128>, window: i128) -> bool {
        now.zip(self.timestamp_ns)
            .and_then(|(now, then)| now.checked_sub(then))
            .is_some_and(|elapsed| elapsed > window)
    }

    /// An untimed match can be shown, but known timestamps must be within the window.
    fn rtt_to(self, next: Self) -> Option<Option<u64>> {
        match (self.timestamp_ns, next.timestamp_ns) {
            (Some(a), Some(b)) => {
                let delta = b.checked_sub(a)?;
                (0..WINDOW_NS)
                    .contains(&delta)
                    .then(|| Some((delta / 1_000) as u64))
            }
            _ => Some(None),
        }
    }
}

struct RecentEntry<K, V> {
    key: K,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

struct Recent<K, V = RecentFrame> {
    frames: HashMap<K, usize>,
    entries: Vec<Option<RecentEntry<K, V>>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl<K, V> Default for Recent<K, V> {
    fn default() -> Self {
        Self {
            frames: HashMap::new(),
            entries: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
        }
    }
}

impl<K: Clone + Eq + Hash, V> Recent<K, V> {
    fn get(&self, key: &K) -> Option<&V> {
        let &slot = self.frames.get(key)?;
        self.entries[slot].as_ref().map(|entry| &entry.value)
    }

    fn unlink(&mut self, slot: usize) {
        let (prev, next) = {
            let entry = self.entries[slot].as_mut().unwrap();
            (entry.prev.take(), entry.next.take())
        };
        match prev {
            Some(p) => self.entries[p].as_mut().unwrap().next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.entries[n].as_mut().unwrap().prev = prev,
            None => self.tail = prev,
        }
    }

    fn push_tail(&mut self, slot: usize) {
        let old_tail = self.tail;
        {
            let entry = self.entries[slot].as_mut().unwrap();
            entry.prev = old_tail;
            entry.next = None;
        }
        match old_tail {
            Some(t) => self.entries[t].as_mut().unwrap().next = Some(slot),
            None => self.head = Some(slot),
        }
        self.tail = Some(slot);
    }

    fn remove(&mut self, key: &K) {
        let Some(slot) = self.frames.remove(key) else {
            return;
        };
        self.unlink(slot);
        self.entries[slot] = None;
        self.free.push(slot);
    }

    fn insert(&mut self, key: K, value: V) {
        if let Some(&slot) = self.frames.get(&key) {
            self.entries[slot].as_mut().unwrap().value = value;
            if self.tail != Some(slot) {
                self.unlink(slot);
                self.push_tail(slot);
            }
            return;
        }
        if self.frames.len() == LOOKUP_LIMIT {
            if let Some(oldest) = self.head {
                self.unlink(oldest);
                let evicted = self.entries[oldest].take().unwrap();
                self.frames.remove(&evicted.key);
                self.free.push(oldest);
            }
        }
        let slot = if let Some(slot) = self.free.pop() {
            self.entries[slot] = Some(RecentEntry {
                key: key.clone(),
                value,
                prev: None,
                next: None,
            });
            slot
        } else {
            let slot = self.entries.len();
            self.entries.push(Some(RecentEntry {
                key: key.clone(),
                value,
                prev: None,
                next: None,
            }));
            slot
        };
        self.push_tail(slot);
        self.frames.insert(key, slot);
    }
}

/// Optional limits for the retained indexes. `None` and `Some(0)` disable each size limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelationsLimits {
    /// Maximum retained links and maximum arrival-index distance of a link key.
    pub max_link_window: Option<usize>,
    /// Maximum retained `(section, IP)` hostname entries across the session.
    pub max_hosts: Option<usize>,
    /// Collect per-flow RTT aggregates. Individual causal links still report RTT.
    pub collect_flow_rtt: bool,
}

impl RelationsLimits {
    pub fn live_default() -> Self {
        Self {
            max_link_window: Some(65_536),
            max_hosts: Some(16_384),
            collect_flow_rtt: false,
        }
    }
}

impl Default for RelationsLimits {
    fn default() -> Self {
        Self {
            max_link_window: None,
            max_hosts: None,
            collect_flow_rtt: true,
        }
    }
}

/// Incrementally update one session's relations from frames in capture order.
#[derive(Default)]
pub struct RelationsBuilder {
    limits: RelationsLimits,
    link_floor: usize,
    arrivals: VecDeque<usize>,
    host_order: VecDeque<(u32, IpAddr)>,
    pending: Recent<PendingKey, PendingExchange>,
    segments: Recent<(WireScope, Endpoints, u32)>,
    triggers: Recent<TriggerKey>,
}

impl RelationsBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a new session with the given retention limits and empty `SessionRelations`.
    pub fn new_with_limits(mut limits: RelationsLimits) -> Self {
        limits.max_link_window = limits.max_link_window.filter(|&cap| cap > 0);
        limits.max_hosts = limits.max_hosts.filter(|&cap| cap > 0);
        Self {
            limits,
            ..Self::default()
        }
    }

    pub fn observe_packet(
        &mut self,
        relations: &mut SessionRelations,
        index: usize,
        packet: &Packet,
    ) {
        self.observe_raw_in_section_and_interface(
            relations,
            packet.section,
            Some(packet.interface_id),
            index,
            packet.timestamp_ns,
            packet.linktype,
            &packet.data,
        );
    }

    /// Observe a frame in section 0 at its zero-based capture index.
    pub fn observe_raw(
        &mut self,
        relations: &mut SessionRelations,
        index: usize,
        linktype: u32,
        timestamp_ns: Option<i128>,
        data: &[u8],
    ) {
        self.observe_raw_in_section(relations, index, 0, linktype, timestamp_ns, data);
    }

    /// Advance the live eviction floor in O(1), including across skipped arrival IDs.
    /// Call `prune_links` before publishing a snapshot if the batch ends with skipped frames.
    pub fn advance_watermark(&mut self, frame_id: usize) {
        if let Some(cap) = self.limits.max_link_window {
            self.link_floor = self.link_floor.max(frame_id.saturating_sub(cap));
        }
    }

    /// Remove links and RTT samples below the floor in amortized time proportional to expired arrivals.
    pub fn prune_links(&mut self, relations: &mut SessionRelations) {
        while let Some(old) = self
            .arrivals
            .front()
            .copied()
            .filter(|&old| old < self.link_floor)
        {
            self.arrivals.pop_front();
            relations.links.remove(&old);
            relations.rtt_samples.remove(&old);
        }
    }

    /// Observe a frame at its zero-based capture index, without interface metadata.
    pub fn observe_raw_in_section(
        &mut self,
        relations: &mut SessionRelations,
        index: usize,
        section: u32,
        linktype: u32,
        timestamp_ns: Option<i128>,
        data: &[u8],
    ) {
        self.observe_raw_in_section_and_interface(
            relations,
            section,
            None,
            index,
            timestamp_ns,
            linktype,
            data,
        );
    }

    /// Observe a frame in capture order, matching only within its section, interface and VLAN stack.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_raw_in_section_and_interface(
        &mut self,
        relations: &mut SessionRelations,
        section: u32,
        interface_id: Option<u32>,
        frame_id: usize,
        timestamp_ns: Option<i128>,
        linktype: u32,
        raw: &[u8],
    ) {
        let index = frame_id;
        self.advance_watermark(index);
        self.prune_links(relations);

        let Some((offset, ip, vlans)) = frame_ip_with_vlans(linktype, raw) else {
            return;
        };
        let Some(upper) = ip.transport else {
            return;
        };
        if self.limits.max_link_window.is_some() && index >= self.link_floor {
            self.arrivals.push_back(index);
        }
        let scope = WireScope {
            section,
            interface_id,
            vlans,
        };
        let frame = RecentFrame {
            index,
            timestamp_ns,
        };
        let (src, dst) = (ip.src_ip, ip.dst_ip);
        if let Some(fields) = ip.trigger_fields() {
            self.triggers
                .insert((scope, ip.proto, src, dst, fields), frame);
        }

        if matches!(ip.proto, 1 | 58) {
            if let Some((request, id, seq)) = icmp_echo(ip.proto, upper) {
                let (a, b) = if request { (src, dst) } else { (dst, src) };
                self.exchange(
                    relations,
                    frame,
                    (scope, Exchange::Echo(ip.proto, a, b, id, seq)),
                    request,
                );
            } else {
                self.icmp_error(relations, frame, scope, linktype, raw);
            }
            return;
        }

        let Some(l4) = ip.transport_payload(offset) else {
            return;
        };
        let a = SocketAddr::new(src, l4.src_port);
        let b = SocketAddr::new(dst, l4.dst_port);
        if let Some(flags) = l4.tcp_flags {
            let seq = read_u32(upper, 4).unwrap();
            let header_len = usize::from(upper[12] >> 4) * 4;
            match flags & 0x17 {
                0x02 if ip.transport_len() == header_len => {
                    self.exchange(relations, frame, (scope, Exchange::Syn((a, b), seq)), true)
                }
                0x12 => {
                    let ack = read_u32(upper, 8).unwrap();
                    self.exchange(
                        relations,
                        frame,
                        (scope, Exchange::Syn((b, a), ack.wrapping_sub(1))),
                        false,
                    );
                }
                _ => {}
            }

            if flags & 0x03 != 0 || ip.transport_len() > header_len {
                let key = (scope, (a, b), seq);
                if let Some(original) = self
                    .segments
                    .get(&key)
                    .filter(|original| original.rtt_to(frame).flatten().is_some())
                {
                    self.link(
                        relations,
                        index,
                        original.index,
                        CausalKind::TcpRetransmissionOf,
                        None,
                        || format!("重传原帧 #{}", original.index + 1),
                    );
                } else {
                    self.segments.insert(key, frame);
                }
            }
        }

        if a.port() == 53 || b.port() == 53 {
            let endpoints = (a, b);
            if l4.is_tcp {
                for (_, _, message) in iter_tcp_dns_messages(l4.payload) {
                    if !self.dns(relations, frame, scope, endpoints, true, message) {
                        break;
                    }
                }
            } else {
                self.dns(relations, frame, scope, endpoints, false, l4.payload);
            }
        }
        if l4.is_tcp && l4.payload.first() == Some(&22) && l4.payload.get(5) == Some(&1) {
            if !relations
                .hosts(section)
                .is_some_and(|hosts| hosts.contains_key(&dst))
            {
                let host = inspect_l7_summary(true, a.port(), b.port(), l4.payload)
                    .filter(|summary| summary.protocol == L7Protocol::Tls)
                    .and_then(|summary| summary.host_or_sni);
                if let Some(host) = host {
                    self.insert_host(relations, section, dst, host);
                }
            }
        }
    }

    fn link(
        &self,
        relations: &mut SessionRelations,
        index: usize,
        peer_index: usize,
        kind: CausalKind,
        rtt_us: Option<u64>,
        label: impl FnOnce() -> String,
    ) {
        if index < self.link_floor {
            return;
        }
        if let Some(cap) = self.limits.max_link_window {
            if relations.links.len() == cap && !relations.links.contains_key(&index) {
                // The inclusive index window fits cap + 1 keys. If it fills,
                // keep the newest cap keys by dropping its oldest boundary.
                if index == self.link_floor {
                    return;
                }
                relations.links.remove(&self.link_floor);
            }
        }
        let slot = relations.links.entry(index);
        if matches!(&slot, Entry::Occupied(link) if link.get().kind.priority() >= kind.priority()) {
            return;
        }
        slot.insert_entry(CausalLink {
            peer_index,
            kind,
            rtt_us,
            counts_for_rtt: rtt_us.is_some()
                && matches!(
                    kind,
                    CausalKind::DnsResponseToRequest
                        | CausalKind::TcpSynAckToSyn
                        | CausalKind::IcmpReplyToRequest
                ),
            label: label(),
        });
    }

    fn insert_host(
        &mut self,
        relations: &mut SessionRelations,
        section: u32,
        ip: IpAddr,
        host: String,
    ) {
        if let Some(cap) = self.limits.max_hosts {
            if !relations
                .hosts(section)
                .is_some_and(|hosts| hosts.contains_key(&ip))
            {
                if self.host_order.len() == cap {
                    let (old_section, old_ip) = self.host_order.pop_front().unwrap();
                    if old_section == 0 {
                        relations.ip_to_host.remove(&old_ip);
                    } else if let Entry::Occupied(mut entry) =
                        relations.other_sections.entry(old_section)
                    {
                        let old = entry.get_mut();
                        old.ip_to_host.remove(&old_ip);
                        if old.ip_to_host.is_empty() && old.flow_rtt_us.is_empty() {
                            entry.remove();
                        }
                    }
                }
                self.host_order.push_back((section, ip));
            }
        }
        relations.hosts_mut(section).insert(ip, host);
    }

    fn dns(
        &mut self,
        relations: &mut SessionRelations,
        frame: RecentFrame,
        scope: WireScope,
        (source, destination): Endpoints,
        tcp: bool,
        payload: &[u8],
    ) -> bool {
        let Some(dns) = decode_dns_message(payload, 0) else {
            return false;
        };
        let question = dns_question_from_decoded(&dns, payload);
        if dns.is_response {
            for record in dns.records {
                if record.section == DnsRecordSection::Answer && record.rclass == 1 {
                    let rdata = record
                        .rdata_offset
                        .checked_add(record.rdata_len)
                        .and_then(|end| payload.get(record.rdata_offset..end));
                    let ip = match (record.rtype, rdata) {
                        (1, Some(bytes)) => <[u8; 4]>::try_from(bytes)
                            .ok()
                            .map(|octets| IpAddr::V4(Ipv4Addr::from(octets))),
                        (28, Some(bytes)) => <[u8; 16]>::try_from(bytes)
                            .ok()
                            .map(|octets| IpAddr::V6(Ipv6Addr::from(octets))),
                        _ => None,
                    };
                    if let Some(ip) = ip {
                        self.insert_host(relations, scope.section, ip, record.name);
                    }
                }
            }
        }
        if let Some(mut question) = question {
            let request = !question.response;
            let endpoints = if request {
                (source, destination)
            } else {
                (destination, source)
            };
            if endpoints.1.port() == 53 {
                question.response = false; // The key describes the question in both directions.
                self.exchange(
                    relations,
                    frame,
                    (scope, Exchange::Dns(tcp, question, endpoints)),
                    request,
                );
            }
        }
        true
    }

    fn icmp_error(
        &self,
        relations: &mut SessionRelations,
        frame: RecentFrame,
        scope: WireScope,
        linktype: u32,
        data: &[u8],
    ) {
        let Some(quote) = extract_icmp_embedded(data, linktype) else {
            return;
        };
        let fields = match (
            quote.src_port.zip(quote.dst_port),
            quote.icmp_id.zip(quote.icmp_seq),
        ) {
            (Some((src, dst)), _) => TriggerFields::Ports(src, dst),
            (_, Some((id, seq))) => TriggerFields::Echo(id, seq),
            _ => return,
        };
        let key = (scope, quote.proto, quote.src_ip, quote.dst_ip, fields);
        let Some(trigger) = self.triggers.get(&key) else {
            return;
        };
        if trigger.rtt_to(frame).is_none() {
            return;
        }
        let (index, trigger) = (frame.index, trigger.index);
        self.link(
            relations,
            index,
            trigger,
            CausalKind::IcmpErrorTriggeredBy,
            None,
            || format!("由 #{} 触发 ({})", trigger + 1, quote.reason),
        );
        self.link(
            relations,
            trigger,
            index,
            CausalKind::TriggeredIcmpError,
            None,
            || format!("触发 ICMP 故障 #{}", index + 1),
        );
    }

    fn exchange(
        &mut self,
        relations: &mut SessionRelations,
        frame: RecentFrame,
        key: PendingKey,
        request: bool,
    ) {
        let previous = self.pending.get(&key).copied();
        let is_dns = matches!(key.1, Exchange::Dns(..));
        if request {
            if is_dns {
                let mut candidates = [Some(frame), None, None];
                if let Some(previous) = previous {
                    for (slot, candidate) in candidates[1..]
                        .iter_mut()
                        .zip(previous.live_dns_candidates(frame.timestamp_ns))
                    {
                        *slot = Some(candidate);
                    }
                }
                candidates.sort_unstable_by_key(|candidate| {
                    candidate.map(|frame| (frame.timestamp_ns.is_none(), frame.timestamp_ns))
                });
                self.pending.insert(
                    key,
                    PendingExchange {
                        frame: candidates[2].unwrap(),
                        competitor: candidates[1],
                    },
                );
                return;
            }
            let active = previous
                .filter(|pending| !pending.frame.expired_at(frame.timestamp_ns, WINDOW_NS - 1));
            if matches!(key.1, Exchange::Echo(..)) && active.is_some() {
                return;
            }
            // Keep uncertainty until a response consumes the key or its window expires.
            let competitor =
                active.map(
                    |pending| match (pending.competitor, pending.frame.timestamp_ns) {
                        (Some(other), Some(time))
                            if other.timestamp_ns.is_none_or(|old| old > time) =>
                        {
                            other
                        }
                        _ => pending.frame,
                    },
                );
            self.pending
                .insert(key, PendingExchange { frame, competitor });
            return;
        }

        let Some(pending) = previous else {
            return;
        };
        let (first, rtt_us) = if is_dns {
            let mut live = pending.live_dns_candidates(frame.timestamp_ns);
            let Some(candidate) = live.next() else {
                self.pending.remove(&key);
                return;
            };
            let competitor = live.next();
            let elapsed =
                |request: RecentFrame| dns_elapsed_ns(request.timestamp_ns?, frame.timestamp_ns?);
            if competitor.is_some() {
                if elapsed(candidate).is_some() || competitor.and_then(elapsed).is_some() {
                    self.pending.remove(&key);
                }
                return;
            }
            let Some(ns) = elapsed(candidate) else {
                return;
            };
            (candidate.index, Some((ns / 1_000) as u64))
        } else {
            let Some(rtt_us) = pending.frame.rtt_to(frame) else {
                return;
            };
            if pending.competitor.is_some() {
                self.pending.remove(&key);
                return;
            }
            (pending.frame.index, rtt_us)
        };
        self.pending.remove(&key);
        let index = frame.index;
        if let Some(us) = rtt_us.filter(|_| index >= self.link_floor) {
            relations.rtt_samples.entry(index).or_insert(us);
        }
        use CausalKind::*;
        let (scope, exchange) = key;
        let section = scope.section;
        let (a, b, forward, reverse) = match exchange {
            Exchange::Dns(_, _, (a, b)) => {
                (a.ip(), b.ip(), DnsRequestToResponse, DnsResponseToRequest)
            }
            Exchange::Echo(_, a, b, ..) => (a, b, IcmpRequestToReply, IcmpReplyToRequest),
            Exchange::Syn((a, b), _) => (a.ip(), b.ip(), TcpSynToSynAck, TcpSynAckToSyn),
        };
        self.link(relations, first, index, forward, rtt_us, || {
            pair_label("→ 应答", index, rtt_us)
        });
        self.link(relations, index, first, reverse, rtt_us, || {
            pair_label("← 请求", first, rtt_us)
        });
        if let Some(us) = rtt_us.filter(|_| self.limits.collect_flow_rtt) {
            let rtt = if section == 0 {
                &mut relations.flow_rtt_us
            } else {
                &mut relations
                    .other_sections
                    .entry(section)
                    .or_default()
                    .flow_rtt_us
            };
            let (sum, count) = rtt.entry(ordered(a, b)).or_default();
            if *count < u32::MAX {
                *sum += us;
                *count += 1;
            }
        }
    }
}

fn ordered<T: Ord>(a: T, b: T) -> (T, T) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

fn pair_label(prefix: &str, peer: usize, rtt_us: Option<u64>) -> String {
    let mut label = format!("{prefix} #{}", peer + 1);
    if let Some(us) = rtt_us {
        label.push_str(" · ");
        label.push_str(&format_rtt(us));
    }
    label
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProtocolKind;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    const ANSWER_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    const ANSWER_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

    fn packet(src: IpAddr, dst: IpAddr, protocol: u8, payload: &[u8], us: i128) -> Packet {
        let mut data = match (src, dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let mut ip = vec![0; 20];
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
                ip[9] = protocol;
                ip[12..16].copy_from_slice(&src.octets());
                ip[16..20].copy_from_slice(&dst.octets());
                ip
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let mut ip = vec![0; 40];
                ip[0] = 0x60;
                ip[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
                ip[6] = protocol;
                ip[8..24].copy_from_slice(&src.octets());
                ip[24..40].copy_from_slice(&dst.octets());
                ip
            }
            _ => panic!("address family mismatch"),
        };
        data.extend_from_slice(payload);
        Packet {
            arrival: 0,
            timestamp_ns: Some(us * 1_000),
            timestamp_ticks: None,
            ticks_per_second: None,
            timestamp_offset_seconds: None,
            interface_id: 0,
            section: 0,
            linktype: 101,
            original_len: data.len() as u32,
            data,
            protocol: String::new(),
            protocol_kind: ProtocolKind::Other,
            icmpv4_kind: None,
            summary: String::new(),
            fields: Vec::new(),
        }
    }

    fn tcp(src_port: u16, dst_port: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 20];
        bytes[..2].copy_from_slice(&src_port.to_be_bytes());
        bytes[2..4].copy_from_slice(&dst_port.to_be_bytes());
        bytes[4..8].copy_from_slice(&seq.to_be_bytes());
        bytes[12] = 0x50;
        bytes[13] = flags;
        bytes.extend_from_slice(payload);
        bytes
    }

    fn syn_ack(ack: u32, us: i128) -> Packet {
        let mut bytes = tcp(443, 12345, 200, 0x12, b"");
        bytes[8..12].copy_from_slice(&ack.to_be_bytes());
        packet(SERVER, CLIENT, 6, &bytes, us)
    }

    fn udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(src_port.to_be_bytes());
        bytes.extend(dst_port.to_be_bytes());
        bytes.extend(((8 + payload.len()) as u16).to_be_bytes());
        bytes.extend([0, 0]);
        bytes.extend_from_slice(payload);
        bytes
    }

    fn dns_message(response: bool) -> Vec<u8> {
        let mut bytes = vec![
            0x12,
            0x34,
            if response { 0x81 } else { 1 },
            0,
            0,
            1,
            0,
            if response { 2 } else { 0 },
            0,
            0,
            0,
            0,
        ];
        bytes.extend(b"\x07example\x04test\x00\x00\x01\x00\x01");
        if response {
            for (rtype, rdata) in [
                (1, &[203, 0, 113, 1][..]),
                (
                    28,
                    &[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1][..],
                ),
            ] {
                bytes.extend([
                    0xc0,
                    0x0c,
                    0,
                    rtype,
                    0,
                    1,
                    0,
                    0,
                    0,
                    60,
                    0,
                    rdata.len() as u8,
                ]);
                bytes.extend_from_slice(rdata);
            }
        }
        bytes
    }

    fn dns_packet(response: bool, over_tcp: bool, us: i128) -> Packet {
        let (src, dst, sport, dport) = if response {
            (SERVER, CLIENT, 53, 12345)
        } else {
            (CLIENT, SERVER, 12345, 53)
        };
        let message = dns_message(response);
        if over_tcp {
            let mut payload = (message.len() as u16).to_be_bytes().to_vec();
            payload.extend(message);
            packet(src, dst, 6, &tcp(sport, dport, 1, 0x18, &payload), us)
        } else {
            packet(src, dst, 17, &udp(sport, dport, &message), us)
        }
    }

    fn assert_link(
        relations: &SessionRelations,
        index: usize,
        peer: usize,
        kind: CausalKind,
        rtt: Option<u64>,
    ) {
        let link = relations.causal_link(index).unwrap();
        assert_eq!((link.peer_index, link.kind, link.rtt_us), (peer, kind, rtt));
        let timed_response = rtt.is_some()
            && matches!(
                kind,
                CausalKind::DnsResponseToRequest
                    | CausalKind::IcmpReplyToRequest
                    | CausalKind::TcpSynAckToSyn
            );
        assert_eq!(link.counts_for_rtt, timed_response);
    }

    #[test]
    fn dns_pairs_udp_and_tcp_independently_and_resolves_a_and_aaaa() {
        let relations = SessionRelations::build_from_packets(&[
            dns_packet(false, false, 0),
            dns_packet(false, true, 100),
            dns_packet(true, true, 520),
            dns_packet(true, false, 23_400),
        ]);
        use CausalKind::*;
        assert_link(&relations, 0, 3, DnsRequestToResponse, Some(23_400));
        assert_link(&relations, 3, 0, DnsResponseToRequest, Some(23_400));
        assert_link(&relations, 1, 2, DnsRequestToResponse, Some(420));
        assert_link(&relations, 2, 1, DnsResponseToRequest, Some(420));
        assert_eq!(
            relations.causal_link(0).unwrap().label,
            "→ 应答 #4 · 23.4 ms"
        );
        for endpoint in [
            "203.0.113.1",
            "203.0.113.1:443",
            "2001:db8::1",
            "[2001:db8::1]:443",
        ] {
            assert_eq!(relations.resolve_ip_str(endpoint), Some("example.test"));
        }
        assert_eq!(relations.resolve_ip_str("[2001:db8::1]:wrong"), None);
        assert_eq!(relations.avg_rtt_ms(SERVER, CLIENT), Some(11.91));
        assert_eq!(format_rtt(420), "420 µs");
        assert_eq!(format_rtt(1_250_000), "1.25 s");
    }

    #[test]
    fn dns_pairing_uses_the_inclusive_nanosecond_window_and_transport() {
        for tcp in [false, true] {
            let request = dns_packet(false, tcp, 0);
            let mut response = dns_packet(true, tcp, 0);
            response.timestamp_ns = Some(10_000_000_000);
            let relations =
                SessionRelations::build_from_packets(&[request.clone(), response.clone()]);
            assert_link(
                &relations,
                1,
                0,
                CausalKind::DnsResponseToRequest,
                Some(10_000_000),
            );

            response.timestamp_ns = Some(10_000_000_001);
            assert!(
                SessionRelations::build_from_packets(&[request.clone(), response])
                    .causal_link(1)
                    .is_none()
            );
            assert!(
                SessionRelations::build_from_packets(&[request, dns_packet(true, !tcp, 1)])
                    .causal_link(1)
                    .is_none()
            );
        }
    }

    #[test]
    fn dns_relations_pair_coalesced_messages_up_to_the_segment_cap() {
        let framed = |id: u16, response| {
            let mut message = dns_message(response);
            message[..2].copy_from_slice(&id.to_be_bytes());
            let mut bytes = (message.len() as u16).to_be_bytes().to_vec();
            bytes.extend(message);
            bytes
        };
        for (message_count, response_ids) in [(2, [1, 2, 3]), (33, [2, 32, 33])] {
            let mut payload: Vec<_> = (1..=message_count)
                .flat_map(|id| framed(id, false))
                .collect();
            payload.extend([0, 12, 0]); // Incomplete trailing message.
            let mut packets = vec![packet(
                CLIENT,
                SERVER,
                6,
                &tcp(12345, 53, 1, 0x18, &payload),
                0,
            )];
            for id in response_ids {
                let reply = tcp(53, 12345, u32::from(id), 0x18, &framed(id, true));
                packets.push(packet(SERVER, CLIENT, 6, &reply, 100));
            }
            let relations = SessionRelations::build_from_packets(&packets);
            for index in 1..=2 {
                assert_link(
                    &relations,
                    index,
                    0,
                    CausalKind::DnsResponseToRequest,
                    Some(100),
                );
            }
            assert!(relations.causal_link(3).is_none());
        }
    }

    fn client_hello(host: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([0x11; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]); // Session ID, cipher suites, compression
        body.extend(((host.len() + 9) as u16).to_be_bytes());
        body.extend([0, 0]); // server_name extension
        body.extend(((host.len() + 5) as u16).to_be_bytes());
        body.extend(((host.len() + 3) as u16).to_be_bytes());
        body.push(0); // host_name
        body.extend((host.len() as u16).to_be_bytes());
        body.extend_from_slice(host);
        let mut record = vec![22, 3, 3];
        record.extend(((body.len() + 4) as u16).to_be_bytes());
        record.extend([1, 0, 0, body.len() as u8]);
        record.extend(body);
        record
    }

    #[test]
    fn tls_sni_is_a_fallback_and_dns_takes_priority_in_either_order() {
        let hello = tcp(12345, 443, 1, 0x18, &client_hello(b"tls.example"));
        let packets = [
            packet(CLIENT, ANSWER_V4, 6, &hello, 0),
            dns_packet(true, false, 1_000),
            packet(CLIENT, ANSWER_V4, 6, &hello, 2_000),
            packet(CLIENT, SERVER, 6, &hello, 3_000),
        ];
        let fallback = SessionRelations::build_from_packets(&packets[..1]);
        assert_eq!(fallback.resolve_ip_str("203.0.113.1"), Some("tls.example"));
        let relations = SessionRelations::build_from_packets(&packets);
        assert_eq!(
            relations.resolve_ip_str("203.0.113.1"),
            Some("example.test")
        );
        assert_eq!(
            relations.resolve_ip_str("198.51.100.20"),
            Some("tls.example")
        );
        let dns_first = SessionRelations::build_from_packets(&packets[1..]);
        assert_eq!(
            dns_first.resolve_ip_str("203.0.113.1"),
            Some("example.test")
        );
    }

    #[test]
    fn icmp_echo_pairs_v4_and_v6_and_rejects_out_of_window_timestamps() {
        use CausalKind::*;
        for (a, b, proto, request, reply) in [
            (CLIENT, SERVER, 1, 8, 0),
            (IpAddr::V6(Ipv6Addr::LOCALHOST), ANSWER_V6, 58, 128, 129),
        ] {
            let mut packets = [
                packet(a, b, proto, &[request, 0, 0, 0, 1, 2, 0, 7], 0),
                packet(b, a, proto, &[reply, 0, 0, 0, 1, 2, 0, 7], -1),
                packet(b, a, proto, &[reply, 0, 0, 0, 1, 2, 0, 8], 400),
                packet(b, a, proto, &[reply, 0, 0, 0, 1, 2, 0, 7], 500),
                packet(a, b, proto, &[request, 0, 0, 0, 1, 2, 0, 7], 900),
                packet(b, a, proto, &[reply, 0, 0, 0, 1, 2, 0, 7], 30_000_900),
            ];
            let relations = SessionRelations::build_from_packets(&packets);
            assert_link(&relations, 0, 3, IcmpRequestToReply, Some(500));
            assert_link(&relations, 3, 0, IcmpReplyToRequest, Some(500));
            assert_eq!(relations.links.len(), 2);

            packets[3].timestamp_ns = None;
            let untimed = SessionRelations::build_from_packets(&packets);
            assert_link(&untimed, 3, 0, IcmpReplyToRequest, None);
            assert_eq!(untimed.avg_rtt_ms(a, b), None);
        }
    }

    #[test]
    fn tcp_links_syn_handshake_and_retransmissions_without_linking_pure_acks() {
        let syn = tcp(12345, 443, 100, 0x02, b"");
        let data = tcp(12345, 443, 101, 0x18, b"data");
        let relations = SessionRelations::build_from_packets(&[
            packet(CLIENT, SERVER, 6, &syn, 0),
            packet(CLIENT, SERVER, 6, &syn, 1_000),
            syn_ack(101, 2_000),
            packet(CLIENT, SERVER, 6, &data, 3_000),
            packet(CLIENT, SERVER, 6, &tcp(12345, 443, 101, 0x10, b""), 4_000),
            packet(CLIENT, SERVER, 6, &data, 5_000),
            packet(CLIENT, SERVER, 6, &data, 30_003_000),
        ]);
        use CausalKind::*;
        assert!(relations.causal_link(0).is_none());
        assert!(relations.causal_link(2).is_none());
        assert_eq!(relations.avg_rtt_ms(CLIENT, SERVER), None);
        assert_link(&relations, 1, 0, TcpRetransmissionOf, None);
        assert_link(&relations, 5, 3, TcpRetransmissionOf, None);
        assert_eq!(relations.causal_link(5).unwrap().label, "重传原帧 #4");
        assert!(relations.causal_link(4).is_none());
        assert!(relations.causal_link(6).is_none());
    }

    #[test]
    fn tcp_syn_ack_selects_the_directional_syn_sequence_and_wraps() {
        let syn = |seq| packet(CLIENT, SERVER, 6, &tcp(12345, 443, seq, 0x02, b""), 0);
        let relations = SessionRelations::build_from_packets(&[
            syn(31),
            syn(u32::MAX),
            syn_ack(30, 1_000),
            syn_ack(0, 2_000),
        ]);
        assert!(relations.causal_link(0).is_none());
        assert!(relations.causal_link(2).is_none());
        assert_link(&relations, 3, 1, CausalKind::TcpSynAckToSyn, Some(2_000));
        assert_eq!(relations.flow_rtt_us[&ordered(CLIENT, SERVER)], (2_000, 1));

        let fast_open = packet(CLIENT, SERVER, 6, &tcp(12345, 443, 31, 0x02, b"data"), 0);
        assert!(
            SessionRelations::build_from_packets(&[fast_open, syn_ack(32, 2_000)])
                .links
                .is_empty()
        );
    }

    #[test]
    fn dns_requires_reverse_endpoints_and_the_same_question_within_ten_seconds() {
        let request = dns_packet(false, false, 0);
        let mut response = dns_message(true);
        let mismatching_responses = [
            (12 + 1, b'x'), // QNAME
            (12 + 15, 28),  // QTYPE low byte
            (12 + 17, 3),   // QCLASS low byte
        ];
        for (position, value) in mismatching_responses {
            let mut other = response.clone();
            other[position] = value;
            let packet = packet(SERVER, CLIENT, 17, &udp(53, 12345, &other), 1);
            assert!(
                SessionRelations::build_from_packets(&[request.clone(), packet])
                    .links
                    .is_empty()
            );
        }
        response[13..20].make_ascii_uppercase();
        let udp_response = udp(53, 12345, &response);
        let wrong_direction = packet(CLIENT, SERVER, 17, &udp(12345, 53, &response), 1);
        let on_boundary = packet(SERVER, CLIENT, 17, &udp_response, 10_000_000);
        let late = packet(SERVER, CLIENT, 17, &udp_response, 10_000_001);
        assert!(
            SessionRelations::build_from_packets(&[request.clone(), late])
                .links
                .is_empty()
        );
        let result =
            SessionRelations::build_from_packets(&[request.clone(), wrong_direction, on_boundary]);
        assert_link(
            &result,
            2,
            0,
            CausalKind::DnsResponseToRequest,
            Some(10_000_000),
        );

        let duplicate = dns_packet(false, false, 5_000_000);
        let early_reply = packet(SERVER, CLIENT, 17, &udp_response, 5_000_001);
        assert!(SessionRelations::build_from_packets(&[
            request.clone(),
            duplicate.clone(),
            early_reply
        ])
        .links
        .is_empty());
        let after_first_expired = packet(SERVER, CLIENT, 17, &udp_response, 10_000_001);
        let result =
            SessionRelations::build_from_packets(&[request, duplicate, after_first_expired]);
        assert_link(
            &result,
            2,
            1,
            CausalKind::DnsResponseToRequest,
            Some(5_000_001),
        );
    }

    #[test]
    fn dns_reversal_expires_each_candidate_independently() {
        use CausalKind::DnsResponseToRequest;

        for (requests, expected) in [
            (&[9, 0, 11][..], None),
            (&[9, 8, 0][..], None),
            (&[9, 0][..], Some((0, 2_000_000))),
            (&[0, 11][..], Some((1, 0))),
        ] {
            let mut frames: Vec<_> = requests
                .iter()
                .map(|s| dns_packet(false, false, s * 1_000_000))
                .collect();
            let response_id = frames.len();
            frames.push(dns_packet(true, false, 11_000_000));
            let relations = SessionRelations::build_from_packets(&frames);
            if let Some((request, rtt)) = expected {
                assert_link(
                    &relations,
                    response_id,
                    request,
                    DnsResponseToRequest,
                    Some(rtt),
                );
                assert_eq!(relations.rtt_for_frame(response_id), Some(rtt));
            } else {
                assert!(relations.links.is_empty(), "{requests:?}");
                assert_eq!(relations.rtt_for_frame(response_id), None);
            }
        }
    }

    #[test]
    fn response_rtt_survives_icmp_priority_and_expires_with_the_live_watermark() {
        let mut builder = RelationsBuilder::new_with_limits(RelationsLimits::live_default());
        let mut relations = SessionRelations::default();
        let response = dns_packet(true, false, 120);
        let mut quote = vec![3, 3, 0, 0, 0, 0, 0, 0];
        quote.extend_from_slice(&response.data[..28]);
        builder.observe_packet(&mut relations, 0, &dns_packet(false, false, 0));
        builder.observe_packet(&mut relations, 1, &response);
        builder.observe_packet(&mut relations, 2, &packet(CLIENT, SERVER, 1, &quote, 160));
        assert_link(&relations, 1, 2, CausalKind::TriggeredIcmpError, None);
        assert_eq!(relations.rtt_for_frame(1), Some(120));
        assert_eq!(relations.rtt_for_frame(0), None);
        assert_eq!(relations.rtt_for_frame(2), None);
        assert!(relations.flow_rtt_us.is_empty());

        builder.advance_watermark(65_537);
        builder.prune_links(&mut relations);
        assert_eq!(relations.rtt_for_frame(1), Some(120));
        assert!(relations.causal_link(1).is_some());
        builder.advance_watermark(65_538);
        builder.prune_links(&mut relations);
        assert_eq!(relations.rtt_for_frame(1), None);
        assert!(relations.causal_link(1).is_none());
    }

    #[test]
    fn tcp_dns_and_icmp_pairs_share_interface_and_ordered_vlan_scope() {
        let requests_and_replies = [
            (
                packet(CLIENT, SERVER, 6, &tcp(12345, 443, 1, 0x02, b""), 0),
                syn_ack(2, 50),
            ),
            (dns_packet(false, false, 0), dns_packet(true, false, 50)),
            (
                packet(CLIENT, SERVER, 1, &[8, 0, 0, 0, 0, 1, 0, 7], 0),
                packet(SERVER, CLIENT, 1, &[0, 0, 0, 0, 0, 1, 0, 7], 50),
            ),
        ];
        let vlan = |ip: &[u8], outer: u16, inner: u16| {
            let mut eth = vec![0; 12];
            eth.extend([0x88, 0xa8]);
            eth.extend(outer.to_be_bytes());
            eth.extend([0x81, 0]);
            eth.extend(inner.to_be_bytes());
            eth.extend([0x08, 0]);
            eth.extend(ip);
            eth
        };
        for (request, response) in requests_and_replies {
            let mut relations = SessionRelations::default();
            let mut builder = RelationsBuilder::new();
            for (index, (frame, iface, outer, inner)) in [
                (&request, Some(1), 10, 20),
                (&response, Some(2), 10, 20),
                (&response, None, 10, 20),
                (&response, Some(1), 20, 10),
                (&response, Some(1), 10, 20 | 0xe000), // PCP varies independently of VID
            ]
            .into_iter()
            .enumerate()
            {
                builder.observe_raw_in_section_and_interface(
                    &mut relations,
                    1,
                    iface,
                    index,
                    frame.timestamp_ns,
                    1,
                    &vlan(&frame.data, outer, inner),
                );
            }
            assert_eq!(relations.links.len(), 2);
            assert_eq!(relations.causal_link(4).unwrap().peer_index, 0);
            assert!(relations.causal_link(4).unwrap().counts_for_rtt);
        }
    }

    #[test]
    fn watermark_prunes_links_after_a_batch_of_skipped_frames() {
        let mut builder = RelationsBuilder::new_with_limits(RelationsLimits::live_default());
        let mut relations = SessionRelations::default();
        builder.observe_packet(&mut relations, 0, &dns_packet(false, false, 0));
        builder.observe_packet(&mut relations, 1, &dns_packet(true, false, 100));
        builder.advance_watermark(65_537);
        builder.advance_watermark(5);
        builder.prune_links(&mut relations);
        assert!(relations.causal_link(0).is_none());
        assert!(relations.causal_link(1).is_some());
        builder.advance_watermark(usize::MAX);
        builder.prune_links(&mut relations);
        assert!(relations.links.is_empty());
    }

    #[test]
    fn tcp_handshakes_and_rtt_stay_within_their_section() {
        let mut syn = packet(CLIENT, SERVER, 6, &tcp(12345, 443, 100, 0x02, b""), 0);
        let mut syn_ack = syn_ack(101, 10_000);
        syn_ack.section = 1;
        let cross_section = SessionRelations::build_from_packets(&[syn.clone(), syn_ack.clone()]);
        assert!(cross_section.links.is_empty());
        assert_eq!(cross_section.avg_rtt_ms(CLIENT, SERVER), None);
        assert_eq!(cross_section.avg_rtt_ms_in_section(1, CLIENT, SERVER), None);

        syn.section = 1;
        let same_section = SessionRelations::build_from_packets(&[syn, syn_ack]);
        assert_link(
            &same_section,
            0,
            1,
            CausalKind::TcpSynToSynAck,
            Some(10_000),
        );
        assert_link(
            &same_section,
            1,
            0,
            CausalKind::TcpSynAckToSyn,
            Some(10_000),
        );
        assert_eq!(same_section.avg_rtt_ms(CLIENT, SERVER), None);
        assert_eq!(
            same_section.avg_rtt_ms_in_section(1, CLIENT, SERVER),
            Some(10.0)
        );
    }

    #[test]
    fn icmp_errors_link_quoted_udp_and_tcp_back_to_the_latest_trigger() {
        for (proto, payload, kind, code, reason) in [
            (17, udp(12345, 33434, b"probe"), 11, 0, "TTL 超时"),
            (6, tcp(12345, 443, 100, 0x02, b""), 3, 3, "端口不可达"),
        ] {
            let trigger = packet(CLIENT, SERVER, proto, &payload, 1_000);
            let mut error = vec![kind, code, 0, 0, 0, 0, 0, 0];
            error.extend_from_slice(&trigger.data[..28]);
            let relations = SessionRelations::build_from_packets(&[
                packet(CLIENT, SERVER, proto, &payload, 0),
                trigger,
                packet(SERVER, CLIENT, 1, &error, 2_000),
                packet(SERVER, CLIENT, 1, &error, 3_000),
            ]);
            use CausalKind::*;
            assert_link(&relations, 2, 1, IcmpErrorTriggeredBy, None);
            assert_link(&relations, 3, 1, IcmpErrorTriggeredBy, None);
            assert_link(&relations, 1, 2, TriggeredIcmpError, None);
            assert_eq!(
                relations.causal_link(2).unwrap().label,
                format!("由 #2 触发 ({reason})")
            );
        }
    }

    #[test]
    fn icmpv6_errors_use_echo_id_and_seq_and_take_priority_over_echo_rtt_links() {
        let client = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let request = packet(client, ANSWER_V6, 58, &[128, 0, 0, 0, 1, 2, 0, 7], 0);
        let mut error = vec![2, 0, 0, 0, 0, 0, 5, 0];
        error.extend_from_slice(&request.data);
        let relations = SessionRelations::build_from_packets(&[
            request,
            packet(client, ANSWER_V6, 58, &[128, 0, 0, 0, 1, 2, 0, 8], 100),
            packet(ANSWER_V6, client, 58, &error, 200),
            packet(ANSWER_V6, client, 58, &[129, 0, 0, 0, 1, 2, 0, 7], 500),
        ]);
        use CausalKind::*;
        assert_link(&relations, 2, 0, IcmpErrorTriggeredBy, None);
        assert_link(&relations, 0, 2, TriggeredIcmpError, None);
        assert_link(&relations, 3, 0, IcmpReplyToRequest, Some(500));
        assert_eq!(relations.avg_rtt_ms(client, ANSWER_V6), Some(0.5));
    }

    #[test]
    fn raw_observations_across_chunks_match_the_batch_indexes() {
        let syn = tcp(12345, 443, 100, 0x02, b"");
        let probe = packet(CLIENT, SERVER, 17, &udp(12345, 33434, b"probe"), 200);
        let mut error = vec![11, 0, 0, 0, 0, 0, 0, 0];
        error.extend_from_slice(&probe.data[..28]);
        let mut echo = packet(CLIENT, SERVER, 1, &[8, 0, 0, 0, 1, 2, 0, 7], 400);
        echo.timestamp_ns = None;
        let packets = [
            dns_packet(false, false, 0),
            packet(CLIENT, SERVER, 6, &syn, 100),
            probe,
            packet(CLIENT, SERVER, 6, &syn, 300),
            echo,
            dns_packet(true, false, 500),
            syn_ack(101, 600),
            packet(SERVER, CLIENT, 1, &error, 700),
            packet(SERVER, CLIENT, 1, &[0, 0, 0, 0, 1, 2, 0, 7], 800),
        ];

        let mut builder = RelationsBuilder::new();
        let mut incremental = SessionRelations::default();
        for (batch_index, batch) in packets.chunks(3).enumerate() {
            for (offset, packet) in batch.iter().enumerate() {
                builder.observe_packet(&mut incremental, batch_index * 3 + offset, packet);
            }
            let batch_result =
                SessionRelations::build_from_packets(&packets[..batch_index * 3 + batch.len()]);
            assert_eq!(incremental.ip_to_host, batch_result.ip_to_host);
            assert_eq!(incremental.links, batch_result.links);
            assert_eq!(incremental.flow_rtt_us, batch_result.flow_rtt_us);
        }
    }

    #[test]
    fn live_retention_stays_bounded_during_dense_dns_traffic() {
        let limits = RelationsLimits::live_default();
        let mut builder = RelationsBuilder::new_with_limits(limits);
        let mut relations = SessionRelations::default();
        let request = dns_packet(false, false, 0);
        let mut response = dns_packet(true, false, 0);
        let answer = response
            .data
            .windows(4)
            .position(|bytes| bytes == [203, 0, 113, 1])
            .unwrap();
        const PAIRS: usize = 52_000;

        for i in 0..PAIRS {
            let address = (0xc612_0000 + i as u32).to_be_bytes();
            response.data[answer..answer + 4].copy_from_slice(&address);
            let index = 2 * i;
            let timestamp = 1_000_000 * i as i128;
            builder.observe_raw(&mut relations, index, 101, Some(timestamp), &request.data);
            builder.observe_raw(
                &mut relations,
                index + 1,
                101,
                Some(timestamp + 200_000),
                &response.data,
            );
            assert!(relations.links.len() <= 65_536);
            assert!(relations.ip_to_host.len() <= 16_384);
        }

        assert_eq!(relations.links.len(), 65_536);
        assert_eq!(relations.ip_to_host.len(), 16_384);
        assert!(relations.flow_rtt_us.is_empty());
        assert!(relations.causal_link(2 * PAIRS - 65_536 - 1).is_none());
        assert_eq!(relations.resolve_ip_str("198.18.0.0"), None);
        let latest = Ipv4Addr::from(0xc612_0000 + (PAIRS - 1) as u32);
        assert_eq!(
            relations.resolve_ip_str(&latest.to_string()),
            Some("example.test")
        );
        assert_link(
            &relations,
            2 * PAIRS - 2,
            2 * PAIRS - 1,
            CausalKind::DnsRequestToResponse,
            Some(200),
        );
        assert_link(
            &relations,
            2 * PAIRS - 1,
            2 * PAIRS - 2,
            CausalKind::DnsResponseToRequest,
            Some(200),
        );
    }

    #[test]
    fn live_window_advances_on_empty_frames_and_rejects_late_reverse_links() {
        let mut builder = RelationsBuilder::new_with_limits(RelationsLimits {
            max_link_window: Some(4),
            ..RelationsLimits::default()
        });
        let mut relations = SessionRelations::default();
        let request = dns_packet(false, false, 0);
        let response = dns_packet(true, false, 200);
        builder.observe_packet(&mut relations, 0, &request);
        builder.observe_packet(&mut relations, 1, &response);
        builder.observe_packet(&mut relations, 2, &request);
        builder.observe_raw(&mut relations, 5, 0, None, &[]);
        assert!(relations.causal_link(0).is_none());
        assert_link(
            &relations,
            1,
            0,
            CausalKind::DnsResponseToRequest,
            Some(200),
        );

        let sparse_index = usize::MAX / 2;
        builder.observe_raw(&mut relations, sparse_index, 0, None, &[]);
        assert!(relations.links.is_empty());
        builder.observe_packet(&mut relations, sparse_index + 1, &response);
        assert_link(
            &relations,
            sparse_index + 1,
            2,
            CausalKind::DnsResponseToRequest,
            Some(200),
        );
        assert!(relations.causal_link(2).is_none());
    }

    #[test]
    fn live_host_fifo_preserves_dns_replacement_and_tls_first_seen() {
        let mut builder = RelationsBuilder::new_with_limits(RelationsLimits {
            max_hosts: Some(3),
            ..RelationsLimits::live_default()
        });
        let mut relations = SessionRelations::default();
        let tls = |dst, host: &[u8]| {
            packet(
                CLIENT,
                dst,
                6,
                &tcp(12345, 443, 1, 0x18, &client_hello(host)),
                0,
            )
        };
        builder.observe_packet(&mut relations, 0, &tls(ANSWER_V4, b"first.test"));
        builder.observe_packet(&mut relations, 1, &tls(ANSWER_V4, b"later.test"));
        assert_eq!(relations.resolve_ip_str("203.0.113.1"), Some("first.test"));

        let mut other_section = tls(ANSWER_V4, b"other.test");
        other_section.section = 1;
        builder.observe_packet(&mut relations, 2, &other_section);
        builder.observe_packet(&mut relations, 3, &dns_packet(true, false, 200));
        assert_eq!(
            relations.resolve_ip_str("203.0.113.1"),
            Some("example.test")
        );
        builder.observe_packet(&mut relations, 4, &tls(SERVER, b"server.test"));
        assert_eq!(relations.resolve_ip_str("203.0.113.1"), None);
        assert_eq!(
            relations.resolve_ip_str_in_section(1, "203.0.113.1"),
            Some("other.test")
        );
        builder.observe_packet(&mut relations, 5, &tls(CLIENT, b"client.test"));
        assert!(!relations.other_sections.contains_key(&1));
    }

    #[test]
    fn capped_lookup_evicts_old_insertions_without_losing_refreshed_keys() {
        let mut recent = Recent::default();
        let frame = |index| RecentFrame {
            index,
            timestamp_ns: Some(index as i128 * 1_000),
        };
        for i in 0..LOOKUP_LIMIT {
            recent.insert(i, frame(i));
        }
        // Updating existing keys refreshes them in place without evicting key 0.
        recent.insert(1, frame(LOOKUP_LIMIT));
        recent.insert(2, frame(LOOKUP_LIMIT + 1));
        assert!(recent.frames.contains_key(&0));
        // Inserting two new keys evicts 0 and 3 (leaving refreshed 1 and 2 intact).
        recent.insert(LOOKUP_LIMIT, frame(LOOKUP_LIMIT + 2));
        recent.insert(LOOKUP_LIMIT + 1, frame(LOOKUP_LIMIT + 3));
        assert!(!recent.frames.contains_key(&0));
        assert!(!recent.frames.contains_key(&3));
        let refreshed = recent.get(&1).unwrap();
        assert_eq!(refreshed.index, LOOKUP_LIMIT);
        assert_eq!(refreshed.timestamp_ns, Some(LOOKUP_LIMIT as i128 * 1_000));
        assert_eq!(recent.frames.len(), LOOKUP_LIMIT);
        assert!(recent.entries.len() <= LOOKUP_LIMIT);
    }

    #[test]
    fn duplicate_key_storm_does_not_evict_other_active_flows_and_rtt_mean_keeps_f64_precision() {
        let mut recent = Recent::default();
        let frame = |index| RecentFrame {
            index,
            timestamp_ns: Some(index as i128 * 1_000),
        };
        for i in 0..LOOKUP_LIMIT {
            recent.insert(i, frame(i));
        }
        // 1 busy flow sending LOOKUP_LIMIT packets must not evict any of the other active flows.
        for step in 0..LOOKUP_LIMIT {
            recent.insert(0, frame(LOOKUP_LIMIT + step));
        }
        assert_eq!(recent.frames.len(), LOOKUP_LIMIT);
        assert_eq!(recent.entries.len(), LOOKUP_LIMIT);
        assert_eq!(recent.get(&0).unwrap().index, 2 * LOOKUP_LIMIT - 1);
        for other in 1..LOOKUP_LIMIT {
            assert_eq!(recent.get(&other).unwrap().index, other);
        }

        // Large cumulative RTT sum (> 2^24 us) preserves precision via f64 division before casting to f32.
        let mut relations = SessionRelations::default();
        let sum: u64 = 100_000_000_123;
        let count: u32 = 100_000;
        relations
            .flow_rtt_us
            .insert(ordered(CLIENT, SERVER), (sum, count));
        let expected = (sum as f64 / count as f64 / 1_000.0) as f32;
        assert_eq!(relations.avg_rtt_ms(CLIENT, SERVER), Some(expected));
    }
}
