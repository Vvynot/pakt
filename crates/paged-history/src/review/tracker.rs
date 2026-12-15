//! State is scoped to one recording section, interface and VLAN stack.
//! Only protocol identities can join observations. Time may reject an
//! association, but is never sufficient to create one.
use super::{
    recent::{Exchanges, Stamp},
    store::{compact, Pending},
    stream::{Segment, Streams},
    Event, Kind, Tab,
};
use protocol_analyzer_core::{
    self as core,
    l7::{self, L7Protocol},
    link_evidence::{frame_vlan_ids, inspect_arp_ipv4, inspect_icmp_echo},
    DnsStatus, DnsTracker, ProtocolKind, ProtocolLayer, TransportData,
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
};

const PENDING: usize = 2048;
const LINK_SCOPES: usize = 512;
type Mac = [u8; 6];
type Echo = (u32, IpAddr, IpAddr, u16, u16, Vec<u8>);
type Arp = (u32, Ipv4Addr, Mac, Ipv4Addr);
pub(super) struct Frame<'a> {
    pub id: u64,
    pub section: u32,
    pub interface: u32,
    pub ns: i128,
    pub link: u32,
    pub length: u32,
    pub data: &'a [u8],
    pub malformed: bool,
}
pub(super) struct Tracker {
    domains: BTreeMap<(u32, Vec<u16>), u32>,
    streams: Streams,
    dns: DnsTracker,
    echo: Exchanges<Echo, 2048>,
    arp: Exchanges<Arp, 16384>,
}
impl Default for Tracker {
    fn default() -> Self {
        Self {
            domains: Default::default(),
            streams: Default::default(),
            dns: DnsTracker::new(PENDING),
            echo: Default::default(),
            arp: Default::default(),
        }
    }
}
impl Pending {
    pub(super) fn record(
        &mut self,
        tab: Tab,
        kind: Kind,
        summary: impl Into<String>,
        note: impl Into<String>,
        frames: Vec<u64>,
        elapsed_ns: Option<u64>,
    ) {
        self.push_event(
            tab,
            Event {
                kind,
                summary: summary.into(),
                note: note.into(),
                frames,
                elapsed_ns,
            },
        )
    }
    fn notice(&mut self, k: Kind, title: &str, note: impl Into<String>, id: u64) {
        self.record(Tab::Notices, k, title, note, vec![id], None)
    }
}
impl Tracker {
    pub(super) fn visit(&mut self, f: Frame<'_>, p: &mut Pending) {
        let raw = f.data;
        let id = f.id;
        let visible = id != 0;
        if visible {
            p.coverage.matched += 1;
            p.coverage.bytes += u64::from(f.length);
            if raw.len() < f.length as usize {
                p.coverage.truncated += 1;
                p.notice(
                    Kind::Truncated,
                    "报文截断",
                    format!("记录了 {} / {} 字节", raw.len(), f.length),
                    id,
                );
            }
            if f.malformed {
                p.coverage.malformed += 1;
                p.notice(
                    Kind::Malformed,
                    "部分字段无法解析",
                    "查看协议字段与原始字节",
                    id,
                );
            }
            if raw.is_empty() {
                p.coverage.skipped += 1;
                return;
            }
            let checks = core::verify_frame_checksums(f.link, raw);
            let verified = |s| {
                matches!(
                    s,
                    core::ChecksumStatus::Valid | core::ChecksumStatus::Invalid { .. }
                )
            };
            p.coverage.checksum_checked += u64::from(
                checks.ipv4.is_some_and(verified)
                    || checks.transport.is_some_and(|(_, s)| verified(s)),
            );
            if checks.has_invalid() {
                p.coverage.checksum_mismatch += 1;
                if p.coverage.checksum_mismatch <= 16 {
                    p.notice(
                        Kind::Checksum,
                        "校验和值不符",
                        "网卡卸载也会产生这种记录，不能凭此认定传输错误",
                        id,
                    )
                }
            }
        }
        let layers = core::inspect_frame_layers(f.link, raw, &[]);
        let domain = (f.interface, frame_vlan_ids(raw, &layers));
        let next = self.domains.len() as u32;
        let space = if self.domains.len() < LINK_SCOPES {
            Some(*self.domains.entry(domain).or_insert(next))
        } else {
            self.domains.get(&domain).copied()
        };
        if space.is_none() {
            p.coverage.limited_state += 1;
        }
        let Some((t, payload)) = core::inspect_transport_layers_with_payload(raw, &layers) else {
            if let Some(domain) = space {
                self.link(&f, &layers, domain, p)
            }
            return;
        };
        let key = t.flow_key(f.section, f.interface);
        let reverse = t.source != key.a;
        let tcp = matches!(t.data, TransportData::Tcp { .. });
        let summary = l7::inspect_l7_summary(tcp, t.source.port(), t.destination.port(), payload);
        if visible {
            let dir = usize::from(reverse);
            p.coverage.transport += 1;
            let flow = p.flow(key, id);
            flow.packets[dir] += 1;
            flow.bytes[dir] += u64::from(f.length);
            flow.last = id;
            if let Some(name) = summary
                .as_ref()
                .filter(|info| matches!(info.protocol, L7Protocol::Tls | L7Protocol::Http))
                .and_then(|info| info.host_or_sni.as_ref())
            {
                let name = compact(name.clone(), 240);
                if flow.name.is_empty() {
                    flow.name = name
                } else if flow.name != name {
                    flow.multiple_names = true
                }
            }
        }
        let is_http = summary
            .as_ref()
            .is_some_and(|info| info.protocol == L7Protocol::Http);
        let mut tracked_http = false;
        let dns = t.source.port() == 53 || t.destination.port() == 53;
        let h = if tcp && key.a != key.b {
            core::inspect_tcp_header(f.link, raw)
        } else {
            None
        };
        if let Some(h) = h {
            if visible {
                if h.flags & 4 != 0 {
                    p.coverage.resets += 1;
                    p.flow(key, id).resets += 1;
                    p.notice(
                        Kind::Reset,
                        "TCP 重置",
                        format!("{} → {} · RST", t.source, t.destination),
                        id,
                    );
                } else if h.window == 0 && h.flags & 0x03 == 0 {
                    p.flow(key, id).zero_window += 1;
                    p.notice(
                        Kind::Window,
                        "TCP 接收窗口为零",
                        format!("{} → {}", t.source, t.destination),
                        id,
                    );
                }
            }
            if let Some(d) = space {
                tracked_http = self.streams.observe(
                    &f,
                    key,
                    d,
                    Segment {
                        transport: t,
                        data: payload,
                        tcp: h,
                        http: is_http,
                    },
                    p,
                );
                if dns && h.flags & 6 != 0 {
                    self.dns.close_tcp(f.section, d, t.source, t.destination)
                }
            }
        }
        if dns && (!tcp || h.is_some_and(|v| v.flags & 4 == 0)) {
            if let Some(d) = space {
                let prior = self.dns.pending_overflow();
                let replies =
                    self.dns
                        .observe_packet(t, payload, id as usize, f.section, d, Some(f.ns));
                if h.is_some_and(|h| h.flags & 1 != 0) {
                    self.dns.close_tcp(f.section, d, t.source, t.destination)
                }
                if !visible {
                    return;
                }
                p.coverage.limited_state += self.dns.pending_overflow().saturating_sub(prior);
                if !replies.is_empty() {
                    for answer in replies {
                        let mut frames = vec![id];
                        let mut elapsed = None;
                        let status = match answer.status {
                            DnsStatus::Unique
                                if answer.requests.len() == 1 && answer.requests[0] != 0 =>
                            {
                                frames.insert(0, answer.requests[0] as u64);
                                elapsed = answer.rtt_ns.and_then(|v| u64::try_from(v).ok());
                                if let Some(ns) = elapsed {
                                    p.coverage.dns_pairs += 1;
                                    p.coverage.dns_total_ns =
                                        p.coverage.dns_total_ns.saturating_add(ns);
                                }
                                "请求与应答"
                            }
                            DnsStatus::Unique => "仅本条应答在范围内",
                            DnsStatus::Ambiguous => "请求重复或应答可能重发",
                            DnsStatus::PendingLimit => "请求过多，无法确认配对",
                            DnsStatus::Unmatched => "仅见应答",
                            _ => "时间不明确",
                        };
                        let title = format!(
                            "DNS · {} · {}",
                            answer.key.name,
                            l7::format_qtype(answer.key.qtype)
                        );
                        let note = format!(
                            "{status} · ID {} · {}  {}",
                            answer.key.id,
                            l7::rcode_name(answer.rcode),
                            answer
                                .answers
                                .iter()
                                .take(4)
                                .map(String::as_str)
                                .collect::<Vec<_>>()
                                .join(" · ")
                        );
                        p.record(Tab::Exchanges, Kind::Dns, title, note, frames, elapsed)
                    }
                    return;
                }
            }
        }
        if !visible {
            return;
        }
        if let Some(info) = summary {
            let kind = match info.protocol {
                L7Protocol::Http if tracked_http => return,
                L7Protocol::Http => Kind::Http,
                L7Protocol::Dns | L7Protocol::Mdns => Kind::Dns,
                L7Protocol::Tls => Kind::Tls,
                _ => Kind::Other,
            };
            let note = info
                .host_or_sni
                .unwrap_or_else(|| format!("{} → {}", t.source, t.destination));
            p.record(Tab::Exchanges, kind, info.summary, note, vec![id], None)
        }
    }
}

pub(super) fn display_mac([a, b, c, d, e, f]: Mac) -> String {
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}
impl Tracker {
    fn link(&mut self, f: &Frame<'_>, layers: &[ProtocolLayer], domain: u32, p: &mut Pending) {
        let raw = f.data;
        let id = f.id;
        let now = Stamp {
            frame: id,
            ns: f.ns,
        };
        if let Some(e) = inspect_icmp_echo(raw, layers) {
            let (a, b) = if e.is_reply {
                (e.dst, e.src)
            } else {
                (e.src, e.dst)
            };
            let body = &raw[e.payload.0..e.payload.1];
            let (frames, elapsed) = if body.len() <= 2048 {
                let key = (domain, a, b, e.id, e.seq, body.to_vec());
                self.echo
                    .observe(key, now, e.is_reply, &mut p.coverage.limited_state)
            } else {
                p.coverage.limited_state += u64::from(id != 0);
                (vec![id], None)
            };
            if id == 0 {
                return;
            }
            let label = if !e.is_reply {
                "请求"
            } else if frames.len() == 2 {
                "往返"
            } else {
                "应答"
            };
            p.record(
                Tab::Exchanges,
                Kind::Icmp,
                format!("ICMP Echo {label} · {a} ↔ {b}"),
                format!("标识符 {} · 序号 {}", e.id, e.seq),
                frames,
                elapsed,
            )
        } else if let Some(quote) = core::extract_icmp_embedded(raw, f.link) {
            if id == 0 {
                return;
            }
            let ports = match (quote.src_port, quote.dst_port) {
                (Some(a), Some(b)) => format!(" · 端口 {a} → {b}"),
                _ => String::new(),
            };
            p.notice(
                Kind::Icmp,
                &format!("ICMP · {}", quote.reason),
                format!(
                    "引用 {} → {} · 协议号 {}{ports}",
                    quote.src_ip, quote.dst_ip, quote.proto
                ),
                id,
            )
        } else if let Some((mac, ip)) = inspect_arp_ipv4(raw, layers) {
            p.claim(domain, ip, mac, id);
            let Some(layer) = layers.iter().find(|l| l.protocol == ProtocolKind::Arp) else {
                return;
            };
            let out = &raw[layer.offset..layer.offset + 28];
            let peer = Ipv4Addr::new(out[24], out[25], out[26], out[27]);
            let (frames, elapsed, title) = if out[7] == 1 {
                self.arp.observe(
                    (domain, ip, mac, peer),
                    now,
                    false,
                    &mut p.coverage.limited_state,
                );
                (vec![id], None, format!("ARP · {ip} 查询 {peer}"))
            } else {
                let (v, ns) = self.arp.observe(
                    (domain, peer, out[18..24].try_into().unwrap(), ip),
                    now,
                    true,
                    &mut p.coverage.limited_state,
                );
                (v, ns, format!("ARP · {ip} 应答 {peer}"))
            };
            if id == 0 {
                return;
            }
            p.record(
                Tab::Exchanges,
                Kind::Arp,
                title,
                display_mac(mac),
                frames,
                elapsed,
            )
        } else if let Some(layer) = layers
            .iter()
            .find(|l| matches!(l.protocol, ProtocolKind::Icmpv4 | ProtocolKind::Icmpv6))
        {
            if id == 0 {
                return;
            }
            if let Some(header) = raw.get(layer.offset..).and_then(|s| s.get(..2)) {
                let desc = core::describe_icmp(
                    layer.protocol == ProtocolKind::Icmpv6,
                    header[0],
                    header[1],
                );
                p.record(
                    Tab::Exchanges,
                    Kind::Icmp,
                    format!("ICMP · {desc}"),
                    format!("类型 {} · 代码 {}", header[0], header[1]),
                    vec![id],
                    None,
                );
            }
        }
    }
}
