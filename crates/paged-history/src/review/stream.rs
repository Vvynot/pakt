//! Only a SYN establishes an HTTP framing origin. We can still report a
//! mid-stream header on its own, but cannot infer which response belongs to
//! it. Sequence reuse, RST and closed connections retire old state.
use super::{
    recent::{Recent, Stamp},
    store::Pending,
    tracker::Frame,
    Kind, Tab, TransportFlowKey,
};
use protocol_analyzer_core::{
    http::{HttpConnection, HttpPayload, HttpResponse, HttpSink, L7TransactionEvent},
    ObservedTransport, TcpHeaderInfo as Tcp,
};
use std::{
    collections::VecDeque,
    hash::{BuildHasher, RandomState},
};

#[derive(Clone, Copy)]
struct Syn {
    start: Stamp,
    rev: bool,
    next: u32,
    reply: Option<(Stamp, u32)>,
    ambiguous: bool,
}
#[derive(Default)]
struct Stream {
    syn: Option<Syn>,
    http: HttpConnection,
    confirmed: bool,
    fin: [bool; 2],
}
#[derive(Clone, Copy)]
struct Payload {
    reverse: bool,
    sequence: u32,
    len: usize,
    id: u64,
    digest: u64,
}
type Connection = (TransportFlowKey, u32);
#[derive(Default)]
pub(super) struct Streams {
    // Heavy state only for streams for which a client SYN was observed.
    // A separate rolling window finds repeats in mid-stream recordings.
    active: Recent<Connection, Box<Stream>, 1536>,
    segments: Recent<Connection, VecDeque<Payload>, 4096>,
    hash: RandomState,
}
struct Hidden;
impl HttpSink for Hidden {
    fn next_id(&self) -> usize {
        0
    }
    fn push(&mut self, _: L7TransactionEvent) {}
    fn respond(&mut self, _: usize, _: HttpResponse<'_>) {}
}
pub(super) struct Segment<'a> {
    pub transport: ObservedTransport<'a>,
    pub data: &'a [u8],
    pub tcp: Tcp,
    pub http: bool,
}
impl Streams {
    pub fn observe(
        &mut self,
        f: &Frame<'_>,
        key: TransportFlowKey,
        domain: u32,
        s: Segment<'_>,
        p: &mut Pending,
    ) -> bool {
        let h = s.tcp;
        let conn = (key, domain);
        let rev = s.transport.source != key.a;
        let reset = h.flags & 4 != 0;
        let new = h.flags & 0x12 == 2;
        if reset {
            self.active.take(&conn);
            self.segments.take(&conn);
            return false;
        }
        let mut current = self.active.take(&conn);
        if new {
            let next = h.seq.wrapping_add(h.payload_len as u32).wrapping_add(1);
            let repeated = current
                .as_ref()
                .and_then(|v| v.syn)
                .is_some_and(|a| a.rev == rev && a.next == next);
            self.segments.take(&conn);
            current = Some(Box::new(Stream {
                syn: Some(Syn {
                    start: Stamp {
                        frame: f.id,
                        ns: f.ns,
                    },
                    rev,
                    next,
                    reply: None,
                    ambiguous: repeated,
                }),
                ..Stream::default()
            }));
        }
        if !s.data.is_empty() {
            let mut recent = self.segments.take(&conn).unwrap_or_default();
            let digest = self.hash.hash_one(s.data);
            let mut exact = false;
            for old in recent.iter().rev().filter(|r| r.reverse == rev) {
                let distance = h.seq.wrapping_sub(old.sequence) as i32 as i64;
                if distance >= old.len as i64 || distance <= -(s.data.len() as i64) {
                    continue;
                }
                if distance == 0 && old.len == s.data.len() && digest == old.digest {
                    exact = true;
                    if old.id != 0 && f.id != 0 {
                        p.coverage.possible_repeats += 1;
                        p.flow(key, f.id).repeats += 1;
                        p.record(
                            Tab::Notices,
                            Kind::Retransmit,
                            "疑似 TCP 重传",
                            format!(
                                "同向序号 {} · 负载 {} 字节，也可能是重复观测",
                                h.seq, h.payload_len
                            ),
                            vec![old.id, f.id],
                            None,
                        );
                    }
                    break;
                }
                // Conflicting or partial overlap: without full reassembly we
                // cannot choose one version of these bytes to pair messages.
                current = None;
                break;
            }
            if !exact {
                if recent.len() >= 32 {
                    recent.pop_front();
                }
                recent.push_back(Payload {
                    reverse: rev,
                    sequence: h.seq,
                    len: s.data.len(),
                    id: f.id,
                    digest,
                });
            }
            self.segments.put(conn, recent);
        }
        let Some(mut current) = current else {
            return false;
        };
        if !new {
            current.handshake(f, h, key, rev, p);
        }
        let data = (!s.data.is_empty()).then(|| HttpPayload {
            src_port: h.src_port,
            dst_port: h.dst_port,
            payload: s.data,
            payload_offset: s.data.as_ptr() as usize - f.data.as_ptr() as usize,
        });
        let visible = f.id != 0 && current.confirmed;
        if visible {
            current.http.observe(
                p,
                h,
                rev,
                data,
                s.http,
                true,
                f.id as usize,
                Some(f.ns),
                s.transport,
            );
        } else {
            current.http.observe(
                &mut Hidden,
                h,
                rev,
                data,
                s.http,
                true,
                0,
                Some(f.ns),
                s.transport,
            );
        }
        current.fin[usize::from(rev)] |= h.flags & 1 != 0;
        if current.fin == [true, true] {
            self.segments.take(&conn);
        } else if let Some(evicted) = self.active.put(conn, current) {
            if evicted.syn.is_some() || evicted.http.pending_len() > 0 {
                p.coverage.limited_state += 1
            }
        }
        visible
    }
}
impl Stream {
    fn handshake(
        &mut self,
        f: &Frame<'_>,
        h: Tcp,
        key: TransportFlowKey,
        rev: bool,
        p: &mut Pending,
    ) {
        let Some(attempt) = self.syn.as_mut() else {
            return;
        };
        if h.flags & 0x13 == 0x12 && rev != attempt.rev && h.ack == attempt.next {
            attempt.ambiguous |= attempt.reply.is_some() || f.ns < attempt.start.ns;
            let end = h.seq.wrapping_add(h.payload_len as u32).wrapping_add(1);
            attempt.reply = Some((
                Stamp {
                    frame: f.id,
                    ns: f.ns,
                },
                end,
            ));
            return;
        }
        if h.flags & 0x13 != 0x10 || rev != attempt.rev || h.seq != attempt.next {
            return;
        }
        let Some((reply, _)) = attempt.reply.filter(|&(_, want)| want == h.ack) else {
            return;
        };
        let attempt = self.syn.take().unwrap();
        self.confirmed = true;
        let handshake = [attempt.start.frame, reply.frame, f.id];
        if handshake.contains(&0) {
            return;
        }
        let elapsed = if !attempt.ambiguous && f.ns >= reply.ns {
            f.ns.checked_sub(attempt.start.ns)
                .and_then(|ns| u64::try_from(ns).ok())
        } else {
            None
        };
        let note = if elapsed.is_none() {
            "握手重复或时间顺序不明，未计算耗时"
        } else {
            "SYN · SYN-ACK · ACK，序号与确认号对应"
        };
        let (src, dst) = if rev { (key.b, key.a) } else { (key.a, key.b) };
        p.coverage.tcp_handshakes += 1;
        let flow = p.flow(key, f.id);
        flow.handshakes += 1;
        if flow.handshake.is_none() {
            flow.handshake = Some(handshake);
            flow.handshake_ns = elapsed
        }
        p.record(
            Tab::Exchanges,
            Kind::Handshake,
            format!("TCP · {src} → {dst}"),
            note,
            handshake.to_vec(),
            elapsed,
        );
    }
}
