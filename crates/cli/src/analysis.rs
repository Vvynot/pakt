//! Bounded offline flow summaries and conservative DNS evidence.
use crate::json_escape;
use protocol_analyzer_core::{
    inspect_transport_with_payload, DnsTracker, FileCaptureStream, Observation, TransportFlowKey,
    TransportProtocol, DNS_WINDOW_NS,
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
};
const MAX_FILE: u64 = 256 * 1024 * 1024;
const MAX_FRAMES: usize = 100_000;
const MAX_FLOWS: usize = 4096;
const MAX_FLOW_IDS: usize = 64;
const MAX_PENDING: usize = 4096;
const MAX_DNS_EVENTS: usize = 4096;

// PCAPNG uses the core's bounded incremental parser. Classic PCAP is read one
// record at a time and rejected if a record would exceed this explicit bound.
struct BudgetReader<R> {
    inner: R,
    remaining: u64,
}
impl<R: Read> Read for BudgetReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            // Probe one byte solely to distinguish exact-limit EOF from growth.
            // This byte is never returned to the parser.
            let mut probe = [0];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "input exceeds byte limit",
                )),
            };
        }
        let allowed = out
            .len()
            .min(self.remaining.min(usize::MAX as u64) as usize);
        let n = self.inner.read(&mut out[..allowed])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

enum Input {
    Ng(FileCaptureStream<BufReader<BudgetReader<File>>>),
    Pcap {
        file: BufReader<BudgetReader<File>>,
        le: bool,
        nanos: bool,
        linktype: u32,
    },
}
fn read_pcap_record_header(reader: &mut impl Read, header: &mut [u8; 16]) -> io::Result<bool> {
    loop {
        match reader.read(&mut header[..1]) {
            Ok(0) => return Ok(false),
            Ok(_) => {
                reader.read_exact(&mut header[1..])?;
                return Ok(true);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

fn u32at(b: &[u8], le: bool) -> u32 {
    let a: [u8; 4] = b.try_into().unwrap();
    if le {
        u32::from_le_bytes(a)
    } else {
        u32::from_be_bytes(a)
    }
}
impl Input {
    fn open(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        Self::open_with_limit(path, MAX_FILE)
    }
    fn open_with_limit(path: &Path, limit: u64) -> Result<Self, Box<dyn std::error::Error>> {
        let f = File::open(path)?;
        let meta = f.metadata()?;
        if !meta.is_file() || meta.len() > limit {
            return Err("input must be a regular file within the byte limit".into());
        }
        let mut f = BufReader::new(BudgetReader {
            inner: f,
            remaining: limit,
        });
        let magic = f
            .fill_buf()?
            .get(..4)
            .ok_or("capture header too short")?
            .to_vec();
        let mut h = [0u8; 24];
        // Use the same checked descriptor and charge the header to the budget.
        if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
            return Ok(Self::Ng(FileCaptureStream::new(f)?));
        }
        f.read_exact(&mut h[..4])?;
        let (le, nanos) = match h[..4] {
            [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
            [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
            [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
            [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
            _ => return Err("unsupported capture format".into()),
        };
        f.read_exact(&mut h[4..])?;
        let ver = if le {
            u16::from_le_bytes([h[4], h[5]])
        } else {
            u16::from_be_bytes([h[4], h[5]])
        };
        let minor = if le {
            u16::from_le_bytes([h[6], h[7]])
        } else {
            u16::from_be_bytes([h[6], h[7]])
        };
        if (ver, minor) != (2, 4) {
            return Err("unsupported PCAP version".into());
        }
        // RFC draft-ietf-opsawg-pcap §4: upper 16 bits hold FCS/reserved flags;
        // the low 16 bits identify the LinkType.
        let linktype = u32at(&h[20..24], le) & 0xFFFF;
        Ok(Self::Pcap {
            file: f,
            le,
            nanos,
            linktype,
        })
    }
    fn next(&mut self) -> Result<Option<Observation>, Box<dyn std::error::Error>> {
        match self {
            Self::Ng(s) => Ok(s.next_frame()?.map(|f| f.observation)),
            Self::Pcap {
                file,
                le,
                nanos,
                linktype,
            } => {
                let mut h = [0; 16];
                if !read_pcap_record_header(file, &mut h)? {
                    return Ok(None);
                }
                let sec = u32at(&h[0..4], *le);
                let sub = u32at(&h[4..8], *le);
                let cap = u32at(&h[8..12], *le);
                let orig = u32at(&h[12..16], *le);
                let rate = if *nanos {
                    1_000_000_000u64
                } else {
                    1_000_000u64
                };
                if u64::from(sub) >= rate || cap > orig || cap > 1024 * 1024 {
                    return Err("invalid or oversized PCAP record".into());
                }
                let mut data = vec![0; cap as usize];
                file.read_exact(&mut data)?;
                Ok(Some(Observation {
                    timestamp_ticks: Some(u64::from(sec) * rate + u64::from(sub)),
                    ticks_per_second: Some(rate),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: *linktype,
                    original_len: orig,
                    data,
                }))
            }
        }
    }
}
struct Flow {
    ab: u64,
    ba: u64,
    direction_unknown: u64,
    ids: Vec<usize>,
    omitted: u64,
}
fn string(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

pub fn analyze(out: &mut impl Write, path: &str) -> Result<(), Box<dyn std::error::Error>> {
    analyze_with_max_frames(out, path, MAX_FRAMES)
}

fn analyze_with_max_frames(
    out: &mut impl Write,
    path: &str,
    max_frames: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut input = Input::open(Path::new(path))?;
    let mut flows: BTreeMap<TransportFlowKey, Flow> = BTreeMap::new();
    let mut dns = DnsTracker::new(MAX_PENDING);
    let (mut frames, mut skipped, mut flow_overflow, mut dns_suppressed) =
        (0usize, 0u64, 0u64, 0u64);
    let mut events = 0usize;
    let mut eof = false;
    writeln!(out,"{{\"type\":\"analysis\",\"frame_ids\":\"zero-based arrival order\",\"dns_window_ns\":\"{DNS_WINDOW_NS}\",\"scope\":\"section and interface; no causal inference\"}}")?;
    while frames < max_frames {
        let Some(obs) = input.next()? else {
            eof = true;
            break;
        };
        let id = frames;
        frames += 1;
        let timestamp_ns = obs.validated_timestamp_ns()?;
        let Some((t, payload)) = inspect_transport_with_payload(obs.linktype, &obs.data) else {
            skipped += 1;
            continue;
        };
        let key = t.flow_key(obs.section, obs.interface_id);
        let forward = t.source == key.a;
        if flows.contains_key(&key) || flows.len() < MAX_FLOWS {
            let f = flows.entry(key).or_insert_with(|| Flow {
                ab: 0,
                ba: 0,
                direction_unknown: 0,
                ids: Vec::new(),
                omitted: 0,
            });
            if t.source == t.destination {
                f.direction_unknown += 1;
            } else if forward {
                f.ab += 1
            } else {
                f.ba += 1
            }
            if f.ids.len() < MAX_FLOW_IDS {
                f.ids.push(id)
            } else {
                f.omitted += 1
            }
        } else {
            flow_overflow += 1;
        }
        for response in
            dns.observe_packet(t, payload, id, obs.section, obs.interface_id, timestamp_ns)
        {
            if events < MAX_DNS_EVENTS {
                let k = &response.key;
                writeln!(out,"{{\"type\":\"dns_response\",\"status\":\"{}\",\"response_frame_id\":{},\"candidate_request_frame_ids\":[{}],\"section\":{},\"interface\":{},\"client\":{},\"server\":{},\"dns_id\":{},\"question\":{},\"qtype\":{},\"qclass\":{},\"transport\":\"{}\"}}",response.status.code(),response.response,response.requests.iter().map(usize::to_string).collect::<Vec<_>>().join(","),k.section,k.interface,string(&k.client.to_string()),string(&k.server.to_string()),k.id,string(&k.name),k.qtype,k.qclass,k.transport.as_str())?;
                events += 1;
            } else {
                dns_suppressed += 1;
            }
        }
    }
    if !eof && input.next()?.is_none() {
        eof = true;
    }
    for (k, f) in flows {
        writeln!(out,"{{\"type\":\"flow\",\"section\":{},\"interface\":{},\"transport\":\"{}\",\"a\":{},\"b\":{},\"a_to_b\":{},\"b_to_a\":{},\"direction_unknown\":{},\"frame_ids\":[{}],\"additional_frame_ids_omitted\":{}}}",k.section,k.interface,if k.protocol==TransportProtocol::Tcp {"tcp"}else{"udp"},string(&k.a.to_string()),string(&k.b.to_string()),f.ab,f.ba,f.direction_unknown,f.ids.iter().map(usize::to_string).collect::<Vec<_>>().join(","),f.omitted)?;
    }
    for (key, id) in dns.pending_requests() {
        if events < MAX_DNS_EVENTS {
            writeln!(out,"{{\"type\":\"dns_request\",\"status\":\"unmatched\",\"request_frame_id\":{},\"section\":{},\"interface\":{},\"question\":{},\"transport\":\"{}\"}}",id,key.section,key.interface,string(&key.name),key.transport.as_str())?;
            events += 1;
        } else {
            dns_suppressed += 1;
        }
    }
    writeln!(out,"{{\"type\":\"summary\",\"frames_scanned\":{},\"input_complete\":{},\"noneligible_frames\":{},\"flow_observations_omitted\":{},\"dns_unsupported_or_unknown_time\":{},\"dns_pending_overflow\":{},\"dns_events_omitted\":{}}}",frames,if eof {"true"} else {"null"},skipped,flow_overflow,dns.unsupported_or_unknown_time(),dns.pending_overflow(),dns_suppressed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_analyzer_core::{inspect_dns as dns, DnsTransport};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Two parallel fixture writers can observe exactly the same system time.
    fn fixture_path() -> std::path::PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("pa-analysis-{}-{n}.pcap", std::process::id()));
            match std::fs::OpenOptions::new().create_new(true).write(true).open(&path) {
                Ok(_) => return path,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("cannot reserve analysis fixture: {e}"),
            }
        }
    }

    #[test]
    fn byte_budget_rejects_growth_for_pcap_and_pcapng() {
        use std::fs::OpenOptions;
        let pcap: &[u8] = include_bytes!("../fixtures/analysis-demo.pcap");
        let pcapng: &[u8] = include_bytes!("../../../fixtures/protocol_decode_cases.pcapng");
        for bytes in [pcap, pcapng] {
            let path = fixture_path();
            std::fs::write(&path, bytes).unwrap();
            let mut exact = Input::open_with_limit(&path, bytes.len() as u64).unwrap();
            while exact.next().unwrap().is_some() {}
            let mut growing = Input::open_with_limit(&path, bytes.len() as u64).unwrap();
            OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(&[42])
                .unwrap();
            let error = loop {
                match growing.next() {
                    Ok(Some(_)) => continue,
                    Ok(None) => panic!("growth was accepted"),
                    Err(e) => break e,
                }
            };
            assert!(error.to_string().contains("byte limit"), "{error}");
            std::fs::remove_file(path).unwrap();
        }
    }
    fn question(response: bool) -> Vec<u8> {
        let mut d = vec![
            0x12,
            0x34,
            if response { 0x81 } else { 0x01 },
            if response { 0x80 } else { 0 },
            0,
            1,
            0,
            if response { 1 } else { 0 },
            0,
            0,
            0,
            0,
        ];
        d.extend([
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0, 0, 1, 0, 1,
        ]);
        if response {
            d.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        }
        d
    }
    fn ethernet_dns(response: bool, fragment: bool) -> Vec<u8> {
        ethernet_transport(DnsTransport::Udp, response, fragment, &question(response))
    }
    fn ethernet_transport(
        transport: DnsTransport,
        response: bool,
        fragment: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let (protocol, header_len) = match transport {
            DnsTransport::Udp => (17, 8),
            DnsTransport::Tcp => (6, 20),
        };
        let len = 20 + header_len + payload.len();
        let mut f = vec![0; 14 + len];
        f[12..14].copy_from_slice(&[8, 0]);
        f[14] = 0x45;
        f[16..18].copy_from_slice(&(len as u16).to_be_bytes());
        f[20..22].copy_from_slice(&(if fragment { 0x2000u16 } else { 0 }).to_be_bytes());
        f[22] = 64;
        f[23] = protocol;
        let (src, dst, sport, dport) = if response {
            ([192, 0, 2, 53], [192, 0, 2, 10], 53u16, 53000u16)
        } else {
            ([192, 0, 2, 10], [192, 0, 2, 53], 53000u16, 53u16)
        };
        f[26..30].copy_from_slice(&src);
        f[30..34].copy_from_slice(&dst);
        f[34..36].copy_from_slice(&sport.to_be_bytes());
        f[36..38].copy_from_slice(&dport.to_be_bytes());
        match transport {
            DnsTransport::Udp => {
                f[38..40].copy_from_slice(&((header_len + payload.len()) as u16).to_be_bytes());
            }
            DnsTransport::Tcp => {
                f[46] = 5 << 4;
                f[47] = 0x18;
            }
        }
        f[34 + header_len..].copy_from_slice(payload);
        f
    }

    fn tcp_dns_segment(response: bool, ids: impl IntoIterator<Item = u16>) -> Vec<u8> {
        let mut segment = Vec::new();
        for id in ids {
            let mut message = question(response);
            message[..2].copy_from_slice(&id.to_be_bytes());
            segment.extend((message.len() as u16).to_be_bytes());
            segment.extend(message);
        }
        segment
    }

    fn ethernet_tcp_dns(response: bool, ids: impl IntoIterator<Item = u16>) -> Vec<u8> {
        ethernet_transport(
            DnsTransport::Tcp,
            response,
            false,
            &tcp_dns_segment(response, ids),
        )
    }

    fn analyze_nanosecond_pcap(packets: impl IntoIterator<Item = (u64, Vec<u8>)>) -> String {
        let path = fixture_path();
        let mut bytes = vec![
            0x4d, 0x3c, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ];
        for (time, packet) in packets {
            bytes.extend(((time / 1_000_000_000) as u32).to_le_bytes());
            bytes.extend(((time % 1_000_000_000) as u32).to_le_bytes());
            bytes.extend((packet.len() as u32).to_le_bytes());
            bytes.extend((packet.len() as u32).to_le_bytes());
            bytes.extend(packet);
        }
        std::fs::write(&path, bytes).unwrap();
        let mut out = Vec::new();
        let result = analyze(&mut out, path.to_str().unwrap());
        std::fs::remove_file(path).unwrap();
        result.unwrap();
        String::from_utf8(out).unwrap()
    }

    fn assert_response(line: &str, status: &str, frame: usize, candidates: &str, transport: &str) {
        for expected in [
            format!("\"status\":\"{status}\""),
            format!("\"response_frame_id\":{frame},"),
            format!("\"candidate_request_frame_ids\":[{candidates}]"),
            format!("\"transport\":\"{transport}\""),
        ] {
            assert!(line.contains(&expected), "missing {expected} in {line}");
        }
    }

    #[test]
    fn offline_dns_keeps_transports_separate_and_emits_each_complete_tcp_response() {
        let id = 0x1234; // The UDP fixture uses the same ID and question.
        let mut segment = tcp_dns_segment(true, [id, id + 1, id + 2]);
        let missing_byte = segment.pop().unwrap();
        let mut padded_response = ethernet_transport(DnsTransport::Tcp, true, false, &segment);
        padded_response.push(missing_byte); // Outside the declared IP packet.
        let output = analyze_nanosecond_pcap([
            (1, ethernet_dns(false, false)),
            (2, ethernet_tcp_dns(true, [id])),
            (3, ethernet_tcp_dns(false, [id, id + 1, id + 2])),
            (4, ethernet_dns(true, false)),
            (5, padded_response),
            (6, ethernet_dns(false, false)),
        ]);
        let responses: Vec<_> = output
            .lines()
            .filter(|line| line.contains("\"type\":\"dns_response\""))
            .collect();
        assert_eq!(responses.len(), 4, "{output}");
        assert_response(responses[0], "unmatched", 1, "", "tcp");
        assert_response(responses[1], "matched", 3, "0", "udp");
        for (line, message_id) in responses[2..].iter().zip([id, id + 1]) {
            assert_response(line, "matched", 4, "2", "tcp");
            assert!(
                line.contains(&format!("\"dns_id\":{message_id},")),
                "{line}"
            );
        }

        let requests: Vec<_> = output
            .lines()
            .filter(|line| line.contains("\"type\":\"dns_request\""))
            .collect();
        assert_eq!(requests.len(), 2, "{output}");
        for (frame, transport) in [(2, "tcp"), (5, "udp")] {
            assert!(
                requests.iter().any(|line| {
                    line.contains(&format!("\"request_frame_id\":{frame},"))
                        && line.contains(&format!("\"transport\":\"{transport}\""))
                }),
                "{output}"
            );
        }
    }

    #[test]
    fn offline_dns_caps_each_tcp_segment_at_32_messages() {
        for count in [32, 33] {
            let output = analyze_nanosecond_pcap([
                (1, ethernet_tcp_dns(false, 0..count)),
                (2, ethernet_tcp_dns(true, 0..count)),
            ]);
            let responses: Vec<_> = output
                .lines()
                .filter(|line| line.contains("\"type\":\"dns_response\""))
                .collect();
            assert_eq!(responses.len(), 32, "{output}");
            for (id, line) in responses.into_iter().enumerate() {
                assert_response(line, "matched", 1, "0", "tcp");
                assert!(line.contains(&format!("\"dns_id\":{id},")), "{line}");
            }
            assert!(!output.contains("\"type\":\"dns_request\""), "{output}");
        }
    }

    #[test]
    fn offline_dns_applies_nanosecond_window_to_both_transports() {
        let start = 1_000_000_000;
        let exact = start + 10_000_000_000;
        let late = exact + 1;
        let output = analyze_nanosecond_pcap([
            (start, ethernet_dns(false, false)),
            (start, ethernet_tcp_dns(false, [1, 2])),
            (exact, ethernet_tcp_dns(true, [1])),
            (exact, ethernet_dns(true, false)),
            (late, ethernet_tcp_dns(true, [2])),
            (late, ethernet_dns(false, false)),
            (late + 10_000_000_001, ethernet_dns(true, false)),
        ]);
        let responses: Vec<_> = output
            .lines()
            .filter(|line| line.contains("\"type\":\"dns_response\""))
            .collect();
        assert_eq!(responses.len(), 4, "{output}");
        assert_response(responses[0], "matched", 2, "1", "tcp");
        assert_response(responses[1], "matched", 3, "0", "udp");
        assert_response(responses[2], "unmatched", 4, "", "tcp");
        assert_response(responses[3], "unmatched", 6, "", "udp");
    }

    #[test]
    fn dns_validation_rejects_truncation_bad_pointers_and_multiple_questions() {
        let q = question(true);
        assert!(dns(&q).unwrap().response);
        assert!(dns(&q[..q.len() - 1]).is_none());
        let mut bad = q.clone();
        let answer = bad.len() - 16;
        bad[answer] = 0xff;
        bad[answer + 1] = 0xff;
        assert!(dns(&bad).is_none());
        let mut bad = q;
        bad[5] = 2;
        assert!(dns(&bad).is_none());
    }
    #[test]
    fn offline_flow_dns_reversal_ambiguity_and_fragment() {
        let path = fixture_path();
        let mut bytes = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ];
        // One unique pair, two identical requests followed by an ambiguous
        // response, then an unmatched response and a fragmented request.
        for (i, (response, fragment)) in [
            (false, false),
            (true, false),
            (false, false),
            (false, false),
            (true, false),
            (true, false),
            (false, true),
        ]
        .into_iter()
        .enumerate()
        {
            let frame = ethernet_dns(response, fragment);
            bytes.extend_from_slice(&(i as u32 + 1).to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&frame);
        }
        std::fs::write(&path, bytes).unwrap();
        let mut out = Vec::new();
        analyze(&mut out, path.to_str().unwrap()).unwrap();
        std::fs::remove_file(path).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"status\":\"matched\",\"response_frame_id\":1,\"candidate_request_frame_ids\":[0]"),"{text}");
        assert!(text.contains("\"status\":\"ambiguous\",\"response_frame_id\":4,\"candidate_request_frame_ids\":[2,3]"),"{text}");
        assert!(
            text.contains("\"status\":\"unmatched\",\"response_frame_id\":5"),
            "{text}"
        );
        assert!(text.contains("\"a_to_b\":3,\"b_to_a\":3"), "{text}");
        assert!(text.contains("\"noneligible_frames\":1"), "{text}");
    }

    #[test]
    fn exact_max_frames_checks_eof_before_marking_incomplete() {
        let path = fixture_path();
        let mut bytes = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ];
        for i in 0..2u32 {
            let frame = ethernet_dns(i == 1, false);
            bytes.extend_from_slice(&(i + 1).to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&frame);
        }
        std::fs::write(&path, bytes).unwrap();

        let mut exact = Vec::new();
        analyze_with_max_frames(&mut exact, path.to_str().unwrap(), 2).unwrap();
        let exact_text = String::from_utf8(exact).unwrap();
        assert!(
            exact_text.contains("\"frames_scanned\":2,\"input_complete\":true"),
            "{exact_text}"
        );

        let mut truncated = Vec::new();
        analyze_with_max_frames(&mut truncated, path.to_str().unwrap(), 1).unwrap();
        let truncated_text = String::from_utf8(truncated).unwrap();
        assert!(
            truncated_text.contains("\"frames_scanned\":1,\"input_complete\":null"),
            "{truncated_text}"
        );

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn classic_pcap_analysis_masks_fcs_linktype_bits_and_accepts_snaplen_truncation() {
        let path = fixture_path();
        let frame = ethernet_dns(false, false);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&4u16.to_le_bytes());
        bytes.extend_from_slice(&0i32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes()); // snaplen
        bytes.extend_from_slice(&0x5000_0001u32.to_le_bytes()); // Ethernet (1) + FCS bits
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&1500u32.to_le_bytes()); // orig_len > snaplen
        bytes.extend_from_slice(&frame);

        std::fs::write(&path, bytes).unwrap();
        let mut out = Vec::new();
        analyze(&mut out, path.to_str().unwrap()).unwrap();
        std::fs::remove_file(path).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"type\":\"flow\""), "{text}");
        assert!(text.contains("\"noneligible_frames\":0"), "{text}");
    }

    #[test]
    fn read_pcap_record_header_retries_on_eintr() {
        struct InterruptedReader<'a> {
            data: &'a [u8],
            interrupts_left: usize,
        }
        impl Read for InterruptedReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.interrupts_left > 0 {
                    self.interrupts_left -= 1;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "simulated EINTR"));
                }
                let n = self.data.len().min(buf.len());
                buf[..n].copy_from_slice(&self.data[..n]);
                self.data = &self.data[n..];
                Ok(n)
            }
        }

        let expected: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let mut reader = InterruptedReader {
            data: &expected,
            interrupts_left: 2,
        };
        let mut got = [0u8; 16];
        assert!(read_pcap_record_header(&mut reader, &mut got).unwrap());
        assert_eq!(got, expected);

        reader.interrupts_left = 1;
        assert!(!read_pcap_record_header(&mut reader, &mut got).unwrap());
    }
}
