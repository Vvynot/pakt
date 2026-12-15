use super::*;
use crate::review::{Cache, Kind, Page, Tab, View};
use std::sync::atomic::AtomicBool;

fn run(
    cache: &mut Cache,
    h: &LocalHistory,
    q: Query<'_>,
    through: u64,
    tab: Tab,
    page: u32,
) -> Result<Page> {
    let view = View { tab, page };
    let mut n = 0;
    loop {
        let report = cache.advance(h, q, through, view, &AtomicBool::new(false))?;
        assert!(report.valid(&view, q.section, through));
        assert!(report.coverage.checked > n);
        n = report.coverage.checked;
        if n == through {
            return Ok(report);
        }
    }
}

fn record(packets: Vec<Vec<u8>>) -> Result<(Temp, LocalHistory, Query<'static>)> {
    let temp = Temp::new()?;
    let input = temp.0.join("evidence.pcap");
    write_synthetic_pcap(&input, 0, 0)?;
    let mut file = OpenOptions::new().append(true).open(&input)?;
    for (n, bytes) in packets.iter().enumerate() {
        for value in [
            1700000000u32 + n as u32 / 1_000_000,
            (n % 1_000_000) as u32,
            bytes.len() as u32,
            bytes.len() as u32,
        ] {
            file.write_all(&value.to_le_bytes())?
        }
        file.write_all(bytes)?;
    }
    drop(file);
    let db = temp.0.join("db");
    import::capture_offsets(&input, &db)?;
    let h = LocalHistory::open(&db)?;
    let r = h.catalog()?.sections[0];
    Ok((
        temp,
        h,
        Query {
            section: 0,
            from: i128::from(r.first_ns),
            to: i128::from(r.last_ns) + 1,
            filter: Predicate::Protocol(None),
        },
    ))
}
fn flip(v: &mut [u8]) {
    for i in 0..4 {
        v.swap(26 + i, 30 + i);
    }
    v.swap(34, 36);
    v.swap(35, 37);
}
fn tcp(flags: u8, seq: u32, ack: u32, rev: bool, payload: &[u8]) -> Vec<u8> {
    let mut p = synthetic_ipv4_frame(0);
    p[36..38].copy_from_slice(&80u16.to_be_bytes());
    if rev {
        flip(&mut p)
    }
    p[38..42].copy_from_slice(&seq.to_be_bytes());
    p[42..46].copy_from_slice(&ack.to_be_bytes());
    p[47] = flags;
    p.extend_from_slice(payload);
    p[16..18].copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
    p
}
fn dns(response: bool) -> Vec<u8> {
    let mut p = synthetic_ipv4_frame(1);
    if response {
        flip(&mut p)
    }
    let mut msg = vec![0xab, 0x12, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    msg.extend_from_slice(b"\x03www\x07example\x03org\x00\x00\x01\x00\x01");
    if response {
        msg[2] = 0x81;
        msg[3] = 0x80;
        msg[7] = 1;
        msg.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x08\x00\x04\xc0\x00\x02\x01");
    }
    p[38..40].copy_from_slice(&((8 + msg.len()) as u16).to_be_bytes());
    p[16..18].copy_from_slice(&((28 + msg.len()) as u16).to_be_bytes());
    p.extend(msg);
    p
}
#[test]
fn cross_page_handshake_http_dns_and_retransmit_share_recording_ids() -> Result<()> {
    let req = b"GET /lab HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let ack = 2 + req.len() as u32;
    let mut packets = vec![
        tcp(2, 1, 0, false, &[]),
        tcp(0x12, 17, 2, true, &[]),
        tcp(0x10, 2, 18, false, &[]),
        tcp(0x18, 2, 18, false, req),
        tcp(0x18, 2, 18, false, req),
        dns(false),
    ];
    // 33,000 other packets separate the two halves. They may not be
    // delivered to the UI nor counted as part of the TCP flow.
    packets.extend((0..33000).map(|_| synthetic_ipv4_frame(9)));
    packets.extend([
        tcp(0x18, 18, ack, true, reply),
        dns(true),
        tcp(4, ack, 0, false, &[]),
    ]);
    let (_dir, h, q) = record(packets)?;
    let mut cache = Cache::default();
    let first = cache.advance(&h, q, 33009, View::default(), &AtomicBool::new(false))?;
    assert!(first.coverage.checked < 33009);
    let flows = run(&mut cache, &h, q, 33009, Tab::Flows, 0)?;
    assert_eq!(flows.coverage.matched, 33009);
    let conn = flows.flows.iter().find(|c| c.first == 1).unwrap();
    assert_eq!(
        (
            conn.packets,
            conn.handshake,
            conn.handshake_ns,
            conn.resets,
            conn.repeats
        ),
        ([5, 2], Some([1, 2, 3]), Some(2000), 1, 1)
    );
    let events = run(&mut cache, &h, q, 33009, Tab::Exchanges, 0)?;
    assert_eq!(events.coverage, flows.coverage);
    let http = events.events.iter().find(|e| e.kind == Kind::Http).unwrap();
    assert_eq!(http.frames, [4, 33007]);
    assert!(http.summary.contains("/lab") && http.note.contains("200"));
    assert_eq!(http.elapsed_ns, Some(33003000));
    let dns = events
        .events
        .iter()
        .find(|e| e.kind == Kind::Dns && e.elapsed_ns.is_some())
        .unwrap();
    assert_eq!(dns.frames, [6, 33008]);
    assert!(dns.note.contains("192.0.2.1"));
    assert_eq!(events.coverage.dns_pairs, 1);
    assert!(run(&mut cache, &h, q, 33009, Tab::Notices, 0)?
        .events
        .iter()
        .any(|e| e.kind == Kind::Retransmit && e.frames == [4, 5]));
    let one = QueryExpr::Flow(conn.key);
    let q1 = Query {
        filter: Predicate::Expression(&one),
        ..q
    };
    assert_eq!(
        run(&mut cache, &h, q1, 33009, Tab::Flows, 0)?
            .coverage
            .matched,
        h.count_matching(q1)?
    );
    Ok(())
}
#[test]
fn matching_only_by_time_or_id_must_not_pair_requests() -> Result<()> {
    let (_dir, h, q) = record(vec![
        dns(false),
        dns(false),
        dns(true),
        tcp(2, 8, 0, false, &[]),
        tcp(0x12, 18, 8, true, &[]),
        tcp(16, 9, 19, false, &[]),
    ])?;
    let mut cache = Cache::default();
    let page = run(&mut cache, &h, q, 6, Tab::Exchanges, 0)?;
    assert_eq!(page.coverage.dns_pairs, 0);
    assert_eq!(page.coverage.tcp_handshakes, 0);
    assert!(page
        .events
        .iter()
        .all(|e| e.frames.len() == 1 && e.elapsed_ns.is_none()));
    let selected = Query {
        from: q.from + 1_000,
        to: q.from + 3000,
        ..q
    };
    let one = run(&mut cache, &h, selected, 6, Tab::Exchanges, 0)?;
    assert_eq!(one.coverage.dns_pairs, 0);
    assert_eq!(one.coverage.matched, 2);
    assert!(one
        .events
        .iter()
        .all(|e| e.frames.len() == 1 && e.frames[0] >= 2));
    let early = run(&mut cache, &h, selected, 2, Tab::Exchanges, 0)?;
    assert!(early
        .events
        .iter()
        .all(|e| e.frames.iter().all(|n| *n <= 2)));
    assert!(cache
        .advance(&h, q, 6, View::default(), &AtomicBool::new(true))
        .is_err());
    Ok(())
}
#[test]
fn paging_and_readback_do_not_count_twice() -> Result<()> {
    let (_dir, h, q) = record(
        (0..160)
            .map(|i| {
                let mut pkt = tcp(2, 100, 0, false, &[]);
                pkt[34..36].copy_from_slice(&(5000 + i as u16).to_be_bytes());
                pkt
            })
            .collect(),
    )?;
    let mut cache = Cache::default();
    let mut ids = vec![];
    for page in 0..5 {
        let r = run(&mut cache, &h, q, 160, Tab::Flows, page)?;
        ids.extend(r.flows.iter().map(|f| f.first));
        assert_eq!(r.totals[0], 160);
    }
    assert_eq!(ids, (1..=160).collect::<Vec<_>>());
    let r = run(&mut cache, &h, q, 160, Tab::Flows, 0)?;
    assert_eq!(r.coverage.matched, 160);
    assert_eq!(r.coverage.checksum_mismatch, 160);
    assert_eq!(r.totals[2], 16);
    let view = r.view;
    let mut bad = r;
    bad.flows[0].first = 0;
    assert!(!bad.valid(&view, 0, 160));
    Ok(())
}

#[test]
fn cache_never_reuses_a_different_capture_at_the_same_time_and_count() -> Result<()> {
    let (_a, first, q) = record(vec![dns(false), dns(true)])?;
    let (_b, second, r) = record(vec![tcp(4, 1, 0, false, &[]), tcp(4, 2, 0, false, &[])])?;
    assert_eq!(q.from, r.from);
    assert_eq!(q.to, r.to);
    let mut cache = Cache::default();
    assert_eq!(
        run(&mut cache, &first, q, 2, Tab::Flows, 0)?
            .coverage
            .dns_pairs,
        1
    );
    let b = run(&mut cache, &second, r, 2, Tab::Flows, 0)?;
    assert_eq!(b.coverage.resets, 2);
    assert_eq!(b.coverage.dns_pairs, 0);
    Ok(())
}

#[test]
fn retired_streams_do_not_prevent_a_late_handshake() -> Result<()> {
    let mut packets = vec![];
    for i in 0..1900u16 {
        for flag in [2, 4] {
            let mut v = tcp(flag, 1, 0, false, &[]);
            v[34..36].copy_from_slice(&(3000 + i).to_be_bytes());
            packets.push(v);
        }
    }
    packets.extend([
        tcp(2, 7, 0, false, &[]),
        tcp(18, 17, 8, true, &[]),
        tcp(16, 8, 18, false, &[]),
    ]);
    let (_d, h, q) = record(packets)?;
    let mut cache = Cache::default();
    let p = run(&mut cache, &h, q, 3803, Tab::Exchanges, 0)?;
    assert_eq!(p.coverage.tcp_handshakes, 1);
    assert_eq!(p.events[0].frames, [3801, 3802, 3803]);
    assert_eq!(p.coverage.limited_state, 0);
    assert_eq!(p.totals[0], 1901);
    Ok(())
}
fn echo(reply: bool, body: &[u8]) -> Vec<u8> {
    let mut x = synthetic_ipv4_frame(2);
    if reply {
        for i in 0..4 {
            x.swap(26 + i, 30 + i);
        }
        x[34] = 0;
    }
    x[16..18].copy_from_slice(&((28 + body.len()) as u16).to_be_bytes());
    x.extend_from_slice(body);
    x
}
#[test]
fn echo_checks_payload_not_ethernet_padding_or_captured_length() -> Result<()> {
    let mut request = echo(false, b"correct");
    request.extend_from_slice(b"ignored padding");
    let mut bogus = echo(true, b"correct");
    bogus[16..18].copy_from_slice(&20u16.to_be_bytes());
    let (_d, h, q) = record(vec![
        request,
        echo(true, b"another"),
        bogus,
        echo(true, b"correct"),
        echo(false, b"correct"),
        echo(true, b"correct"),
    ])?;
    let p = run(&mut Cache::default(), &h, q, 6, Tab::Exchanges, 0)?;
    let times: Vec<_> = p.events.iter().filter(|e| e.elapsed_ns.is_some()).collect();
    assert_eq!(times.len(), 1);
    assert_eq!(times[0].frames, [1, 4]);
    Ok(())
}
#[test]
fn arp_changes_are_found_across_storage_flushes() -> Result<()> {
    let a = synthetic_ipv4_frame(3);
    let mut b = a.clone();
    b[27] ^= 2;
    let mut packets = vec![a];
    packets.extend((0..2200).map(|_| synthetic_ipv4_frame(9)));
    packets.extend([b.clone(), b]);
    let (_d, h, q) = record(packets)?;
    let page = run(&mut Cache::default(), &h, q, 2203, Tab::Notices, 0)?;
    let changes: Vec<_> = page
        .events
        .iter()
        .filter(|e| e.kind == Kind::ChangedMac)
        .collect();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].frames, [1, 2202]);
    Ok(())
}
fn dns_tcp(response: bool) -> Vec<u8> {
    let payload = &dns(response)[42..];
    let mut data = (payload.len() as u16).to_be_bytes().to_vec();
    data.extend_from_slice(payload);
    let mut pat = tcp(0x18, 100, 25, response, &data);
    let i = if response { 34 } else { 36 };
    pat[i..i + 2].copy_from_slice(&53u16.to_be_bytes());
    pat
}
#[test]
fn tcp_dns_does_not_cross_a_hidden_reset_or_reused_ports() -> Result<()> {
    let mut reset = tcp(4, 1, 0, false, &[]);
    reset[36..38].copy_from_slice(&53u16.to_be_bytes());
    let (_d, h, q) = record(vec![
        dns_tcp(false),
        reset,
        dns_tcp(true),
        dns_tcp(false),
        dns_tcp(true),
    ])?;
    let mut cache = Cache::default();
    let complete = run(&mut cache, &h, q, 5, Tab::Exchanges, 0)?;
    assert_eq!(complete.coverage.dns_pairs, 1);
    assert!(complete.events.iter().any(|e| e.frames == [4, 5]));
    let short = Query {
        to: q.from + 2001,
        ..q
    };
    assert_eq!(
        run(&mut cache, &h, short, 5, Tab::Exchanges, 0)?
            .coverage
            .dns_pairs,
        0
    );
    Ok(())
}
#[test]
fn midstream_and_conflicting_http_data_cannot_confirm_a_pair() -> Result<()> {
    let req = b"GET /a HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let mut conflict = req.to_vec();
    conflict[5] = b'b';
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let ack = 2 + req.len() as u32;
    let (_d, h, q) = record(vec![
        tcp(0x18, 2, 18, false, req),
        tcp(0x18, 18, ack, true, reply),
        tcp(4, ack, 0, false, &[]),
        tcp(2, 1, 0, false, &[]),
        tcp(0x12, 17, 2, true, &[]),
        tcp(0x10, 2, 18, false, &[]),
        tcp(0x18, 2, 18, false, req),
        tcp(0x18, 2, 18, false, &conflict),
        tcp(0x18, 18, ack, true, reply),
    ])?;
    let page = run(&mut Cache::default(), &h, q, 9, Tab::Exchanges, 0)?;
    assert_eq!(page.coverage.tcp_handshakes, 1);
    assert_eq!(page.coverage.possible_repeats, 0);
    assert!(page.events.iter().filter(|e| e.kind == Kind::Http).count() >= 4);
    assert!(page
        .events
        .iter()
        .filter(|e| e.kind == Kind::Http)
        .all(|e| e.frames.len() == 1 && e.elapsed_ns.is_none()));
    Ok(())
}

#[test]
fn identical_sockets_are_separate_in_each_ordered_link_domain() -> Result<()> {
    fn tagged(mut frame: Vec<u8>, stack: &[u16]) -> Vec<u8> {
        for &v in stack.iter().rev() {
            let pair = v.to_be_bytes();
            frame.splice(12..12, [0x81, 0x00, pair[0], pair[1]]);
        }
        frame
    }
    let stacks: &[&[u16]] = &[&[], &[0], &[10], &[20], &[10, 20], &[20, 10]];
    let mut frames = Vec::new();
    for &stack in stacks {
        frames.push(tagged(dns(false), stack))
    }
    for &stack in stacks {
        frames.push(tagged(dns(true), stack))
    }
    let (_root, history, q) = record(frames)?;
    let mut cache = Cache::default();
    let n = 2 * stacks.len() as u64;
    let page = run(&mut cache, &history, q, n, Tab::Flows, 0)?;
    assert_eq!(page.flows.len(), stacks.len());
    assert_eq!(page.coverage.dns_pairs, stacks.len() as u64);
    for (index, &stack) in stacks.iter().enumerate() {
        let connection = page
            .flows
            .iter()
            .find(|f| f.key.vlan.is_some_and(|v| v.ids() == stack))
            .unwrap();
        assert_eq!(connection.packets, [1, 1]);
        assert_eq!(connection.first, index as u64 + 1);
        let exact = QueryExpr::Flow(connection.key);
        let filtered = Query {
            filter: Predicate::Expression(&exact),
            ..q
        };
        assert_eq!(history.count_matching(filtered)?, 2);
        let group = run(&mut cache, &history, filtered, n, Tab::Exchanges, 0)?;
        assert_eq!(group.coverage.dns_pairs, 1);
        assert!(group.events.iter().any(|e| e.kind == Kind::Dns
            && e.elapsed_ns.is_some()
            && e.frames == [connection.first, connection.last]));
        let neighbors = history.flow_neighbors(connection.first, 128)?;
        assert_eq!(neighbors.len(), 2);
        assert_eq!(neighbors[0].id as u64 + 1, connection.first);
        assert_eq!(neighbors[1].id as u64 + 1, connection.last);
    }
    let mut legacy = page.flows[0].key;
    legacy.vlan = None;
    let legacy = QueryExpr::Flow(legacy);
    assert_eq!(
        history.count_matching(Query {
            filter: Predicate::Expression(&legacy),
            ..q
        })?,
        n
    );
    Ok(())
}

#[test]
fn reused_ports_keep_both_handshakes_and_do_not_attribute_one_host_to_the_group() -> Result<()> {
    let mut frames = Vec::new();
    for (base, name) in [(0u32, "one.example"), (4096, "two.example")] {
        let request = format!("GET / HTTP/1.1\r\nHost: {name}\r\n\r\n");
        frames.extend([
            tcp(2, base + 1, 0, false, &[]),
            tcp(18, base + 70, base + 2, true, &[]),
            tcp(16, base + 2, base + 71, false, &[]),
            tcp(24, base + 2, base + 71, false, request.as_bytes()),
            tcp(4, base + 71, 0, true, &[]),
        ]);
    }
    let (_tmp, h, q) = record(frames)?;
    let mut c = Cache::default();
    let page = run(&mut c, &h, q, 10, Tab::Flows, 0)?;
    assert_eq!(page.total(), 1);
    let flow = &page.flows[0];
    assert!(flow.multiple_names && flow.name.is_empty());
    assert_eq!(flow.handshakes, 2);
    assert!(flow.handshake.is_none() && flow.handshake_ns.is_none());
    let events = run(&mut c, &h, q, 10, Tab::Exchanges, 0)?;
    let anchors = events
        .events
        .iter()
        .filter(|e| e.kind == Kind::Handshake)
        .map(|e| e.frames.as_slice())
        .collect::<Vec<_>>();
    assert_eq!(anchors, [[1, 2, 3], [6, 7, 8]]);
    Ok(())
}

#[test]
fn append_only_cache_reuse_matches_cold_scan_including_zero_match_slice() -> Result<()> {
    let temp = Temp::new()?;
    let path = temp.0.join("live-review.pcapng");
    let index = temp.0.join("index");
    let mut recorder = File::create(&path)?;
    let mut active = ActiveIndex::start(&index, File::open(&path)?, recorder.try_clone()?)?;
    recorder.write_all(&build_pcapng_shb())?;
    recorder.write_all(&build_pcapng_idb(1, 9, 0))?;

    let mut next_ns = 1_700_000_000_000_000_000u64;
    let mut commit_frames = |frames: Vec<Vec<u8>>| -> Result<crate::active::CommittedPrefix> {
        let mut batch = Vec::with_capacity(frames.len());
        for data in frames {
            next_ns += 1_000_000;
            let original_len = data.len() as u32;
            recorder.write_all(&build_pcapng_epb(0, next_ns, original_len, &data, None))?;
            batch.push(ObservedFrame {
                observation: Observation {
                    timestamp_ticks: Some(next_ns),
                    ticks_per_second: Some(1_000_000_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len,
                    data,
                },
                direction: None,
                attribution: None,
            });
        }
        recorder.flush()?;
        active.commit(batch)
    };

    let req = b"GET /append HTTP/1.1\r\nHost: live.example\r\n\r\n";
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let ack = 2 + req.len() as u32;

    // Batch 1: TCP handshake + HTTP request + duplicate (retransmit) + DNS query.
    let prefix1 = commit_frames(vec![
        tcp(2, 1, 0, false, &[]),
        tcp(0x12, 17, 2, true, &[]),
        tcp(0x10, 2, 18, false, &[]),
        tcp(0x18, 2, 18, false, req),
        tcp(0x18, 2, 18, false, req),
        dns(false),
    ])?;
    let mut history = LocalHistory::open_active(prefix1.clone())?;
    let mut unfiltered_cache = Cache::default();
    let mut tcp_cache = Cache::default();
    let tcp_expr = QueryExpr::Protocol("TCP".into());

    let section0 = history.catalog()?.sections[0];
    let from = i128::from(section0.first_ns);
    let check_all_tabs = |warm: &mut Cache, q: Query<'_>, through: u64, h: &LocalHistory| -> Result<()> {
        for tab in [Tab::Flows, Tab::Exchanges, Tab::Notices] {
            let warm_page = run(warm, h, q, through, tab, 0)?;
            let cold_page = run(&mut Cache::default(), h, q, through, tab, 0)?;
            assert!(warm_page.valid(&View { tab, page: 0 }, q.section, through));
            assert_eq!(warm_page, cold_page, "tab={tab:?} through={through}");
        }
        Ok(())
    };

    let q1 = Query {
        section: 0,
        from,
        to: i128::from(section0.last_ns) + 1,
        filter: Predicate::Protocol(None),
    };
    let q1_tcp = Query {
        filter: Predicate::Expression(&tcp_expr),
        ..q1
    };
    check_all_tabs(&mut unfiltered_cache, q1, prefix1.frames(), &history)?;
    check_all_tabs(&mut tcp_cache, q1_tcp, prefix1.frames(), &history)?;
    let tcp_matched_before = run(&mut tcp_cache, &history, q1_tcp, prefix1.frames(), Tab::Flows, 0)?
        .coverage
        .matched;

    // Batch 2: UDP/DNS-only append slice -> zero matches for the TCP-filtered cache,
    // exercising Store::flush's empty-pending early return while reusing the warm scan.
    let prefix2 = commit_frames(vec![dns(true), synthetic_ipv4_frame(1)])?;
    history.pin_active(prefix2.clone())?;
    let section0 = history.catalog()?.sections[0];
    let q2 = Query {
        section: 0,
        from,
        to: i128::from(section0.last_ns) + 1,
        filter: Predicate::Protocol(None),
    };
    let q2_tcp = Query {
        filter: Predicate::Expression(&tcp_expr),
        ..q2
    };
    assert!(q2.to > q1.to && prefix2.frames() > prefix1.frames());
    check_all_tabs(&mut unfiltered_cache, q2, prefix2.frames(), &history)?;
    check_all_tabs(&mut tcp_cache, q2_tcp, prefix2.frames(), &history)?;
    assert_eq!(
        run(&mut tcp_cache, &history, q2_tcp, prefix2.frames(), Tab::Flows, 0)?
            .coverage
            .matched,
        tcp_matched_before
    );

    // Batch 3: HTTP response + TCP RST complete the earlier in-flight TCP exchange across appends.
    let prefix3 = commit_frames(vec![
        tcp(0x18, 18, ack, true, reply),
        tcp(4, ack, 0, false, &[]),
    ])?;
    history.pin_active(prefix3.clone())?;
    let section0 = history.catalog()?.sections[0];
    let q3 = Query {
        section: 0,
        from,
        to: i128::from(section0.last_ns) + 1,
        filter: Predicate::Protocol(None),
    };
    let q3_tcp = Query {
        filter: Predicate::Expression(&tcp_expr),
        ..q3
    };
    check_all_tabs(&mut unfiltered_cache, q3, prefix3.frames(), &history)?;
    check_all_tabs(&mut tcp_cache, q3_tcp, prefix3.frames(), &history)?;

    let exchanges = run(&mut unfiltered_cache, &history, q3, prefix3.frames(), Tab::Exchanges, 0)?;
    assert_eq!(exchanges.coverage.dns_pairs, 1);
    assert_eq!(exchanges.coverage.tcp_handshakes, 1);
    assert!(exchanges
        .events
        .iter()
        .any(|e| e.kind == Kind::Http && e.frames == [4, 9] && e.note.contains("200")));
    Ok(())
}
