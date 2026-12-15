use super::*;
use crate::{
    history::Fact,
    topology::{Mode, Rank, View},
};
use std::sync::atomic::AtomicBool;
fn window(from: i128, to: i128) -> View {
    View {
        interval: (from, to),
        edges_ns: vec![from, to],
        through: None,
        focus: None,
        rank: Rank::Bytes,
        mode: Mode::Application,
        cards: [12, 12],
        search: String::new(),
        page: 0,
    }
}

#[test]
fn tied_timestamps_isolate_steps_and_match_readback() -> Result<()> {
    let temp = Temp::new()?;
    let input = temp.0.join("recording.pcap");
    let db = temp.0.join("db");
    write_synthetic_pcap(&input, 256, 0)?;
    import::capture_offsets(&input, &db)?;
    let local = LocalHistory::open(&db)?;
    let from = i128::from(local.catalog()?.sections[0].first_ns);
    let q = Query {
        section: 0,
        from,
        to: from + 1,
        filter: Predicate::Protocol(None),
    };
    let mut view = window(from, from + 1);
    view.focus = Some(QueryExpr::Protocol("TCP".into()));
    view.through = Some((from, 129));
    let cancel = AtomicBool::new(false);
    for rank in [Rank::Bytes, Rank::Packets, Rank::Pairs, Rank::Name] {
        view.rank = rank;
        let result = local.topology(q, &view, &cancel)?;
        assert_eq!(
            (result.frames, result.hits, result.unknown_direction),
            (129, 33, 129)
        );
        for side in &result.sides {
            assert_eq!(
                side.visible
                    .iter()
                    .chain(&side.more)
                    .map(|n| n.count.frames)
                    .sum::<u64>(),
                129
            );
            assert_eq!(
                side.visible
                    .iter()
                    .chain(&side.more)
                    .map(|n| n.count.hits)
                    .sum::<u64>(),
                33
            );
            for node in &side.visible {
                let bin = &node.buckets[0];
                assert_eq!(bin.packets.iter().sum::<u64>(), node.count.frames);
                assert_eq!(bin.bytes.iter().sum::<u64>(), node.count.bytes);
                assert_eq!(bin.hits.iter().sum::<u64>(), node.count.hits);
                assert_eq!(bin.hit_bytes.iter().sum::<u64>(), node.count.hit_bytes);
                assert!(node.count.example <= 129);
                if node.count.hits > 0 {
                    assert_eq!(local.detail(node.count.example)?.packet.protocol, "TCP");
                }
                assert_eq!(node.pairs.is_some(), rank == Rank::Pairs);
            }
        }
        for link in result.links {
            assert!(link.count.example <= 129);
            assert_eq!(link.unknown_direction, link.count.frames);
        }
    }
    cancel.store(true, Ordering::Relaxed);
    assert!(local.topology(q, &view, &cancel).is_err());
    assert_eq!(local.count_matching(q)?, 256);
    Ok(())
}

#[test]
fn attributed_nodes_use_both_actual_endpoints_and_cursors() -> Result<()> {
    let temp = Temp::new()?;
    let input = fixture_path("coursework_attribution.pcapng");
    let db = temp.0.join("db");
    import::capture_offsets(&input, &db)?;
    let local = LocalHistory::open(&db)?;
    let range = local.catalog()?.sections[0];
    let (from, to) = (i128::from(range.first_ns), i128::from(range.last_ns) + 1);
    let q = Query {
        section: range.section,
        from,
        to,
        filter: Predicate::Protocol(None),
    };
    let mut view = window(from, to);
    let cancel = AtomicBool::new(false);
    let all = local.topology(q, &view, &cancel)?;
    assert_eq!(all.frames + all.unpaired, range.frames);
    assert!(!all.links.is_empty());
    let app = all.sides[0]
        .visible
        .iter()
        .find(|n| n.application)
        .expect("recorded process");
    view.focus = Some(QueryExpr::DisplayProcess(Some(app.label.clone())));
    let filtered = local.topology(q, &view, &cancel)?;
    assert!(filtered.hits > 0);
    assert_eq!(
        filtered.sides[0]
            .visible
            .iter()
            .map(|n| &n.label)
            .collect::<Vec<_>>(),
        all.sides[0]
            .visible
            .iter()
            .map(|n| &n.label)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        filtered.hits,
        filtered.links.iter().map(|e| e.count.hits).sum::<u64>()
    );
    Ok(())
}

#[test]
fn absence_does_not_become_a_desktop_inequality_match() -> Result<()> {
    let dir = Temp::new()?;
    let input = dir.0.join("facts.pcap");
    let db = dir.0.join("db");
    write_synthetic_pcap(&input, 80, 5)?;
    import::capture_offsets(&input, &db)?;
    let local = LocalHistory::open(&db)?;
    let range = local.catalog()?.sections[0];
    let count = |expr: QueryExpr| {
        local.count_matching(Query {
            section: 0,
            from: range.first_ns.into(),
            to: i128::from(range.last_ns) + 1,
            filter: Predicate::Expression(&expr),
        })
    };
    let port = QueryExpr::Port {
        side: Side::Either,
        port_start: 1,
        port_end: 1,
    };
    assert_eq!(count(QueryExpr::Missing(Fact::Port(Side::Either)))?, 40);
    assert_eq!(
        count(port.clone())? + count(QueryExpr::IsNot(Box::new(port.clone())))?,
        40
    );
    assert_eq!(
        count(port.clone())? + count(QueryExpr::Not(Box::new(port)))?,
        80
    );
    assert_eq!(count(QueryExpr::Missing(Fact::Direction))?, 80);
    assert_eq!(
        count(QueryExpr::IsNot(Box::new(QueryExpr::Direction(
            PacketDirection::Inbound
        ))))?,
        0
    );
    assert_eq!(count(QueryExpr::Missing(Fact::IcmpV4))?, 60);
    assert_eq!(count(QueryExpr::Text("tcp if 0 link 1".into()))?, 20);
    assert_eq!(
        count(QueryExpr::Application {
            effective: false,
            identity: None
        })?,
        80
    );
    Ok(())
}

#[test]
fn compare_pinned_intervals_normalizes_rates_and_preserves_the_evidence() -> Result<()> {
    use crate::comparison::{Comparison, Dimension, Metric, Subject, PAGE};
    let temp = Temp::new()?;
    let input = temp.0.join("recording.pcap");
    let db = temp.0.join("db");
    write_synthetic_pcap(&input, 256, 0)?;
    import::capture_offsets(&input, &db)?;
    let local = LocalHistory::open(&db)?;
    let from = i128::from(local.catalog()?.sections[0].first_ns);
    let q = Query {
        section: 0,
        from: from - 9,
        to: from + 2,
        filter: Predicate::Protocol(None),
    };
    let mut spec = Comparison {
        periods: [(from, from + 1), (from, from + 2)],
        through: Some((from, 129)),
        dimension: Dimension::Protocol,
        metric: Metric::Packets,
        page: 0,
    };
    let cancel = AtomicBool::new(false);
    let report = local.compare(q, &spec, &cancel)?;
    assert!(report.validate(129));
    assert_eq!(report.totals[0], report.totals[1]);
    assert_eq!(report.totals[0].packets, 129);
    assert_eq!(spec.rates(report.totals), [129e9, 64.5e9]);
    for entry in &report.entries {
        assert_eq!(
            Subject::Protocol(
                local
                    .detail(entry.samples[0].example.unwrap())?
                    .packet
                    .protocol
            ),
            entry.subject
        );
    }
    spec.periods[1] = (from - 1, from);
    for dimension in [Dimension::Peer, Dimension::Subject, Dimension::Protocol] {
        spec.dimension = dimension;
        let report = local.compare(q, &spec, &cancel)?;
        assert!(report.unknown_direction);
        assert_eq!(report.totals[0].packets, 129);
        assert_eq!(report.totals[1].packets, 0);
        assert!(report.entries.len() <= PAGE);
        assert!(report
            .entries
            .iter()
            .all(|e| e.samples[1].example.is_none()));
        for e in &report.entries {
            let group = crate::membership::Group::at(dimension, &e.subject).unwrap();
            let rule = QueryExpr::All(vec![
                QueryExpr::Group(group),
                QueryExpr::Through {
                    time_ns: from,
                    packet_id: 129,
                },
            ]);
            let matched = local.count_matching(Query {
                filter: Predicate::Expression(&rule),
                ..q
            })?;
            assert_eq!(
                matched, e.samples[0].packets,
                "{:?} {:?}",
                dimension, e.subject
            );
        }
        let bad = local.compare(
            q,
            &Comparison {
                page: 999,
                ..spec.clone()
            },
            &cancel,
        )?;
        assert_eq!(bad.totals, report.totals);
        assert!(bad.entries.is_empty());
        let initial = report.entries;
        if report.subjects > PAGE {
            spec.page = 1;
            let next = local.compare(q, &spec, &cancel)?;
            assert_eq!(next.totals, report.totals);
            assert!(!next.entries.is_empty() && next.entries.iter().all(|v| !initial.contains(v)));
            spec.page = 0;
        }
    }
    spec.periods[0] = (from, from);
    assert!(local.compare(q, &spec, &cancel).is_err());
    Ok(())
}

#[test]
fn compare_attributed_recording_uses_real_names_and_both_addresses() -> Result<()> {
    use crate::comparison::{Comparison, Dimension, Metric, Subject};
    let temp = Temp::new()?;
    let db = temp.0.join("db");
    import::capture_offsets(&fixture_path("coursework_attribution.pcapng"), &db)?;
    let local = LocalHistory::open(&db)?;
    let first = local.catalog()?.sections[0];
    let from = i128::from(first.first_ns);
    let to = i128::from(first.last_ns) + 1;
    let q = Query {
        section: first.section,
        from,
        to,
        filter: Predicate::Protocol(None),
    };
    let cancel = AtomicBool::new(false);
    for dimension in [Dimension::Peer, Dimension::Subject] {
        let spec = Comparison {
            periods: [(from, to), (from, to)],
            through: None,
            dimension,
            metric: Metric::Bytes,
            page: 0,
        };
        let report = local.compare(q, &spec, &cancel)?;
        assert!(report.validate(first.frames));
        assert_eq!(report.totals[0].packets, first.frames);
        for e in &report.entries {
            let group = crate::membership::Group::at(dimension, &e.subject).unwrap();
            let rule = QueryExpr::Group(group);
            assert_eq!(
                local.count_matching(Query {
                    filter: Predicate::Expression(&rule),
                    ..q
                })?,
                e.samples[0].packets
            );
        }
        assert!(report
            .entries
            .iter()
            .all(|entry| spec.change(entry.samples) == 0.));
        assert!(report
            .entries
            .iter()
            .any(|e| match (dimension, &e.subject) {
                (Dimension::Subject, Subject::Application(s)) => !s.is_empty(),
                (Dimension::Peer, Subject::Endpoint(s)) => !s.is_empty(),
                _ => false,
            }));
    }
    Ok(())
}

#[test]
fn process_catalog_equals_page_filters_in_both_roles_and_ignores_empty_recordings() -> Result<()> {
    use crate::lanes::List;
    use protocol_analyzer_core::pktap::ProcessIdentity;
    for (fixture, attributed) in [
        ("coursework_attribution.pcapng", true),
        ("demo_traffic.pcap", false),
    ] {
        let temp = Temp::new()?;
        let db = temp.0.join("db");
        import::capture_offsets(&fixture_path(fixture), &db)?;
        let local = LocalHistory::open(&db)?;
        let section = local.catalog()?.sections[0];
        let q = Query {
            section: section.section,
            from: section.first_ns.into(),
            to: i128::from(section.last_ns) + 1,
            filter: Predicate::Protocol(None),
        };
        for by_pid in [false, true] {
            let cancel = AtomicBool::new(false);
            let spec = List { by_pid, page: 0 };
            let result = local.lanes(q, spec, &cancel)?;
            assert!(result.valid(spec, section.frames));
            assert_eq!(!result.rows.is_empty(), attributed);
            assert!(!result.more);
            for lane in result.rows {
                let expr = if by_pid {
                    QueryExpr::Application {
                        effective: lane.effective,
                        identity: Some(ProcessIdentity {
                            name: lane.name,
                            pid: lane.pid,
                        }),
                    }
                } else {
                    QueryExpr::ProcessName(lane.name.unwrap())
                };
                let sub = Query {
                    filter: Predicate::Expression(&expr),
                    ..q
                };
                assert_eq!(local.count_matching(sub)?, lane.frames);
                let bins = local.protocol_buckets(sub, q.to - q.from, || false)?;
                assert_eq!(
                    bins.iter().flat_map(|v| v.wire_bytes.values()).sum::<u64>(),
                    lane.bytes
                );
            }
            assert!(local.lanes(q, spec, &AtomicBool::new(true)).is_err());
        }
    }
    Ok(())
}

#[test]
fn window_ranking_matches_sql_even_with_hidden_nodes_and_late_timestamps() -> Result<()> {
    let tmp = Temp::new()?;
    let synthetic = tmp.0.join("late.pcap");
    write_synthetic_pcap(&synthetic, 600, 20)?;
    // Reorder the timestamps, not frame identities. Mix ties, late data,
    // ordinary traffic and a packet with no pair of network endpoints.
    let mut data = fs::read(&synthetic)?;
    let mut offset = 24;
    for i in 0..600u32 {
        let us = ((i * 177) % 199) * 10;
        data[offset + 4..offset + 8].copy_from_slice(&us.to_le_bytes());
        let len = u32::from_le_bytes(data[offset + 8..offset + 12].try_into()?) as usize;
        if i % 13 == 0 {
            data[offset + 28..offset + 30].copy_from_slice(&[0x88, 0xb5]);
        }
        offset += 16 + len;
    }
    fs::write(&synthetic, data)?;
    let cancel = AtomicBool::new(false);
    for (k, input) in [
        synthetic,
        fixture_path("coursework_attribution.pcapng"),
        fixture_path("protocol_decode_cases.pcapng"),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = tmp.0.join(k.to_string());
        import::capture_offsets(&input, &dir)?;
        let local = LocalHistory::open(&dir)?;
        let info = local.catalog()?.sections[0];
        let start = i128::from(info.first_ns);
        let stop = i128::from(info.last_ns) + 1;
        let mid = (start + stop) / 2;
        let query = Query {
            section: info.section,
            from: start,
            to: stop,
            filter: Predicate::Protocol(None),
        };
        let missing = QueryExpr::Missing(Fact::Port(Side::Either));
        for pass in 0..16 {
            let mut v = window(
                start,
                if pass % 3 == 0 {
                    mid.max(start + 1)
                } else {
                    stop
                },
            );
            v.edges_ns = if mid > start {
                vec![start, mid, stop]
            } else {
                vec![start, stop]
            };
            v.rank = if pass & 1 == 0 {
                Rank::Bytes
            } else {
                Rank::Packets
            };
            v.cards = [2, 3];
            v.page = usize::from(pass > 12);
            if pass & 2 != 0 {
                v.search = "192".to_string();
            }
            if pass & 4 != 0 {
                v.through = Some((mid, 100));
            }
            v.focus = match pass % 4 {
                1 => Some(QueryExpr::Protocol("UDP".into())),
                2 => Some(QueryExpr::IsNot(Box::new(QueryExpr::Protocol(
                    "TCP".into(),
                )))),
                3 => Some(missing.clone()),
                _ => None,
            };
            let q = Query {
                filter: if pass & 8 == 0 {
                    query.filter
                } else {
                    Predicate::Expression(&missing)
                },
                ..query
            };
            let result = local.topology(q, &v, &cancel)?;
            for max in [0, 1] {
                let reference = local.snapshot(|s| s.relationships(q, &v, &cancel, max))?;
                assert_eq!(result, reference, "fixture {k}, pass {pass}, cap {max}");
            }
        }
    }
    Ok(())
}

#[test]
fn first_topology_page_keeps_the_complete_distinct_count_and_later_search_pages() -> Result<()> {
    let tmp = Temp::new()?;
    let path = tmp.0.join("peers.pcap");
    write_synthetic_pcap(&path, 1_600, 1000)?;
    let mut data = fs::read(&path)?;
    let mut offset = 24;
    for i in 0..1600u16 {
        let len = u32::from_le_bytes(data[offset + 8..offset + 12].try_into()?) as usize;
        if i % 4 != 3 {
            for pos in [offset + 44, offset + 48] {
                data[pos..pos + 2].copy_from_slice(&i.to_be_bytes());
            }
        }
        offset += 16 + len;
    }
    fs::write(&path, data)?;
    let db = tmp.0.join("db");
    import::capture_offsets(&path, &db)?;
    let local = LocalHistory::open(&db)?;
    let section = local.catalog()?.sections[0];
    let from = i128::from(section.first_ns);
    let to = i128::from(section.last_ns) + 1;
    let q = Query {
        section: 0,
        from,
        to,
        filter: Predicate::Protocol(None),
    };
    let cancel = AtomicBool::new(false);
    for rank in [Rank::Bytes, Rank::Packets, Rank::Name] {
        for (page, search) in [(0, ""), (1, ""), (0, "192.168"), (1, "192.168")] {
            let mut view = window(from, to);
            view.rank = rank;
            view.page = page;
            view.search = search.into();
            let got = local.topology(q, &view, &cancel)?;
            let reference = local.snapshot(|s| s.relationships(q, &view, &cancel, 0))?;
            assert_eq!(got, reference);
            assert!(got.sides.iter().all(|page| page.total > 1000));
            assert_eq!(got.hits, got.frames);
        }
    }
    Ok(())
}

#[test]
fn topology_mode_ip_exposes_real_addresses_without_process_collapse() -> Result<()> {
    let temp = Temp::new()?;
    let input = fixture_path("coursework_attribution.pcapng");
    let db = temp.0.join("db");
    import::capture_offsets(&input, &db)?;
    let local = LocalHistory::open(&db)?;
    let range = local.catalog()?.sections[0];
    let (from, to) = (i128::from(range.first_ns), i128::from(range.last_ns) + 1);
    let q = Query {
        section: range.section,
        from,
        to,
        filter: Predicate::Protocol(None),
    };
    let cancel = AtomicBool::new(false);

    let app_view = window(from, to);
    let app = local.topology(q, &app_view, &cancel)?;
    assert!(
        app.sides[0].visible.iter().any(|n| n.application),
        "fixture must contain process-attributed frames"
    );

    let mut ip_view = window(from, to);
    ip_view.mode = Mode::Ip;
    for rank in [Rank::Bytes, Rank::Packets, Rank::Pairs, Rank::Name] {
        ip_view.rank = rank;
        let ip = local.topology(q, &ip_view, &cancel)?;
        let reference = local.snapshot(|s| s.relationships(q, &ip_view, &cancel, 0))?;
        assert_eq!(ip, reference, "Ip mode SQL parity for {rank:?}");
        assert_eq!(ip.frames + ip.unpaired, range.frames);
        assert_eq!(ip.frames, app.frames);
        assert!(!ip.links.is_empty());
        for side in &ip.sides {
            for node in side.visible.iter().chain(&side.more) {
                assert!(
                    !node.application,
                    "Ip mode must never emit application nodes: {}",
                    node.label
                );
                assert!(
                    !node.label.contains('↔'),
                    "Ip mode must never collapse peers into pairs: {}",
                    node.label
                );
                assert!(
                    node.label.parse::<std::net::IpAddr>().is_ok(),
                    "Ip mode label must be a valid IP address, got {}",
                    node.label
                );
            }
            for node in &side.visible {
                assert_eq!(
                    node.buckets
                        .iter()
                        .flat_map(|b| b.packets)
                        .sum::<u64>(),
                    node.count.frames
                );
            }
        }
    }
    Ok(())
}

#[test]
fn topology_mode_port_aggregates_transport_ports_including_zero_and_search() -> Result<()> {
    let temp = Temp::new()?;
    let pcapng_path = temp.0.join("ports.pcapng");
    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
    let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];

    // 10.0.0.1 < 10.0.0.2 so with unknown direction:
    //   10.0.0.1 -> 10.0.0.2 has orientation 0 (left=src_port, right=dst_port)
    //   10.0.0.2 -> 10.0.0.1 has orientation 1 (left=dst_port, right=src_port)
    let f_https_req = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        6,
        54321,
        443,
        &[1u8; 40],
        false,
        false,
    );
    let f_https_resp = build_eth_ipv4_transport_frame(
        mac_b,
        mac_a,
        [10, 0, 0, 2],
        [10, 0, 0, 1],
        6,
        443,
        54321,
        &[2u8; 120],
        false,
        false,
    );
    let f_dns = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        17,
        55555,
        53,
        &[3u8; 20],
        false,
        false,
    );
    // Port 0 must be treated as a real transport port, never as NULL/unpaired.
    let f_port_zero = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        17,
        0,
        8080,
        &[4u8; 16],
        false,
        false,
    );
    // Non-transport ICMPv4 frame has no ports and should fall into `unpaired`.
    let f_icmp = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        1,
        0,
        0,
        &[5u8; 8],
        false,
        false,
    );

    let mut raw = build_pcapng_shb();
    raw.extend(build_pcapng_idb(1, 6, 0));
    for (idx, frame) in [
        &f_https_req,
        &f_https_resp,
        &f_dns,
        &f_port_zero,
        &f_icmp,
    ]
    .into_iter()
    .enumerate()
    {
        raw.extend(build_pcapng_epb(
            0,
            (idx as u64 + 1) * 1_000,
            frame.len() as u32,
            frame,
            None,
        ));
    }
    fs::write(&pcapng_path, &raw)?;

    let db = temp.0.join("db");
    import::capture_offsets(&pcapng_path, &db)?;
    let local = LocalHistory::open(&db)?;
    let sec = local.catalog()?.sections[0];
    let (from, to) = (i128::from(sec.first_ns), i128::from(sec.last_ns) + 1);
    let q = Query {
        section: 0,
        from,
        to,
        filter: Predicate::Protocol(None),
    };
    let cancel = AtomicBool::new(false);

    let mut view = window(from, to);
    view.mode = Mode::Port;
    for rank in [Rank::Bytes, Rank::Packets, Rank::Pairs, Rank::Name] {
        view.rank = rank;
        let result = local.topology(q, &view, &cancel)?;
        let reference = local.snapshot(|s| s.relationships(q, &view, &cancel, 0))?;
        assert_eq!(result, reference, "Port mode SQL parity for {rank:?}");
        assert_eq!(result.frames, 4);
        assert_eq!(result.unpaired, 1);
        assert_eq!(result.sides[0].total, 3);
        assert_eq!(result.sides[1].total, 3);
        assert_eq!(result.links.len(), 3);
        for side in &result.sides {
            for node in &side.visible {
                assert!(!node.application);
                assert!(node.label.parse::<u16>().is_ok());
                assert_eq!(
                    node.buckets.iter().flat_map(|b| b.packets).sum::<u64>(),
                    node.count.frames
                );
            }
        }
    }

    // Verify exact aggregation for bidirectional 54321 <-> 443 and port 0 -> 8080.
    view.rank = Rank::Bytes;
    let res = local.topology(q, &view, &cancel)?;
    let left_54321 = res.sides[0]
        .visible
        .iter()
        .find(|n| n.label == "54321")
        .expect("port 54321 on left");
    assert_eq!(left_54321.count.frames, 2);
    assert_eq!(
        left_54321.count.bytes,
        (f_https_req.len() + f_https_resp.len()) as u64
    );
    let right_443 = res.sides[1]
        .visible
        .iter()
        .find(|n| n.label == "443")
        .expect("port 443 on right");
    assert_eq!(right_443.count.frames, 2);
    assert!(res.sides[0].visible.iter().any(|n| n.label == "0"));
    assert!(res.sides[1].visible.iter().any(|n| n.label == "8080"));
    let https_edge = res
        .links
        .iter()
        .find(|e| {
            res.sides[0].visible[e.left].label == "54321"
                && res.sides[1].visible[e.right].label == "443"
        })
        .expect("54321 <-> 443 edge");
    assert_eq!(https_edge.count.frames, 2);
    assert_eq!(https_edge.forward, 1);
    assert_eq!(https_edge.forward_bytes, f_https_req.len() as u64);

    // Verify Rank::Name orders ports numerically (0, 54321, 55555 on left; 53, 443, 8080 on right).
    view.rank = Rank::Name;
    let by_name = local.topology(q, &view, &cancel)?;
    let left_labels: Vec<&str> = by_name.sides[0]
        .visible
        .iter()
        .map(|n| n.label.as_str())
        .collect();
    let right_labels: Vec<&str> = by_name.sides[1]
        .visible
        .iter()
        .map(|n| n.label.as_str())
        .collect();
    assert_eq!(left_labels, vec!["0", "54321", "55555"]);
    assert_eq!(right_labels, vec!["53", "443", "8080"]);

    // Verify search filters overflow port digits cleanly.
    view.rank = Rank::Bytes;
    view.cards = [1, 1];
    view.search = "8080".into();
    let searched = local.topology(q, &view, &cancel)?;
    assert_eq!(searched.sides[1].visible.len(), 1);
    assert_eq!(searched.sides[1].more.len(), 1);
    assert_eq!(searched.sides[1].more[0].label, "8080");
    assert_eq!(searched.sides[0].more.len(), 0);
    Ok(())
}

#[test]
fn topology_view_mode_wire_compatibility() -> Result<()> {
    let default_view = window(10, 20);
    assert_eq!(default_view.mode, Mode::Application);

    let json = serde_json::to_string(&default_view)?;
    assert!(
        !json.contains("\"mode\""),
        "default Mode::Application must be omitted from JSON: {json}"
    );
    let legacy_decoded: View = serde_json::from_str(&json)?;
    assert_eq!(legacy_decoded, default_view);
    assert_eq!(legacy_decoded.mode, Mode::Application);

    for mode in [Mode::Ip, Mode::Port] {
        let mut view = window(10, 20);
        view.mode = mode;
        let encoded = serde_json::to_string(&view)?;
        assert!(
            encoded.contains("\"mode\""),
            "non-default mode {mode:?} must be serialized: {encoded}"
        );
        let decoded: View = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, view);
    }
    Ok(())
}
